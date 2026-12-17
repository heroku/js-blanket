import type { PatternResult, ScrubTextResult } from './types.js';

/**
 * How far `scrubText` scans past a `maxLength` cut, so a credential that
 * crosses it is still replaced: the longest credential the patterns match,
 * Node's default maximum HTTP header size. createKnownValuesRule takes no
 * value whose matched form is longer.
 */
export const SCRUB_MARGIN = 16_384;

/**
 * Scrub `text` for `scrubText` with a `maxLength`, scanning past the cut so a
 * credential that crosses it is still replaced. `scrub` runs the patterns
 * over one window of the text.
 */
export function scrubWithin(
  text: string,
  maxLength: number,
  truncatedMarker: string | ((removed: number) => string),
  replacement: string,
  scrub: (window: string) => PatternResult
): ScrubTextResult {
  const truncate = (scrubbed: string, keep: number): string => {
    const kept = scrubbed.slice(
      0,
      safeEnd(scrubbed, outsideReplacement(scrubbed, keep, replacement))
    );
    return (
      kept +
      (typeof truncatedMarker === 'function'
        ? truncatedMarker(Math.max(0, text.length - kept.length))
        : truncatedMarker)
    );
  };
  const cut = (scrubbed: string, keep: number): string =>
    scrubbed.length <= keep ? scrubbed : truncate(scrubbed, keep);

  // Text this already cut, scrubbed again: scrub what comes before the
  // marker, all of which is scanned, and keep the marker, rather than cut
  // the marker off and add another.
  if (
    typeof truncatedMarker === 'string' &&
    truncatedMarker !== '' &&
    text.length > maxLength &&
    text.length - truncatedMarker.length <= maxLength &&
    text.endsWith(truncatedMarker)
  ) {
    const result = scrub(text.slice(0, -truncatedMarker.length));
    return {
      text:
        result.text.length <= maxLength
          ? result.text + truncatedMarker
          : truncate(result.text, maxLength),
      scrubbed: result.count > 0,
      count: result.count,
    };
  }

  // A credential that crosses the end of the scanned text no longer matches
  // its pattern, and would be kept partly in the clear. So more is scanned
  // than is kept, by more than the longest credential the patterns match.
  let end = Math.min(text.length, maxLength + SCRUB_MARGIN);
  let result = scrub(text.slice(0, safeEnd(text, end)));
  // Scrubbing shortened the text so much that more than an eighth of
  // maxLength would be lost: scan a longer window. A smaller shortfall, such
  // as a few short secrets made longer by their replacement, is kept short,
  // since scanning again costs twice the first scan.
  if (
    end < text.length &&
    result.text.length - SCRUB_MARGIN - result.growth < (maxLength * 7) / 8
  ) {
    end = Math.min(text.length, 2 * (maxLength + SCRUB_MARGIN));
    result = scrub(text.slice(0, safeEnd(text, end)));
  }

  // All of the text was scanned, so any cut is safe.
  if (end >= text.length) {
    return {
      text: cut(result.text, maxLength),
      scrubbed: result.count > 0,
      count: result.count,
    };
  }

  // Otherwise only a credential cut at the window's end can be left
  // unscrubbed. It starts at most SCRUB_MARGIN before that end, and
  // replacements inside it can make it at most `growth` longer, so it lies
  // within the last SCRUB_MARGIN + growth of the scrubbed text, which is
  // dropped.
  const keep = Math.max(
    0,
    Math.min(maxLength, result.text.length - SCRUB_MARGIN - result.growth)
  );
  return {
    text: truncate(result.text, keep),
    scrubbed: result.count > 0,
    count: result.count,
  };
}

/**
 * Where to cut scrubbed text at `end` without splitting a replacement, which
 * would hide that a value was replaced there: before any replacement that
 * crosses `end`.
 */
function outsideReplacement(
  text: string,
  end: number,
  replacement: string
): number {
  let cut = end;
  let start = text.lastIndexOf(replacement, cut - 1);
  while (cut > 0 && start !== -1 && start + replacement.length > cut) {
    cut = start;
    start = cut > 0 ? text.lastIndexOf(replacement, cut - 1) : -1;
  }
  return cut;
}

/** Where to cut text at `end` without splitting a surrogate pair. */
function safeEnd(text: string, end: number): number {
  if (end <= 0 || end >= text.length) {
    return end;
  }
  const code = text.charCodeAt(end - 1);
  return code >= 0xd800 && code <= 0xdbff ? end - 1 : end;
}
