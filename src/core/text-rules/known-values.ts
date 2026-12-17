import { escapeRegExp } from '../escape-regexp.js';
import { SCRUB_MARGIN } from '../scrub-margin.js';
import type { TextRule } from '../types.js';

/** One of the ways createKnownValuesRule matches a value as written. */
export type KnownValueVariant =
  'json' | 'inspect' | 'url' | 'newlines' | 'hex' | 'base64';

/** Options for `createKnownValuesRule`. */
export interface KnownValuesRuleOptions {
  /**
   * Values shorter than this aren't matched (see `onShort`). Required, since
   * a short value such as `1` or `true` would replace text all over.
   */
  minLength: number;
  /**
   * What to do with a value shorter than `minLength`:
   *
   * - `'skip'` (default): ignore it;
   * - `'drop'`: replace the whole text when the value appears in it, so a
   *   short secret can't get through;
   * - `'throw'`: throw a RangeError when the rule is built.
   */
  onShort?: 'skip' | 'drop' | 'throw' | undefined;
  /** Match the values in any case (default: false). */
  caseInsensitive?: boolean | undefined;
  /**
   * Other ways each value is matched as written, besides as it is (default:
   * `['json', 'inspect', 'url', 'newlines']`):
   *
   * - `json`: escaped as in a JSON string (`"` as `\"`, a newline as `\n`);
   * - `inspect`: escaped as util.inspect prints a string (a control character
   *   as `\x0B`, and `'` as `\'` or as it is);
   * - `url`: percent-encoded as common encoders write it: JavaScript's
   *   `encodeURIComponent`, and the forms that also encode some of
   *   `!'()*~`, write a space as `+`, or use lower-case hex (Python, Go,
   *   Java, PHP, Ruby, .NET);
   * - `newlines`: with each `\n` written `\r\n`, and each `\r\n` written `\n`;
   * - `hex`: the UTF-8 bytes in hex, in lower and upper case;
   * - `base64`: the UTF-8 bytes in standard base64, with and without its `=`
   *   padding, of the value and of its `newlines` forms. It's matched only
   *   where the value was encoded on its own, not as part of longer data
   *   such as a Basic credential's `user:password`.
   */
  variants?: readonly KnownValueVariant[] | undefined;
}

/** The most values one rule takes; more makes the scan too slow. */
const MAX_VALUES = 1000;

const DEFAULT_VARIANTS: readonly KnownValueVariant[] = Object.freeze([
  'json',
  'inspect',
  'url',
  'newlines',
]);

function toHex(value: string): string {
  return Array.from(new TextEncoder().encode(value), (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('');
}

/** The UTF-8 bytes of `value` in standard base64, as Buffer writes them. */
function toBase64(value: string): string {
  let binary = '';
  for (const byte of new TextEncoder().encode(value)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** `value` with each `\n` written `\r\n`, and with each `\r\n` written `\n`. */
function newlineForms(value: string): string[] {
  return [value.replace(/\r?\n/g, '\r\n'), value.replace(/\r\n/g, '\n')];
}

/**
 * Which of `!'()*~` common URL encoders leave as they are: JavaScript's
 * encodeURIComponent; Python's quote, Go, Ruby and PHP's rawurlencode; Java's
 * URLEncoder; .NET; and PHP's urlencode, which encodes all of them.
 */
const URL_KEPT = ["!'()*~", '~', '*', '!()*', ''];

/**
 * The percent-encoded forms of `value`: each URL_KEPT set, with a space as
 * `%20` or `+`, in upper- and lower-case hex.
 */
function urlForms(value: string): string[] {
  let encoded: string;
  try {
    encoded = encodeURIComponent(value);
  } catch {
    // A lone surrogate can't be encoded, so it can't appear encoded.
    return [];
  }
  const forms = new Set<string>();
  for (const kept of URL_KEPT) {
    const form = encoded.replace(/[!'()*~]/g, (ch) =>
      kept.includes(ch) ? ch : `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
    );
    for (const spaced of [form, form.replace(/%20/g, '+')]) {
      forms.add(spaced);
      forms.add(spaced.replace(/%[\dA-F]{2}/g, (hex) => hex.toLowerCase()));
    }
  }
  return [...forms];
}

const INSPECT_ESCAPES: Readonly<Record<string, string>> = Object.freeze({
  '\\': '\\\\',
  '\b': '\\b',
  '\t': '\\t',
  '\n': '\\n',
  '\f': '\\f',
  '\r': '\\r',
});

/**
 * How util.inspect escapes a string: a backslash, control characters and lone
 * surrogates. A `'` is escaped only when the string holds all three quote
 * characters, so the caller adds that form too.
 */
function inspectEscape(value: string): string {
  return value.replace(
    /[\\\x00-\x1f\x7f-\x9f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g,
    (ch) => {
      const code = ch.charCodeAt(0);
      return (
        INSPECT_ESCAPES[ch] ??
        (code < 0x100
          ? `\\x${code.toString(16).toUpperCase().padStart(2, '0')}`
          : `\\u${code.toString(16)}`)
      );
    }
  );
}

function variantsOf(
  value: string,
  variants: readonly KnownValueVariant[]
): string[] {
  const out = [value];
  for (const variant of variants) {
    switch (variant) {
      case 'json':
        out.push(JSON.stringify(value).slice(1, -1));
        break;
      case 'inspect': {
        const escaped = inspectEscape(value);
        out.push(escaped);
        if (escaped.includes("'")) {
          out.push(escaped.replace(/'/g, "\\'"));
        }
        break;
      }
      case 'url':
        out.push(...urlForms(value));
        break;
      case 'newlines':
        out.push(...newlineForms(value));
        break;
      case 'hex': {
        const hex = toHex(value);
        out.push(hex, hex.toUpperCase());
        break;
      }
      case 'base64':
        for (const form of new Set([value, ...newlineForms(value)])) {
          const encoded = toBase64(form);
          out.push(encoded, encoded.replace(/=+$/, ''));
        }
        break;
      default:
        throw new RangeError(`Unknown value variant: ${String(variant)}`);
    }
  }
  return out;
}

/**
 * How a case-insensitive RegExp compares a character (the spec's
 * Canonicalize, without the `u` flag), so a bucket key matches the
 * characters that the candidate RegExp finds.
 */
function canonicalize(ch: string): string {
  const upper = ch.toUpperCase();
  if (upper.length !== 1) {
    return ch;
  }
  return ch.charCodeAt(0) >= 128 && upper.charCodeAt(0) < 128 ? ch : upper;
}

/**
 * A character escaped to stand for itself in a RegExp character class, where
 * `-` between two others would make a range and `^` first would negate it.
 */
function escapeClassChar(ch: string): string {
  return /[\\\]^-]/.test(ch) ? `\\${ch}` : ch;
}

/**
 * Find `strings` in text, leftmost first and, at one position, longest
 * first, as one alternation of them all would. One alternation of thousands
 * of strings takes V8 before version 13 (Node 20 and 22) tens of seconds to
 * compile, so the strings are grouped by their first character: one RegExp
 * finds where a string could start, and the group's RegExp is tried there.
 */
function createMatcher(
  strings: Iterable<string>,
  caseInsensitive: boolean
): (text: string, replace: (secret: string) => string) => string {
  const key = caseInsensitive ? canonicalize : (ch: string): string => ch;
  const groups = new Map<string, string[]>();
  for (const string of strings) {
    const first = key(string.charAt(0));
    const group = groups.get(first);
    if (group) {
      group.push(string);
    } else {
      groups.set(first, [string]);
    }
  }
  const flags = caseInsensitive ? 'i' : '';
  const starts = new RegExp(
    `[${[...groups.keys()].map(escapeClassChar).join('')}]`,
    `g${flags}`
  );
  const matchers = new Map<string, RegExp>();
  for (const [first, group] of groups) {
    group.sort((a, b) => b.length - a.length);
    matchers.set(
      first,
      new RegExp(group.map(escapeRegExp).join('|'), `y${flags}`)
    );
  }

  return (text, replace) => {
    let out = '';
    let copied = 0;
    starts.lastIndex = 0;
    for (let at = starts.exec(text); at; at = starts.exec(text)) {
      const matcher = matchers.get(key(at[0]));
      if (matcher) {
        matcher.lastIndex = at.index;
        const found = matcher.exec(text);
        if (found) {
          out += text.slice(copied, at.index) + replace(found[0]);
          copied = at.index + found[0].length;
          starts.lastIndex = copied;
          continue;
        }
      }
      starts.lastIndex = at.index + 1;
    }
    return copied === 0 ? text : out + text.slice(copied);
  };
}

/**
 * Build a text rule that replaces known values wherever they appear, such as
 * the user's API token or an app's config var values, for `patterns`. A
 * known value is caught however it's labelled, and also when written
 * escaped or encoded (see `variants`).
 *
 * The values are matched in one pass, longest first, so a value that
 * contains another is replaced whole. Put the rule before other patterns,
 * which could replace part of a value and keep the rest from matching.
 *
 * Throws a TypeError if `values` isn't iterable or holds a non-string, and a
 * RangeError for a bad `minLength`, an unknown variant, a short value with
 * `onShort: 'throw'`, more than 1,000 values, or a value longer than 16,384
 * characters as matched (as it is or in one of its variants), past which
 * scrubText's `maxLength` couldn't promise to replace it whole.
 *
 * @example
 * ```typescript
 * const rule = createKnownValuesRule([token, ...Object.values(configVars)], {
 *   minLength: 8,
 * });
 * new Scrubber({ patterns: [rule, ...CREDENTIAL_PATTERNS] });
 * ```
 */
export function createKnownValuesRule(
  values: Iterable<string>,
  options: KnownValuesRuleOptions
): TextRule {
  if (typeof options !== 'object' || options === null) {
    throw new TypeError('createKnownValuesRule needs options with minLength');
  }
  const { minLength } = options;
  const onShort = options.onShort ?? 'skip';
  const caseInsensitive = options.caseInsensitive ?? false;
  const variants = options.variants ?? DEFAULT_VARIANTS;
  if (!Number.isInteger(minLength) || minLength < 1) {
    throw new RangeError('minLength must be a positive integer');
  }
  if (!['skip', 'drop', 'throw'].includes(onShort)) {
    throw new RangeError(`Unknown onShort: ${String(onShort)}`);
  }
  if (values == null || typeof values[Symbol.iterator] !== 'function') {
    throw new TypeError('values must be an iterable of strings');
  }

  const long = new Set<string>();
  const short = new Set<string>();
  let total = 0;
  for (const value of values) {
    if (typeof value !== 'string') {
      throw new TypeError('values must be an iterable of strings');
    }
    if (++total > MAX_VALUES) {
      throw new RangeError(`At most ${MAX_VALUES} values are allowed`);
    }
    if (value.length === 0) {
      continue;
    }
    if (value.length >= minLength) {
      long.add(value);
    } else if (onShort === 'throw') {
      throw new RangeError(
        `A value is shorter than minLength (${value.length} < ${minLength})`
      );
    } else if (onShort === 'drop') {
      short.add(value);
    }
  }

  const strings = new Set<string>();
  for (const value of long) {
    for (const variant of variantsOf(value, variants)) {
      if (variant.length > SCRUB_MARGIN) {
        throw new RangeError(
          `A value is longer than ${SCRUB_MARGIN} characters as matched (${variant.length})`
        );
      }
      strings.add(variant);
    }
  }
  const replaceAll = strings.size
    ? createMatcher(strings, caseInsensitive)
    : undefined;
  const shortPattern = short.size
    ? new RegExp(
        [...short].map(escapeRegExp).join('|'),
        caseInsensitive ? 'i' : ''
      )
    : undefined;

  return Object.freeze({
    name: 'known-values',
    apply(text: string, replace: (secret: string) => string): string {
      // The whole text is replaced by the replacement for the short value.
      // Passing the whole text to `replace` would keep text such as
      // `ab12=[SCRUBBED]`, which looks already scrubbed.
      const found = shortPattern?.exec(text);
      if (found) {
        return replace(found[0]);
      }
      return replaceAll ? replaceAll(text, replace) : text;
    },
  });
}
