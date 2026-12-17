import type { TextRule } from '../types.js';
import { variantsOf } from './known-value-variants.js';
import { createMatcher } from './string-matcher.js';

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
   * - `'drop'` (default): replace the whole text when the value appears in
   *   it, so a short secret can't get through;
   * - `'skip'`: ignore it, for values that aren't all secret, such as config
   *   var values;
   * - `'throw'`: throw a RangeError when the rule is built.
   */
  onShort?: 'skip' | 'drop' | 'throw' | undefined;
  /** Match the values in any case (default: true). */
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

const DEFAULT_VARIANTS: readonly KnownValueVariant[] = Object.freeze([
  'json',
  'inspect',
  'url',
  'newlines',
]);

const VARIANTS: ReadonlySet<string> = new Set<KnownValueVariant>([
  ...DEFAULT_VARIANTS,
  'hex',
  'base64',
]);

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
 * A value of any length is matched. scrubText with `maxLength` replaces one
 * that crosses the cut whole only if it's at most 16,384 characters as
 * matched (as it is or in one of its variants); a longer one there can be
 * kept in part. Building the rule takes time and memory in proportion to the
 * values and their variants; scanning takes about as long for 50,000 values
 * as for 10.
 *
 * Throws a TypeError if `values` isn't iterable or holds a non-string, and a
 * RangeError for a bad `minLength`, an unknown variant, or a short value with
 * `onShort: 'throw'`.
 *
 * @example
 * ```typescript
 * // Config vars hold short values such as `2` that aren't secret, so skip
 * // short values rather than replace any text that holds one.
 * const rule = createKnownValuesRule([token, ...Object.values(configVars)], {
 *   minLength: 8,
 *   onShort: 'skip',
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
  const onShort = options.onShort ?? 'drop';
  const caseInsensitive = options.caseInsensitive ?? true;
  const variants = options.variants ?? DEFAULT_VARIANTS;
  if (!Number.isInteger(minLength) || minLength < 1) {
    throw new RangeError('minLength must be a positive integer');
  }
  if (!['skip', 'drop', 'throw'].includes(onShort)) {
    throw new RangeError(`Unknown onShort: ${String(onShort)}`);
  }
  for (const variant of variants) {
    if (!VARIANTS.has(variant)) {
      throw new RangeError(`Unknown value variant: ${String(variant)}`);
    }
  }
  if (values == null || typeof values[Symbol.iterator] !== 'function') {
    throw new TypeError('values must be an iterable of strings');
  }

  const long = new Set<string>();
  const short = new Set<string>();
  for (const value of values) {
    if (typeof value !== 'string') {
      throw new TypeError('values must be an iterable of strings');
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
      strings.add(variant);
    }
  }
  const matcher = strings.size
    ? createMatcher(strings, caseInsensitive)
    : undefined;
  const shortMatcher = short.size
    ? createMatcher(short, caseInsensitive)
    : undefined;

  return Object.freeze({
    name: 'known-values',
    apply(text: string, replace: (secret: string) => string): string {
      // The whole text is replaced by the replacement for the short value.
      // Passing the whole text to `replace` would keep text such as
      // `ab12=[SCRUBBED]`, which looks already scrubbed.
      const found = shortMatcher?.find(text);
      if (found !== undefined) {
        return replace(found);
      }
      return matcher ? matcher.replaceAll(text, replace) : text;
    },
  });
}
