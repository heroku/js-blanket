import { escapeRegExp } from '../escape-regexp.js';
import type { TextRule } from '../types.js';

/** Options for `createValuesRule`. */
export interface ValuesRuleOptions {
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
  onShort?: 'skip' | 'drop' | 'throw';
  /** Match the values in any case (default: false). */
  caseInsensitive?: boolean;
  /**
   * Other ways each value is matched as written, besides as it is (default:
   * `['json', 'inspect', 'url', 'newlines']`):
   *
   * - `json`: escaped as in a JSON string (`"` as `\"`, a newline as `\n`);
   * - `inspect`: escaped as util.inspect prints a string (a control character
   *   as `\x0B`, and `'` as `\'` or as it is);
   * - `url`: percent-encoded, as `encodeURIComponent` writes it;
   * - `newlines`: with each `\n` written `\r\n`, and each `\r\n` written `\n`;
   * - `hex`: the UTF-8 bytes in hex, in lower and upper case;
   * - `base64`: the UTF-8 bytes in base64.
   */
  variants?: readonly (
    'json' | 'inspect' | 'url' | 'newlines' | 'hex' | 'base64'
  )[];
}

/** The most values one rule takes; more makes the scan too slow. */
const MAX_VALUES = 1000;

/** One of the `variants` options. */
type ValueVariant = NonNullable<ValuesRuleOptions['variants']>[number];

const DEFAULT_VARIANTS: readonly ValueVariant[] = Object.freeze([
  'json',
  'inspect',
  'url',
  'newlines',
]);

const BASE64 =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function toHex(value: string): string {
  return Array.from(utf8(value), (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('');
}

function toBase64(value: string): string {
  const bytes = utf8(value);
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    const n = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
    out += BASE64.charAt((n >> 18) & 63) + BASE64.charAt((n >> 12) & 63);
    out += b === undefined ? '=' : BASE64.charAt((n >> 6) & 63);
    out += c === undefined ? '=' : BASE64.charAt(n & 63);
  }
  return out;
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
  variants: readonly ValueVariant[]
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
        try {
          out.push(encodeURIComponent(value));
        } catch {
          // A lone surrogate can't be encoded, so it can't appear encoded.
        }
        break;
      case 'newlines':
        out.push(value.replace(/\r?\n/g, '\r\n'), value.replace(/\r\n/g, '\n'));
        break;
      case 'hex': {
        const hex = toHex(value);
        out.push(hex, hex.toUpperCase());
        break;
      }
      case 'base64':
        out.push(toBase64(value));
        break;
      default:
        throw new RangeError(`Unknown value variant: ${String(variant)}`);
    }
  }
  return out;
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
 * `onShort: 'throw'`, or more than 1,000 values.
 *
 * @example
 * ```typescript
 * const rule = createValuesRule([token, ...Object.values(configVars)], {
 *   minLength: 8,
 * });
 * new Scrubber({ patterns: [rule, ...CREDENTIAL_PATTERNS] });
 * ```
 */
export function createValuesRule(
  values: Iterable<string>,
  options: ValuesRuleOptions
): TextRule {
  if (typeof options !== 'object' || options === null) {
    throw new TypeError('createValuesRule needs options with minLength');
  }
  const { minLength, onShort = 'skip', caseInsensitive = false } = options;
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
      strings.add(variant);
    }
  }
  const flags = caseInsensitive ? 'gi' : 'g';
  const pattern = strings.size
    ? new RegExp(
        [...strings]
          .sort((a, b) => b.length - a.length)
          .map(escapeRegExp)
          .join('|'),
        flags
      )
    : undefined;
  const shortPattern = short.size
    ? new RegExp(
        [...short].map(escapeRegExp).join('|'),
        caseInsensitive ? 'i' : ''
      )
    : undefined;

  return Object.freeze({
    name: 'values',
    apply(text: string, replace: (secret: string) => string): string {
      // The whole text is replaced by the replacement for the short value.
      // Passing the whole text to `replace` would keep text such as
      // `ab12=[SCRUBBED]`, which looks already scrubbed.
      const found = shortPattern?.exec(text);
      if (found) {
        return replace(found[0]);
      }
      if (!pattern) {
        return text;
      }
      pattern.lastIndex = 0;
      return text.replace(pattern, replace);
    },
  });
}
