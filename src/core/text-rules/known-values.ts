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
        // createKnownValuesRule checks the variants first.
        break;
    }
  }
  return out;
}

/**
 * How a case-insensitive RegExp compares a character (the spec's
 * Canonicalize, without the `u` flag), so strings compared by it match
 * as one case-insensitive RegExp of them would.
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

/** The most strings compared one by one at a position (see below). */
const GROUP_SIZE = 16;

/**
 * Strings that share the characters before `depth`: whether one ends there,
 * and the rest either compared one by one (`rest`, longest first), or all
 * sharing the next characters (`shared`, then the group after them), or split
 * by the next character (`next`).
 */
interface Group {
  ends: boolean;
  rest?: string[];
  shared?: { text: string; then: Group };
  next?: Map<string, Group>;
}

/** Finds strings in text (see createMatcher). */
interface Matcher {
  /** The first string in `text`, as written there. */
  find(text: string): string | undefined;
  /** `text` with each string replaced by what `replace` returns for it. */
  replaceAll(text: string, replace: (secret: string) => string): string;
}

/**
 * Find `strings` in text, leftmost first and, at one position, longest
 * first, as one alternation of them all would. That RegExp could be too
 * large to compile, and V8 before version 13 (Node 20 and 22) takes seconds
 * to compile one of a few hundred strings that start the same, such as
 * `postgres://` URLs, when it runs a second time. So no RegExp holds them:
 * they're split by character, one after another, until at most GROUP_SIZE
 * share a start, and those few are compared one by one.
 */
function createMatcher(
  strings: Iterable<string>,
  caseInsensitive: boolean
): Matcher {
  const key = caseInsensitive ? canonicalize : (ch: string): string => ch;
  // With caseInsensitive, the strings are compared as `key` writes them.
  const all = [
    ...new Set(
      caseInsensitive
        ? Array.from(strings, (string) => {
            let keyed = '';
            for (let i = 0; i < string.length; i++) {
              keyed += canonicalize(string.charAt(i));
            }
            return keyed;
          })
        : strings
    ),
  ];
  const startsWith = caseInsensitive
    ? (text: string, at: number, string: string, from: number): boolean => {
        if (at + string.length > text.length) {
          return false;
        }
        for (let i = from; i < string.length; i++) {
          if (canonicalize(text.charAt(at + i)) !== string.charAt(i)) {
            return false;
          }
        }
        return true;
      }
    : (text: string, at: number, string: string): boolean =>
        text.startsWith(string, at);

  const root: Group = { ends: false };
  // Built with a list rather than by recursion: strings can share thousands
  // of characters.
  const pending: [Group, string[], number][] = [[root, all, 0]];
  for (let item = pending.pop(); item; item = pending.pop()) {
    const [group, members, depth] = item;
    const longer = members.filter((string) => string.length > depth);
    group.ends = longer.length < members.length;
    if (longer.length <= GROUP_SIZE) {
      if (longer.length > 0) {
        group.rest = longer.sort((a, b) => b.length - a.length);
      }
      continue;
    }
    const first = longer[0] ?? '';
    let common = 0;
    while (
      depth + common < first.length &&
      longer.every(
        (string) =>
          string.charAt(depth + common) === first.charAt(depth + common)
      )
    ) {
      common++;
    }
    if (common > 0) {
      const then: Group = { ends: false };
      group.shared = { text: first.slice(depth, depth + common), then };
      pending.push([then, longer, depth + common]);
      continue;
    }
    const byChar = new Map<string, string[]>();
    for (const string of longer) {
      const ch = string.charAt(depth);
      const same = byChar.get(ch);
      if (same) {
        same.push(string);
      } else {
        byChar.set(ch, [string]);
      }
    }
    group.next = new Map();
    for (const [ch, same] of byChar) {
      const child: Group = { ends: false };
      group.next.set(ch, child);
      pending.push([child, same, depth + 1]);
    }
  }

  /** The length of the longest string at `at` in `text`, or 0. */
  const matchAt = (text: string, at: number): number => {
    let found = 0;
    let depth = 0;
    let group: Group | undefined = root;
    while (group) {
      if (group.ends) {
        found = depth;
      }
      if (group.rest) {
        // Each string here is longer than any that ends above.
        for (const string of group.rest) {
          if (startsWith(text, at, string, depth)) {
            return string.length;
          }
        }
        return found;
      }
      if (group.shared) {
        if (!startsWith(text, at + depth, group.shared.text, 0)) {
          return found;
        }
        depth += group.shared.text.length;
        group = group.shared.then;
      } else {
        group = group.next?.get(key(text.charAt(at + depth)));
        depth++;
      }
    }
    return found;
  };

  const firsts = new Set(all.map((string) => string.charAt(0)));
  const starts = new RegExp(
    `[${[...firsts].map(escapeClassChar).join('')}]`,
    caseInsensitive ? 'gi' : 'g'
  );

  return {
    find(text) {
      starts.lastIndex = 0;
      for (let at = starts.exec(text); at; at = starts.exec(text)) {
        const length = matchAt(text, at.index);
        if (length > 0) {
          return text.slice(at.index, at.index + length);
        }
        starts.lastIndex = at.index + 1;
      }
      return undefined;
    },
    replaceAll(text, replace) {
      let out = '';
      let copied = 0;
      starts.lastIndex = 0;
      for (let at = starts.exec(text); at; at = starts.exec(text)) {
        const length = matchAt(text, at.index);
        if (length > 0) {
          out +=
            text.slice(copied, at.index) +
            replace(text.slice(at.index, at.index + length));
          copied = at.index + length;
          starts.lastIndex = copied;
        } else {
          starts.lastIndex = at.index + 1;
        }
      }
      return copied === 0 ? text : out + text.slice(copied);
    },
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
