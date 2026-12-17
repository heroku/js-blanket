import { isSensitiveName } from '../sensitive-names.js';
import { pemStart } from '../pem.js';
import type { TextRule } from '../types.js';

/** How a value is read after its name. */
type ValueMode =
  /** Quoted, or the rest of the line. */
  | 'line'
  /** Quoted, or up to whitespace or a quote. */
  | 'bare'
  /** Quoted, or up to whitespace, a quote, `&`, `;` or `#`. */
  | 'query'
  /** Quoted only. */
  | 'quoted';

interface Value {
  /** Where the value starts, inside any opening quote. */
  start: number;
  /** Where the value ends, before any closing quote. */
  end: number;
  /** Where the pair ends, past any closing quote. */
  after: number;
}

/**
 * Value readers, matched at the value's start. A quoted value runs to its
 * closing quote, skipping escaped quotes, or when there is none (a cut-off
 * log line) to the end of the line. `\"` opens a value inside a JSON string
 * that was itself encoded as JSON, and runs to the next `\"`. None has a
 * length cap: each consumes what it scans, so the scan stays linear.
 */
const READERS = {
  double: /"((?:\\[^\r\n]|[^"\\\r\n])*)"?/y,
  single: /'((?:\\[^\r\n]|[^'\\\r\n])*)'?/y,
  escaped: /\\"((?:\\(?!")[^\r\n]|[^\\\r\n])*)(?:\\")?/y,
  line: /([^\r\n]+)/y,
  bare: /([^\s"']+)/y,
  query: /([^\s"'&;#]+)/y,
} as const;

/**
 * The rest of a shell word, after a value that ends at a quote: quoted
 * parts, escaped characters, and unquoted characters up to whitespace (for a
 * query parameter, also up to `&`, `;` or `#`). Each part consumes what it
 * scans, so the scan stays linear.
 */
const CONTINUATIONS: Partial<Record<ValueMode, RegExp>> = {
  line: /(?:'[^'\r\n]*'?|"(?:\\[^\r\n]|[^"\\\r\n])*"?|\\[^\r\n]|[^\s"'\\])*/y,
  bare: /(?:'[^'\r\n]*'?|"(?:\\[^\r\n]|[^"\\\r\n])*"?|\\[^\r\n]|[^\s"'\\])*/y,
  query:
    /(?:'[^'\r\n]*'?|"(?:\\[^\r\n]|[^"\\\r\n])*"?|\\[^\r\n]|[^\s"'\\&;#])*/y,
};

/**
 * Whether the character after a value carries on the same shell word: a
 * quote, a backslash or a word character. Punctuation such as the `,` after
 * `password: 'x',` in util.inspect output ends it.
 */
const WORD_GOES_ON = /^["'\\\w]/;

function readValue(
  text: string,
  start: number,
  mode: ValueMode
): Value | undefined {
  const first = text[start];
  let reader: RegExp | undefined;
  let open = 0;
  if (first === '"') {
    reader = READERS.double;
    open = 1;
  } else if (first === "'") {
    reader = READERS.single;
    open = 1;
  } else if (first === '\\' && text[start + 1] === '"') {
    reader = READERS.escaped;
    open = 2;
  } else if (mode !== 'quoted') {
    reader = READERS[mode];
  }
  if (!reader) {
    return undefined;
  }
  reader.lastIndex = start;
  const match = reader.exec(text);
  if (!match?.[1]) {
    return undefined;
  }
  // A value glued to more of the same shell word (`'a'\''b c'`,
  // `abc'def'`) is replaced whole, quotes and all, or the rest of the word
  // would be kept.
  const continuation = CONTINUATIONS[mode];
  if (continuation && WORD_GOES_ON.test(text.charAt(reader.lastIndex))) {
    continuation.lastIndex = reader.lastIndex;
    continuation.exec(text);
    return {
      start,
      end: continuation.lastIndex,
      after: continuation.lastIndex,
    };
  }
  return {
    start: start + open,
    end: start + open + match[1].length,
    after: reader.lastIndex,
  };
}

/**
 * An HTTP auth scheme at the start of a value (`Authorization: Bearer …`).
 * It's kept and only what follows is replaced, as CREDENTIAL_PATTERNS does,
 * so `Authorization: Bearer [SCRUBBED]` reads as already scrubbed.
 */
const AUTH_SCHEME =
  /(?:bearer|basic|digest|negotiate|ntlm|oauth|token)[ \t]{1,8}(?=\S)/iy;

/**
 * Replace `text[value.start, value.end)`, keeping an auth scheme before it,
 * and leaving a PEM private key from its BEGIN line on to
 * CREDENTIAL_PATTERNS. The BEGIN line is looked for in the text, since it
 * can run past the end of an unquoted value.
 */
function replaceValue(
  text: string,
  value: Value,
  replace: (secret: string) => string
): string {
  let start = value.start;
  AUTH_SCHEME.lastIndex = start;
  if (AUTH_SCHEME.test(text) && AUTH_SCHEME.lastIndex < value.end) {
    start = AUTH_SCHEME.lastIndex;
  }
  const scheme = text.slice(value.start, start);
  const pem = pemStart(text, start, value.end);
  if (pem === -1) {
    return scheme + replace(text.slice(start, value.end));
  }
  const before = text.slice(start, pem);
  const secret = before.replace(/[\s"']+$/, '');
  return (
    scheme +
    (secret ? replace(secret) : '') +
    before.slice(secret.length) +
    text.slice(pem, value.end)
  );
}

/**
 * Replace the values of the pairs that `pattern` finds whose name is
 * sensitive. `pattern` matches up to the value, with the name in group
 * `name`. Pairs with other names are left as they are, and the scan resumes
 * right after their separator, so a sensitive pair that follows
 * (`state=1&client_secret=…`) is still found.
 */
function replacePairs(
  text: string,
  pattern: RegExp,
  mode: (text: string, index: number) => ValueMode,
  isSensitive: (name: string) => boolean,
  replace: (secret: string) => string
): string {
  let out = '';
  let copied = 0;
  pattern.lastIndex = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const start = pattern.lastIndex;
    const name = match.groups?.['name'] ?? '';
    const sensitive = isSensitive(name);
    // The test is the caller's code, which could scan with this rule too.
    pattern.lastIndex = start;
    if (!sensitive) {
      continue;
    }
    const value = readValue(text, start, mode(text, match.index));
    if (!value) {
      continue;
    }
    out +=
      text.slice(copied, value.start) +
      replaceValue(text, value, replace) +
      text.slice(value.end, value.after);
    copied = value.after;
    pattern.lastIndex = value.after;
  }
  return copied === 0 ? text : out + text.slice(copied);
}

/** One of the forms of name/value pair createNameValueRule finds. */
export type NameValueForm = 'env-line' | 'colon-line' | 'quoted' | 'inline';

/** Options for `createNameValueRule`. */
export interface NameValueRuleOptions {
  /** Whether a name is sensitive. Defaults to `isSensitiveName`. */
  isSensitiveName?: ((name: string) => boolean) | undefined;
  /**
   * Which forms of pair to find (default: all of them). They're always
   * looked for in the order listed below, whatever order they're given in:
   *
   * - `env-line`: `NAME=value` and `NAME: value` lines with an upper-case
   *   name, as printed by `env`, `heroku config` and `.env` files, with an
   *   optional `export`;
   * - `colon-line`: `name: value` lines in any case, also after a log prefix
   *   ending in `]:`;
   * - `quoted`: a quoted value after a name and `:` anywhere: JSON, JSON
   *   inside a JSON string, and util.inspect output;
   * - `inline`: `name=value` pairs anywhere: logfmt, `--token=…` flags,
   *   query strings and form bodies.
   */
  forms?: readonly NameValueForm[] | undefined;
}

/** The forms, in the order they're applied. */
const FORMS: readonly {
  form: NameValueForm;
  source: RegExp;
  mode: (text: string, index: number) => ValueMode;
}[] = [
  // The name must be upper case, as env vars are, so a log line such as
  // `max_tokens=5` is left to the forms below.
  {
    form: 'env-line',
    source:
      /^[ \t]{0,32}(?:export[ \t]{1,8})?(?<name>[A-Z][A-Z0-9_]{0,127})[ \t]{0,64}[=:][ \t]{0,64}(?=[^\r\n])/gm,
    mode: () => 'line',
  },
  // At the start of a line or after a log prefix that ends in `]:`: YAML,
  // prose and prefixed log lines (`app[web.1]: DB_PASSWORD: …`).
  {
    form: 'colon-line',
    source:
      /^[ \t]{0,32}(?:[^\r\n]{0,256}?\]:[ \t]{1,8})?(?<name>[A-Za-z][\w.-]{0,63})[ \t]{0,8}:[ \t]{0,64}(?=[^\r\n])/gm,
    mode: () => 'line',
  },
  // JSON (`"password":"…"`), JSON inside a JSON string
  // (`\"password\":\"…\"`), and util.inspect output (`{ password: '…' }`,
  // `{ 'api-key': '…' }`).
  {
    form: 'quoted',
    source:
      /(?<![\w$\\])(?:(\\?)(["']))?(?<name>[A-Za-z_$][\w.$-]{0,63})\1\2[ \t]{0,8}:[ \t]{0,8}/g,
    mode: () => 'quoted',
  },
  // Logfmt, prefixed log lines (`app[web.1]: SECRET_KEY=…`), CLI flags
  // (`--token=…`), query strings and form bodies. A pair that follows `?`,
  // `&`, `;` or `#`, or starts the text and isn't a flag, is one of a list of
  // parameters, as URL_RULE reads them, so its value also stops at `&`, `;`
  // and `#`.
  {
    form: 'inline',
    source:
      /(?<![\w.-])-{0,2}(?<name>[A-Za-z][\w.-]{0,63})[ \t]{0,8}=[ \t]{0,8}/g,
    mode: (text, index) => {
      if (index === 0) {
        return text.startsWith('-') ? 'bare' : 'query';
      }
      return '?&;#'.includes(text.charAt(index - 1)) ? 'query' : 'bare';
    },
  },
];

/**
 * Build a text rule, for `patterns`, that replaces a value when its name is
 * sensitive (by default, by `isSensitiveName`), in each of the forms of pair
 * that `forms` lists.
 *
 * A quoted value is replaced inside its quotes; an unquoted one on a line of
 * its own runs to the end of the line, so a value with spaces is replaced
 * whole. A value glued to more of the same shell word, such as the `'\''`
 * of an escaped quote, is replaced whole, quotes and all. A value from a PEM private key's BEGIN line on is left to
 * CREDENTIAL_PATTERNS, which replaces the key across lines, so use the two
 * together, this first. The cost stays linear on long input.
 *
 * Throws a RangeError for an unknown form.
 *
 * @example
 * ```typescript
 * const scrubber = new Scrubber({
 *   patterns: [createNameValueRule(), ...CREDENTIAL_PATTERNS],
 * });
 * scrubber.scrubText('DATABASE_URL: postgres://u:p@h/db\nWEB_CONCURRENCY: 2').text;
 * // 'DATABASE_URL: [SCRUBBED]\nWEB_CONCURRENCY: 2'
 *
 * // With your own test for which names are sensitive:
 * createNameValueRule({
 *   isSensitiveName: (name) => isSensitiveName(name) || /_URL$/.test(name),
 * });
 * ```
 */
export function createNameValueRule(
  options: NameValueRuleOptions = {}
): TextRule {
  const isSensitive = options.isSensitiveName ?? isSensitiveName;
  const chosen = options.forms ?? FORMS.map(({ form }) => form);
  for (const form of chosen) {
    if (!FORMS.some((known) => known.form === form)) {
      throw new RangeError(`Unknown name/value form: ${String(form)}`);
    }
  }
  // Each rule has its own RegExps, so rules built separately don't share
  // lastIndex.
  const passes = FORMS.filter(({ form }) => chosen.includes(form)).map(
    ({ source, mode }) => ({
      pattern: new RegExp(source.source, source.flags),
      mode,
    })
  );

  return Object.freeze({
    name: 'name-value',
    apply(text: string, replace: (secret: string) => string): string {
      let out = text;
      for (const { pattern, mode } of passes) {
        out = replacePairs(out, pattern, mode, isSensitive, replace);
      }
      return out;
    },
  });
}
