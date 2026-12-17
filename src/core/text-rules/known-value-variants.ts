import type { KnownValueVariant } from './known-values.js';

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

export function variantsOf(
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
