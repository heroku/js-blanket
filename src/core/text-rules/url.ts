import { isSensitiveQueryName } from '../sensitive-names.js';
import { pemStart } from '../pem.js';
import type { TextRule } from '../types.js';

/**
 * A query, fragment or form parameter: a name of up to 64 characters at the
 * start of the text or after `?`, `&`, `;` or `#`, then `=` and its value.
 * The value stops at the next separator, whitespace, quote or bracket, like
 * the parameter patterns in CREDENTIAL_PATTERNS, so a value that is already
 * the replacement (`[SCRUBBED]`) doesn't match.
 */
const PARAMETER =
  /(?<=^|[?&;#])([\w.~%+[\]-]{1,64})=([^\s&#;"'`<>()[\]{}]{1,16384})/g;

/**
 * The username of a URL with no password (`https://user@host`). A URL with
 * a password (`user:pass@host`) is left to CREDENTIAL_PATTERNS, which
 * replaces the username and password together.
 */
const USERNAME =
  /(?<=\b[a-z][\d+.a-z-]{0,31}:\/\/)[^\s/?#@:"'`<>]{1,256}(?=@)/gi;

/** A parameter name, percent- and `+`-decoded where it can be. */
function decodeName(name: string): string {
  if (!/[%+]/.test(name)) {
    return name;
  }
  try {
    return decodeURIComponent(name.replace(/\+/g, ' '));
  } catch {
    return name;
  }
}

/**
 * A text rule for secrets in URLs and form bodies, for `patterns`. It
 * replaces:
 *
 * - the value of each query, fragment or form parameter whose name
 *   `isSensitiveName` says is sensitive, or that is a credential in a query
 *   string: `code` on its own or after a word such as `auth`, `device` or
 *   `otp` (an OAuth authorization code), `code_verifier`, `sid`,
 *   `JSESSIONID`, `ticket` or `sig`. So `?access_token=…`, `#id_token=…`,
 *   `&code=…`, `&X-Amz-Signature=…`, `user%5Bpassword%5D=…` and a form body
 *   `password=…&user=…` are replaced, while `?page=2`, `&state=…`,
 *   `&statusCode=…` and `&code_challenge=…` are kept;
 * - the username of a URL with no password, `https://[SCRUBBED]@host`.
 *
 * The rest of the URL is kept as it was written: it isn't parsed or
 * re-encoded, so the text stays readable and `[SCRUBBED]` isn't turned into
 * `%5BSCRUBBED%5D`. A password in a URL (`user:pass@host`) is replaced by
 * CREDENTIAL_PATTERNS; use both, URL_RULE first. A value from a PEM private
 * key's BEGIN line on is left to CREDENTIAL_PATTERNS too.
 *
 * A parameter counts where its name starts the text or follows `?`, `&`, `;`
 * or `#`, so in free text `DATABASE_PASSWORD=…` is left to other rules. The
 * cost stays linear on long input.
 *
 * @example
 * ```typescript
 * const scrubber = new Scrubber({
 *   patterns: [URL_RULE, ...CREDENTIAL_PATTERNS],
 * });
 * scrubber.scrubText('GET /callback?code=abc123&state=xyz').text;
 * // 'GET /callback?code=[SCRUBBED]&state=xyz'
 * ```
 */
export const URL_RULE: TextRule = Object.freeze({
  name: 'url',
  apply(text: string, replace: (secret: string) => string): string {
    return text
      .replace(
        PARAMETER,
        (
          pair: string,
          name: string,
          value: string,
          offset: number,
          whole: string
        ) => {
          if (!isSensitiveQueryName(decodeName(name))) {
            return pair;
          }
          // A PEM key is left to CREDENTIAL_PATTERNS, which needs its BEGIN
          // line to find the body.
          const start = offset + name.length + 1;
          const pem = pemStart(whole, start, start + value.length);
          if (pem === -1) {
            return `${name}=${replace(value)}`;
          }
          return pem === start
            ? pair
            : `${name}=${replace(value.slice(0, pem - start))}${value.slice(pem - start)}`;
        }
      )
      .replace(USERNAME, replace);
  },
});
