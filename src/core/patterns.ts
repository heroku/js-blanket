import { pemLine } from './pem.js';
import { CODE_KINDS, NOT_SECRET_TOKENS } from './sensitive-names.js';

/**
 * JSON Web Tokens, signed or not (`eyJ….eyJ….`), shared by PII_PATTERNS and
 * CREDENTIAL_PATTERNS. A JWT can start a word or follow up to 64 word
 * characters and dashes at the start of one (`Bearer-eyJ…`, `jwt_eyJ…`), so
 * each run of word characters is scanned from at most a few dozen places and
 * the cost stays linear on input like `eyJ-eyJ-…`. The segments are
 * unbounded, so a JWT of any length is replaced in full when the whole text
 * is scanned. scrubText with `maxLength` scans 16,384 characters past its
 * cut, so a longer JWT that crosses the cut can be kept in part.
 */
const JWT_SOURCE =
  '(?<=(?:^|[^\\w-])[\\w-]{0,64})eyJ[\\w-]+\\.eyJ[\\w-]+\\.[\\w-]*';

/**
 * An OAuth authorization or one-time code parameter: `code` on its own, or
 * after one of URL_RULE's code words (`auth_code`, `deviceCode`,
 * `user[otp_code]`). `error_code`, `statusCode` and `code_challenge` aren't.
 */
const CODE_PARAM_NAME = String.raw`(?:(?:[\w.%[\]-]{0,64}[-_.[])?(?:${[...CODE_KINDS].join('|')})[-_]?)?code`;

/**
 * `token` at the end of a parameter name, unless a word from NOT_SECRET_TOKENS
 * comes right before it: `next_page_token`, `pageToken` and `progressToken`
 * are cursors and IDs, not credentials.
 */
const TOKEN_PARAM_END = String.raw`(?<!(?:${[...NOT_SECRET_TOKENS].join('|')})[-_.]?)token`;

/**
 * The name and value of a secret query or form parameter, shared by the two
 * parameter patterns in CREDENTIAL_PATTERNS.
 */
const SECRET_PARAM_NAME = String.raw`(?:(?:[\w.%[\]-]{0,64}(?:${TOKEN_PARAM_END}|secret(?:[-_]?(?:access[-_]?)?key)?|passw(?:or)?d(?:[-_]?confirm(?:ation)?)?|api[-_]?key|signature|credentials?|verifier)|${CODE_PARAM_NAME})(?:\]|%5D)?|sig)`;
const SECRET_PARAM_VALUE = String.raw`[^\s&#;"'\x60<>()[\]{}]{1,16384}`;

/**
 * The start of a webhook URL's host: a word boundary, or a percent-encoded
 * `/` (`url=https%3A%2F%2Fhooks.slack.com…`).
 */
const WEBHOOK_HOST_START = String.raw`(?:\b|(?<=%2F))`;

/**
 * A `/` in a webhook URL, also as `\/` in JSON-escaped text and as `%2F`
 * percent-encoded.
 */
const WEBHOOK_SLASH = String.raw`(?:\\?\/|%2F)`;

/** A webhook host's optional trailing dot and port: `hooks.slack.com:443`. */
const WEBHOOK_PORT = String.raw`\.?(?::\d{1,5})?`;

/**
 * A pattern for the path of a webhook URL after `prefix`, the host and the
 * start of the path, whose `/`s are WEBHOOK_SLASH. The path is word
 * characters, `-`, `%` (a percent-encoded character) and `/` (or `\/`), and
 * `@` with `at`, so it ends at `?`, `#`, `.`, whitespace, a quote, `\"` and
 * any other character.
 */
function webhookPath(prefix: string, at = false): RegExp {
  return new RegExp(
    String.raw`(?<=${WEBHOOK_HOST_START}${prefix}${WEBHOOK_SLASH})(?:[\w%${at ? '@' : ''}-]|\\?\/){1,16384}`,
    'gi'
  );
}

/**
 * Regex patterns for detecting PII in string content
 */
export const PII_PATTERNS: readonly RegExp[] = Object.freeze([
  // Social Security Numbers (US)
  /\b\d{3}-\d{2}-\d{4}\b/g,

  // Email addresses. Bounded to the lengths RFC 5321 allows, so the cost
  // stays linear on long input.
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b/g,

  // Phone numbers (US format): 555-123-4567, 555.123.4567 or (555) 123-4567.
  // Ten digits with no separators are left alone, since in logs those are
  // far more often Unix timestamps or IDs.
  /(?:\(\d{3}\) ?|\b\d{3}[-.])\d{3}[-.]\d{4}\b/g,

  // JSON Web Tokens (see JWT_SOURCE).
  new RegExp(JWT_SOURCE, 'g'),
]);

/**
 * Regex patterns for credentials in free text, such as error messages and log
 * lines: Heroku API tokens; GitHub, npm, AWS, Slack, Stripe, Anthropic, OpenAI
 * and Salesforce tokens; JWTs; Authorization, Cookie, Set-Cookie, X-Api-Key
 * and Heroku-Two-Factor-Code header values; `Bearer`/`Basic` credentials; the
 * password in a URL; Slack, Discord, Microsoft Teams and Zapier webhook URLs,
 * whose path is the credential; and secret query and form parameters such as
 * `access_token=`, an OAuth `code=` or `code_verifier=`, or
 * `X-Amz-Signature=`. Each pattern matches only the secret, so
 * `Bearer abc123…` becomes `Bearer [SCRUBBED]` and
 * `postgres://user:pass@host` becomes `postgres://[SCRUBBED]@host`. An
 * Authorization value with any scheme other than Bearer or Basic is replaced
 * up to the end of the header value, since its credential can span several
 * parameters (`Digest username="u", response="…"`).
 *
 * The cost stays linear on long input. Every quantifier is bounded except the
 * JWT segments, which keep the cost linear by limiting where a match can start
 * (see JWT_SOURCE). A credential is matched up to 16,384 characters, Node's
 * default maximum HTTP header size, so any credential that fits in a header is
 * replaced in full.
 *
 * Standalone `Bearer`/`Basic` values, with the scheme written `Bearer`,
 * `bearer` or `BEARER` (likewise for Basic), are matched only when they look
 * like a credential: 8 or more characters, and after the first character
 * neither all lowercase nor all uppercase letters. Prose like "Basic size
 * dynos" or "BEARER AUTHENTICATION REQUIRED" is left alone, and so are short
 * values such as `Bearer abc123`; after `Authorization:` any value is
 * replaced.
 * Legacy UUID-format Heroku tokens look like any other ID; redact those by
 * exact value.
 *
 * @example
 * ```typescript
 * import { CREDENTIAL_PATTERNS, Scrubber } from '@heroku/js-blanket';
 *
 * const scrubber = new Scrubber({ patterns: CREDENTIAL_PATTERNS });
 * scrubber.scrub('rediss://:p4ssw0rd@ec2-1-2-3-4.compute-1.amazonaws.com:6379').data;
 * // 'rediss://[SCRUBBED]@ec2-1-2-3-4.compute-1.amazonaws.com:6379'
 * ```
 */
export const CREDENTIAL_PATTERNS: readonly RegExp[] = Object.freeze([
  // The body of a PEM private key: PKCS#1, PKCS#8, encrypted, EC, OpenSSH or
  // PGP. The BEGIN line is kept so the text still says what was there; the
  // body and the END line are replaced. A key cut off before its END line is
  // replaced to the end of its base64. The body may be JSON-escaped (`\\n`)
  // or split across lines by util.inspect (`'…\\n' +`).
  new RegExp(
    String.raw`(?<=${pemLine('BEGIN')})(?:[\w\s+/=:,\\']|-(?!----)){1,16384}(?:${pemLine('END')})?`,
    'g'
  ),

  // Authorization header values, in header, JSON, or object-literal form:
  // `Authorization: Bearer x`, `"authorization":"x"` or `authorization: 'x'`.
  //
  // A Bearer or Basic credential is a single token, so the scheme is kept and
  // only the token is replaced. The token stops at whitespace, a quote, or the
  // punctuation that can follow it in text, such as `)`, `]`, `>` or `&`.
  /(?<=\bauthorization["']?\s{0,8}[:=]\s{0,8}["']?(?:bearer|basic)\s{1,8})[^\s"'`,;()[\]<>{}&]{1,16384}/gi,

  // Any other value is replaced up to the end of the header value: the closing
  // quote of a quoted value, or for an unquoted value the end of the line or a
  // closing `)`, `]`, `>`, `}` or `&`. That covers parameterized schemes such
  // as `Digest username="u", response="…"`. The scheme word is kept for
  // Digest, Negotiate, NTLM, OAuth and Token, and replaced along with the
  // value for any other scheme. One pattern per quoting style: double-quoted,
  // single-quoted, unquoted.
  /(?<=\bauthorization["']?\s{0,8}[:=]\s{0,8}"(?:(?:digest|negotiate|ntlm|oauth|token)\s{1,8})?)(?!(?:bearer|basic|digest|negotiate|ntlm|oauth|token)\s)(?:\\.|[^"\\\r\n]){1,16384}/gi,
  /(?<=\bauthorization["']?\s{0,8}[:=]\s{0,8}'(?:(?:digest|negotiate|ntlm|oauth|token)\s{1,8})?)(?!(?:bearer|basic|digest|negotiate|ntlm|oauth|token)\s)(?:\\.|[^'\\\r\n]){1,16384}/gi,
  /(?<=\bauthorization["']?\s{0,8}[:=]\s{0,8}(?:(?:digest|negotiate|ntlm|oauth|token)\s{1,8})?)(?![\s"'])(?!(?:bearer|basic|digest|negotiate|ntlm|oauth|token)\s)(?:"[^"\r\n]{0,16384}"|[^\r\n"'()[\]<>{}&]){1,16384}/gi,

  // Cookie, Set-Cookie, X-Api-Key and Heroku-Two-Factor-Code values, in the
  // same three forms as Authorization. The whole value is replaced, so a
  // Cookie header with several cookies is replaced in full. One pattern per
  // quoting style: double-quoted, single-quoted, an array of quoted values
  // (how Node gives Set-Cookie: `'set-cookie': [ 'sid=…; Path=/' ]`), and
  // unquoted. Each skips the others' replacements, so scrubbing twice gives
  // the same text.
  /(?<=\b(?:cookie|x-api-key|heroku-two-factor-code)["']?\s{0,8}[:=]\s{0,8}")(?:\\.|[^"\\\r\n]){1,16384}/gi,
  /(?<=\b(?:cookie|x-api-key|heroku-two-factor-code)["']?\s{0,8}[:=]\s{0,8}')(?:\\.|[^'\\\r\n]){1,16384}/gi,
  /(?<=\b(?:cookie|x-api-key|heroku-two-factor-code)["']?\s{0,8}[:=]\s{0,8}\[)(?=\s{0,8}["'])[^\]]{1,16384}/gi,
  // An unquoted Cookie or Set-Cookie value runs to the end of the line, or to
  // a `"` that doesn't start a quoted cookie value (`sid="…"`), since that
  // ends the JSON string the header is in. Cookie values can hold quotes,
  // brackets and other patterns' replacements (`email=[SCRUBBED]`), so
  // stopping at those would leak the cookies after them. A value that starts
  // with a replacement (`[SCRUBBED]; sid=…`) is still replaced in full; one
  // that is only the Scrubber's replacement is left as it is (see Scrubber).
  /(?<=\bcookie["']?\s{0,8}:\s{0,8})(?:\[[A-Z]{1,32}\]|(?=[^\s"'[]))(?:(?<==)"[^"\r\n]{0,16384}"|[^\r\n"]){0,16384}/gi,
  // `cookie=` is a parameter or a logfmt field rather than a header, so its
  // value stops at whitespace, `&` or `"`, and the rest of a log line
  // (`set-cookie=none status=500 request_id=abc`) is kept. A space after `;`
  // doesn't stop it, so `cookie=sid=abc; csrf=def` is replaced in full.
  /(?<=\bcookie["']?\s{0,8}=\s{0,8})(?:\[[A-Z]{1,32}\]|(?=[^\s"'[&]))(?:;[ \t]{1,8}|[^\s"&]){0,16384}/gi,
  /(?<=\b(?:x-api-key|heroku-two-factor-code)["']?\s{0,8}[:=]\s{0,8})(?![\s"'])(?:"[^"\r\n]{0,16384}"|[^\r\n"'()[\]<>{}&]){1,16384}/gi,

  // Standalone Bearer values, up to the next whitespace, quote, backslash or
  // `<` `>`, so a token with characters outside RFC 6750's set is replaced
  // whole. The value doesn't end in punctuation such as `.` `,` or `)`, so
  // the end of a sentence is kept. The two lookaheads skip values that are
  // all lowercase or all uppercase letters after the first character, not
  // counting trailing punctuation, which are words rather than credentials.
  /(?<=\b(?:[Bb]earer|BEARER)\s{1,8})(?!\[)(?=[^\s"'\\<>][a-z]{0,16384}(?:[^\s"'\\<>a-z.,;:!?)\]}]|[.,;:!?)\]}]{1,16384}[^\s"'\\<>.,;:!?)\]}]))(?=[^\s"'\\<>][A-Z]{0,16384}(?:[^\s"'\\<>A-Z.,;:!?)\]}]|[.,;:!?)\]}]{1,16384}[^\s"'\\<>.,;:!?)\]}]))[^\s"'\\<>]{7,16383}[^\s"'\\<>.,;:!?)\]}]/g,

  // Standalone Basic values (base64 of user:password).
  /(?<=\b(?:[Bb]asic|BASIC)\s{1,8})(?=[A-Za-z\d+/][a-z]{0,16384}[A-Z\d+/=])(?=[A-Za-z\d+/][A-Z]{0,16384}[a-z\d+/=])[A-Za-z\d+/]{8,16384}={0,2}/g,

  // The userinfo of a URL with a password, including an empty username
  // (`rediss://:password@host`) and a password with an unencoded `/` or `@`:
  // everything up to the last `@` before whitespace, a quote, or `<`/`>` is
  // redacted, so the match stays inside one JSON string or quoted value. That
  // over-redacts a URL with a port and an `@` in its path
  // (`https://host:443/u/a@b.com`), which is rare in error text. The search
  // for the `@` also stops at the next `://`, so text with many URLs and no
  // `@` costs one pass rather than 4,096 characters per URL.
  /(?<=\b[a-z][\d+.a-z-]{0,31}:\/\/)[^\s/?#@:]{0,256}:(?:(?!:\/\/)[^\s"'<>]){0,4096}(?=@)/gi,

  // The value of a query, fragment or form parameter whose name ends in
  // token, secret, secret key, password, passwd, password confirmation, api
  // key, signature, credential or verifier, is an OAuth or one-time code (see
  // CODE_PARAM_NAME), or is `sig`: `?access_token=…`, `#id_token=…`,
  // `?code=…`, `&code_verifier=…`, `&X-Amz-Signature=…`, `user[password]=…`,
  // or a form body `password=…&user=…`. Names that only start with one, like
  // `max_tokens` or `token_type`, are left alone, and so are pagination and
  // progress tokens (`next_page_token`, `pageToken`, `progressToken`). The name must start the
  // text or follow `?`, `#`, `&` or `;`, so `DATABASE_PASSWORD=…` in prose is
  // left alone. The value stops at the next separator, whitespace, quote or
  // bracket.
  new RegExp(
    `(?<=(?:^|[?#&;])${SECRET_PARAM_NAME}=)${SECRET_PARAM_VALUE}`,
    'gi'
  ),
  // A form body inside other text (`request body: password=…&user=u`). After
  // whitespace, a quote or `(`, a name counts as a parameter only when an `&`
  // follows its value, so `the token=value form` and `DATABASE_PASSWORD=…` in
  // prose are still left alone, and so is a body with a single parameter. The
  // value can't hold any of those start characters, so each one is scanned at
  // most once and the cost stays linear.
  new RegExp(
    `(?<=[\\s"'(]${SECRET_PARAM_NAME}=)${SECRET_PARAM_VALUE}(?=&)`,
    'gi'
  ),

  // JSON Web Tokens (see JWT_SOURCE).
  new RegExp(JWT_SOURCE, 'g'),

  // Third-party tokens with a known prefix: GitHub (`ghp_`, `gho_`, `ghu_`,
  // `ghs_`, `ghr_`, `github_pat_`), npm (`npm_`), AWS access key IDs
  // (`AKIA`, `ASIA`), Slack (`xoxb-` and the other `xox?-` kinds), Stripe
  // secret and restricted keys (`sk_live_`, `rk_test_` and so on), and
  // Anthropic and OpenAI API keys (`sk-ant-`, `sk-proj-`).
  /\b(?:gh[oprsu]_[A-Za-z\d]{36,255}|github_pat_\w{22,255}|npm_[A-Za-z\d]{36,255}|(?:AKIA|ASIA)[A-Z\d]{16}\b|xox[abeoprs]-[A-Za-z\d-]{10,255}|[rs]k_(?:live|test)_[A-Za-z\d]{16,255}|sk-(?:ant|proj)-[\w-]{20,16384})/g,

  // Webhook URLs whose path is the credential, since anyone with the URL can
  // post through it:
  // - Slack: `hooks.slack.com/services/…`, `/workflows/`, `/triggers/` and a
  //   slash command's `/commands/` response URL, also on `hooks.slack-gov.com`
  // - Discord: `discord.com/api/webhooks/<id>/<token>`, also on
  //   discordapp.com, `ptb.` and `canary.`, and with an API version
  // - Microsoft Teams incoming webhooks: `<tenant>.webhook.office.com/webhookb2/…`
  //   and `/webhook/…`, the older `outlook.office.com/webhook/…`, and the
  //   `office365.com` and US government `.us` hosts
  // - Zapier: `hooks.zapier.com/hooks/catch/…` and `/hooks/standard/…`
  // The host and the start of the path are kept and the rest of the path is
  // replaced (see webhookPath), so `?wait=true` and the end of a sentence are
  // kept. A URL that's JSON-escaped (`https:\/\/hooks.slack.com\/…`) or
  // percent-encoded (`?url=https%3A%2F%2Fhooks.slack.com%2F…`), or has a port,
  // is matched too. Webhook URLs that carry the secret in a parameter instead,
  // such as Google Chat's `&token=` and Power Automate's `&sig=`, are covered
  // by the parameter patterns above. Other webhook URLs, such as the endpoint
  // of a Heroku app webhook, are only an address and are left alone.
  webhookPath(
    String.raw`hooks\.slack(?:-gov)?\.com${WEBHOOK_PORT}${WEBHOOK_SLASH}(?:services|workflows|triggers|commands)`
  ),
  webhookPath(
    String.raw`(?:(?:canary|ptb)\.)?discord(?:app)?\.com${WEBHOOK_PORT}${WEBHOOK_SLASH}api${WEBHOOK_SLASH}(?:v\d{1,2}${WEBHOOK_SLASH})?webhooks`
  ),
  webhookPath(
    String.raw`(?:[\w-]{1,63}\.webhook|outlook)\.office(?:365)?\.(?:com|us)${WEBHOOK_PORT}${WEBHOOK_SLASH}webhook(?:b?2)?`,
    true
  ),
  webhookPath(
    String.raw`hooks\.zapier\.com${WEBHOOK_PORT}${WEBHOOK_SLASH}hooks${WEBHOOK_SLASH}(?:catch|standard)`
  ),

  // Salesforce session IDs: the org ID, `!`, then the session secret. The org
  // ID is kept.
  /(?<=\b00D[A-Za-z\d]{12,15}!)[\w.]{20,16384}/g,

  // Heroku API tokens. No leading \b: a token right after an ANSI color code
  // (`\x1b[1mHRKU-…`) has no word boundary before it. Listed last so the
  // Authorization patterns above see the token itself, not a replacement.
  /HRKU-[\w-]{1,16384}/g,
]);

export { createNameValueRule } from './text-rules/name-value.js';
export type { NameValueRuleOptions } from './text-rules/name-value.js';
export { URL_RULE } from './text-rules/url.js';
export { createKnownValuesRule } from './text-rules/known-values.js';
export type { KnownValuesRuleOptions } from './text-rules/known-values.js';
export {
  HOME_PATH_PATTERNS,
  createLocalPathRule,
} from './text-rules/local-paths.js';
export type { LocalPathRuleOptions } from './text-rules/local-paths.js';
