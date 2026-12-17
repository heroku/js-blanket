import { URL_SERVICES } from './sensitive-names.js';

/**
 * Builds a field pattern for keys whose last word is one of `words`, so the
 * key names a secret rather than something about one: `aws_credentials` and
 * `userOtp` match, while `credential_store`, `sessionCount` and
 * `isSSOEnabled` don't. The word can be followed by one of `qualifiers`
 * (`session_id`, `otpCode`) and a number (`X-Hub-Signature-256`).
 *
 * A word is matched in lower, Capitalized or UPPER case, and starts where a
 * snake, kebab, camel or SCREAMING_SNAKE key starts a word: `basic_auth`,
 * `basicAuth` and `BASIC_AUTH` match, `author` and `rootPath` don't. A word
 * written with a space (`'second factor'`) also matches with `-`, `_` or
 * nothing between its parts.
 */
function lastWord(
  words: readonly string[],
  qualifiers: readonly string[] = []
): RegExp {
  const capitalized = (word: string): string =>
    word.charAt(0).toUpperCase() + word.slice(1);
  const anyCase = (word: string): string =>
    `(?:${word}|${capitalized(word)}|${word.toUpperCase()})`;
  const wordStart = (word: string): string =>
    `(?:(?<![A-Za-z])${word}|${capitalized(word)}|(?<![A-Z])${word.toUpperCase()})`;
  const phrase = (text: string): string => {
    const [first = '', ...rest] = text.split(' ');
    return [wordStart(first), ...rest.map(anyCase)].join('[-_]?');
  };
  const qualifier = qualifiers.length
    ? `(?:[-_]?(?:${qualifiers.map(anyCase).join('|')}))?`
    : '';
  return new RegExp(
    `(?:${words.map(phrase).join('|')})${qualifier}(?:[-_]?\\d{1,8})?$`
  );
}

/**
 * A snake_case key with one of URL_SERVICES, then `_url`, `-url`, `_uri` or
 * `-uri`, in any case: REDIS_URL, redis_tls_url, HEROKU_POSTGRESQL_BLUE_URL,
 * REDISCLOUD_URL, MONGODB_URI. camelCase keys are left to
 * CAMEL_CONNECTION_URL, so redisUrlCount isn't matched.
 */
const SNAKE_CONNECTION_URL = new RegExp(
  `(?:${URL_SERVICES.join('|')})[\\w-]*[-_]ur[il]`,
  'i'
);

/**
 * A camelCase or kebab-case key that ends in Url or Uri and has one of
 * URL_SERVICES as a whole word anywhere before it: redisUrl, primaryRedisUrl,
 * herokuPostgresqlBlueUrl, redis-tls-url, databaseReadUrl, mongodbUri. A
 * longer word that starts with one, such as redisplayUrl, doesn't count.
 */
const CAMEL_CONNECTION_URL = new RegExp(
  '(?:' +
    URL_SERVICES.map(
      (service) =>
        `(?<![A-Za-z])${service}|${service.charAt(0).toUpperCase()}${service.slice(1)}|(?<![A-Z])${service.toUpperCase()}`
    ).join('|') +
    ')(?![a-z])[A-Za-z0-9-]{0,64}(?:Ur[il]|UR[IL]|-ur[il])$'
);

/**
 * Heroku-specific sensitive field patterns
 *
 * Consolidated list of field names and patterns that contain sensitive data in Heroku applications.
 *
 * Use this preset to ensure consistent PII handling across Heroku services.
 *
 * Most entries match any key that contains them, so this also scrubs keys
 * that aren't secrets, such as `tokenizer`, `max_tokens`, `progressToken` and
 * `secretName`. For credentials, prefer `fields: [isSensitiveName]`, which
 * matches by word and covers every name this is meant to.
 *
 * @example
 * ```typescript
 * import { HEROKU_FIELDS } from '@heroku/js-blanket/core/presets';
 * import { Scrubber } from '@heroku/js-blanket';
 *
 * const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
 * const result = scrubber.scrub(data);
 * ```
 */
export const HEROKU_FIELDS: readonly (string | RegExp)[] = Object.freeze([
  // Base substring matches. Field matching is case-insensitive *substring*
  // (see Scrubber.isSensitiveField), so each of these scrubs any key that
  // contains it — `token` covers access_token / oauth_token / secret_token,
  // `secret` covers client_secret / old_secret, `password` covers
  // database_password / confirm_password, and so on.
  'token',
  'secret',
  'password',
  'passwd', // not a substring of "password", so listed separately

  // Authentication & Sessions
  /api[-_]?key/i, // Matches api_key, api-key, apikey (case insensitive)

  // Passwords & Secrets
  /pre[-_]?shared[-_]?key/i, // pre_shared_key, preSharedKey
  /private[-_]?key/i, // TLS/SSH/GPG private keys: private_key, privateKey
  /ssh[-_]?key/i, // ssh_key, sshKey
  'passphrase', // a key's passphrase

  // Headers (case-insensitive)
  /authorization/i,
  /cookie/i,
  'heroku-two-factor-code',
  'heroku-webhook-hmac-sha256', // Heroku webhook signature header

  // Payment
  /payment[-_]?method/i, // payment_method, paymentMethod

  // Infrastructure — credential-bearing URLs. Keys are matched case- AND
  // separator-insensitively, so camelCase / kebab / snake all scrub. This
  // matters because the Platform API returns the snake_case spellings
  // (logplex_url, attach_url), which a camelCase literal would miss.
  // Addon URLs whose value embeds credentials, from the services
  // isSensitiveName uses (URL_SERVICES): REDIS_URL, HEROKU_POSTGRESQL_<COLOR>_URL,
  // DATABASE_URL. kafka_*_url is left out: those are often plain broker lists.
  SNAKE_CONNECTION_URL,
  CAMEL_CONNECTION_URL,
  // Platform API URLs that carry a secret, named by the word right before
  // url: logplex_url (a tokenized log session), resource_url (an add-on's
  // connection URL), attach_url (a `heroku run` rendezvous URL), in any case
  // and with or without a separator. resource_docs_url isn't matched.
  /(?:logplex|resource|attach)[-_]?url/i,
  'connection_string', // Config var whose value embeds credentials
  lastWord(['connection string']), // connectionString, connection-string

  // Credentials, sessions, signatures and one-time codes, matched by the
  // key's last word (see lastWord). These also cover heroku_session_nonce,
  // heroku_user_session, www-sso-session and x-addon-sso.
  lastWord(['credential', 'credentials']), // aws_credentials, gitCredentials
  lastWord(['session'], ['id']), // session, session_id, heroku_user_session
  lastWord(['nonce']), // heroku_session_nonce, postgres_session_nonce
  lastWord(['signature']), // X-Amz-Signature, X-Hub-Signature-256
  lastWord(['saml'], ['request', 'response']), // SAMLResponse
  lastWord(['assertion']), // client_assertion, SAMLAssertion: signed tokens
  lastWord(['auth', 'oauth'], ['code', 'header', 'key']), // basic_auth, OAuth
  lastWord(['otp', 'totp', 'hotp'], ['code']), // otp, userOtp, totp_code
  lastWord(['sso'], ['url']), // x-addon-sso, sso_url
  lastWord(['second factor'], ['code']), // second_factor, secondFactor
  // Not `key` on its own, which would hit cache_key, primary_key, public_key
  lastWord(['access key', 'signing key', 'encryption key', 'master key']),
  lastWord(['config vars']), // config_vars, configVars: every value may be secret
  lastWord(['jwt']), // jwt, mcpJwt, git_jwt; not jwt_expires_at
]);

/**
 * GDPR-relevant PII field patterns
 *
 * Field names that typically contain personally identifiable information (PII)
 * regulated by GDPR (General Data Protection Regulation).
 *
 * Use this preset when handling EU user data to ensure compliance with GDPR requirements.
 *
 * @see {@link https://gdpr.eu/what-is-gdpr/|GDPR Official Documentation}
 *
 * @example
 * ```typescript
 * import { GDPR_FIELDS, HEROKU_FIELDS } from '@heroku/js-blanket/core/presets';
 * import { Scrubber } from '@heroku/js-blanket';
 *
 * // Combine multiple presets
 * const scrubber = new Scrubber({
 *   fields: [...HEROKU_FIELDS, ...GDPR_FIELDS]
 * });
 * ```
 */
export const GDPR_FIELDS: readonly string[] = Object.freeze([
  'email',
  'phone',
  'address',
  'postal_code',
  'ssn',
  'tax_id',
]);

/**
 * PCI-DSS relevant field patterns
 *
 * Field names that typically contain payment card information regulated by
 * PCI-DSS (Payment Card Industry Data Security Standard).
 *
 * Use this preset when handling payment card data to help maintain PCI-DSS compliance.
 *
 * **Important**: This preset helps reduce exposure of sensitive payment data in logs and
 * error reports, but is not a substitute for full PCI-DSS compliance measures.
 *
 * @see {@link https://www.pcisecuritystandards.org/|PCI Security Standards Council}
 *
 * @example
 * ```typescript
 * import { PCI_FIELDS } from '@heroku/js-blanket/core/presets';
 * import { Scrubber } from '@heroku/js-blanket';
 *
 * const scrubber = new Scrubber({
 *   fields: PCI_FIELDS,
 *   patterns: [/\d{4}-\d{4}-\d{4}-\d{4}/g]  // Also scrub card numbers in text
 * });
 * ```
 */
export const PCI_FIELDS: readonly string[] = Object.freeze([
  'card_number',
  'cvv',
  'credit_card',
  'payment_method',
]);

export { isSensitiveName } from './sensitive-names.js';
