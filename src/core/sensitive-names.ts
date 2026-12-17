/**
 * Words that make a name sensitive wherever they appear, unless a qualifier
 * follows (see QUALIFIERS): `SECRET_KEY_BASE`, `apiKey`, `x-api-key`,
 * `client_secret`, `X-Hub-Signature-256`. Includes the one-word spellings of
 * phrases, such as `secretkey` and `configvars`.
 */
const ANY_WORD = new Set([
  'ACCESSKEY',
  'APIKEY',
  'ASSERTION',
  'AUTHCODE',
  'AUTHHEADER',
  'AUTHORIZATION',
  'BEARER',
  'CONFIGVARS',
  'CONNECTIONSTRING',
  'CREDENTIAL',
  'CREDENTIALS',
  'ENCRYPTIONKEY',
  'HMAC',
  'HOTP',
  'JWT',
  'KEY',
  'KEYS',
  'MASTERKEY',
  'NONCE',
  'OAUTHCODE',
  'OTP',
  'PASSPHRASE',
  'PASSWD',
  'PASSWORD',
  'PASSWORDS',
  'PRIVATEKEY',
  'SAML',
  'SECONDFACTOR',
  'SECRET',
  'SECRETKEY',
  'SECRETS',
  'SIGNATURE',
  'SIGNINGKEY',
  'SSO',
  'TOKEN',
  'TOKENS',
  'TOTP',
]);

/** Words before `TOKENS` that make it a count: `MAX_TOKENS`, `totalTokens`. */
const TOKEN_COUNTS = new Set(['MAX', 'MIN', 'NUM', 'TOTAL']);

/**
 * Endings that make a one-word name sensitive: `PGPASSWORD`, `authtoken`,
 * `accesstoken`, `clientsecret`, `gitcredentials`.
 */
const SENSITIVE_ENDINGS = [
  'APIKEY',
  'CREDENTIAL',
  'CREDENTIALS',
  'JWT',
  'PASSWD',
  'PASSWORD',
  'SECRET',
  'TOKEN',
];

/**
 * Words that make a name sensitive only as its last word: `DB_PASS` and
 * `SENTRY_DSN` are sensitive, `PASS_THROUGH` and `SESSION_TIMEOUT` aren't. A
 * bare `PWD` or `PW` isn't, since `PWD` is the shell's working directory.
 */
const LAST_WORD = new Set([
  'AUTH',
  'COOKIE',
  'COOKIES',
  'DSN',
  'OAUTH',
  'PASS',
  'PW',
  'PWD',
  'SALT',
  'SESSION',
  'SESSIONID',
]);

/**
 * Two words that together make a name sensitive, unless a qualifier follows:
 * `connection_string`, `config_vars`, `session_id`, `heroku-two-factor-code`.
 */
const PAIRS = new Set([
  'AUTH CODE',
  'AUTH HEADER',
  'CONFIG VARS',
  'CONNECTION STRING',
  'FACTOR CODE',
  'OAUTH CODE',
  'PAYMENT METHOD',
  'SECOND FACTOR',
  'SESSION ID',
]);

/**
 * Words that, right after a sensitive one, name something about the secret
 * rather than the secret itself: `KEY_COUNT`, `TOKEN_TTL`, `AWS_ACCESS_KEY_ID`,
 * `credential_store`, `jwt_expires_at`. `HEADER` isn't one, since
 * `AUTHORIZATION_HEADER` holds the header's value.
 */
const QUALIFIERS = new Set([
  'COUNT',
  'CREATED',
  'DIR',
  'DISABLED',
  'ENABLED',
  'EXPIRATION',
  'EXPIRES',
  'EXPIRY',
  'FILE',
  'FORMAT',
  'HELPER',
  'ID',
  'IDS',
  'LEN',
  'LENGTH',
  'LIMIT',
  'MANAGER',
  'NAME',
  'PATH',
  'PREFIX',
  'SIZE',
  'STORE',
  'TIMEOUT',
  'TTL',
  'TYPE',
  'UPDATED',
  'VERSION',
]);

/**
 * Services whose connection URLs carry credentials, as RegExp sources in the
 * lower case and camelCase spellings a name can use. A name ending in `URL`
 * or `URI` with a word that contains one of these is sensitive:
 * `DATABASE_URL`, `REDIS_TLS_URL`, `REDISCLOUD_URL`,
 * `HEROKU_POSTGRESQL_BLUE_URL`, `MONGODB_URI`, `redisUrl`, `CLOUDAMQP_URL`,
 * `logplex_url`. HEROKU_FIELDS builds its URL patterns from the same list.
 */
export const URL_SERVICES: readonly string[] = Object.freeze([
  'amqp',
  'attach',
  'click(?:house|House)',
  'database',
  'elastic(?:search|Search)',
  'logplex',
  'memcached?',
  'mongo(?:db|DB)?',
  'my(?:sql|Sql|SQL)',
  'open(?:search|Search)',
  'postgres(?:ql|QL)?',
  'rabbit(?:mq|MQ)?',
  'redis',
  'resource',
  'sso',
]);

/** Whether a word contains one of URL_SERVICES, in any case. */
const URL_SERVICE = new RegExp(URL_SERVICES.join('|'), 'i');

/**
 * Split a name into upper-case words: at `_`, `.`, `-`, whitespace, `[` and
 * `]`, and at camelCase boundaries, including the end of an acronym
 * (`AWSKey`). Trailing digits are dropped from each word, so `TOKEN2` and
 * `DATABASE_URL_2` read as `TOKEN` and `DATABASE_URL`.
 */
function nameWords(name: string): string[] {
  return name
    .slice(0, 256)
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toUpperCase()
    .split(/[_.\-\s[\]]+/)
    .map((word) => word.replace(/\d+$/, ''))
    .filter(Boolean);
}

/**
 * Whether a variable, key or parameter name looks like it holds a credential.
 * The name is split into words (`_`, `.`, `-`, `[`, `]`, whitespace and
 * camelCase boundaries), so `apiKey`, `x-api-key`, `client_secret`,
 * `DATABASE_URL`, `PGPASSWORD` and `user[password]` are sensitive, while
 * `MAX_TOKENS`, `token_type`, `PASSENGERS`, `KEYSPACE`, `public_key`,
 * `AWS_ACCESS_KEY_ID`, `author`, `statusCode` and a bare `url` aren't.
 *
 * It covers the names `HEROKU_FIELDS` scrubs, except where `HEROKU_FIELDS`
 * matches a substring of a longer word (`tokenizer`, `secretary`) or a count
 * (`max_tokens`). Pass it in `fields`, or to `createNameValueRules`.
 *
 * @example
 * ```typescript
 * isSensitiveName('DATABASE_URL'); // true
 * isSensitiveName('accessToken'); // true
 * isSensitiveName('token_type'); // false
 * new Scrubber({ fields: [...HEROKU_FIELDS, isSensitiveName] });
 * ```
 */
export function isSensitiveName(name: string): boolean {
  if (typeof name !== 'string') {
    return false;
  }
  return areSensitiveWords(nameWords(name));
}

/** Whether a name, already split by `nameWords`, is sensitive. */
function areSensitiveWords(words: readonly string[]): boolean {
  const last = words.length - 1;
  return words.some((word, index) => {
    const next = words[index + 1];
    const qualified = next !== undefined && QUALIFIERS.has(next);
    if (index === last && LAST_WORD.has(word)) {
      return !(words.length === 1 && (word === 'PWD' || word === 'PW'));
    }
    if (index === last && (word === 'URL' || word === 'URI')) {
      return words.slice(0, last).some((before) => URL_SERVICE.test(before));
    }
    if (next !== undefined && PAIRS.has(`${word} ${next}`)) {
      const after = words[index + 2];
      return after === undefined || !QUALIFIERS.has(after);
    }
    if (qualified) {
      return false;
    }
    if (ANY_WORD.has(word)) {
      const before = words[index - 1];
      if (before === undefined) {
        return true;
      }
      // A public key isn't a secret, and MAX_TOKENS is a count.
      return (word === 'KEY' || word === 'KEYS') && before === 'PUBLIC'
        ? false
        : !(word === 'TOKENS' && TOKEN_COUNTS.has(before));
    }
    return SENSITIVE_ENDINGS.some(
      (ending) => word.length > ending.length && word.endsWith(ending)
    );
  });
}

/**
 * Words that make a query or form parameter sensitive as its last word, on
 * top of `isSensitiveName`: session cookies passed in a URL (`sid`,
 * `JSESSIONID`), signatures (`sig`), tickets and PKCE verifiers.
 */
const QUERY_LAST_WORD = new Set([
  'JSESSIONID',
  'PHPSESSID',
  'SESSIONID',
  'SID',
  'SIG',
  'TICKET',
  'VERIFIER',
]);

/** Words before `code` that make it a one-time or authorization code. */
const CODE_KINDS = new Set([
  'ACCESS',
  'ACTIVATION',
  'AUTH',
  'AUTHORIZATION',
  'CONFIRMATION',
  'DEVICE',
  'FACTOR',
  'INVITATION',
  'INVITE',
  'LOGIN',
  'MFA',
  'OAUTH',
  'OTP',
  'RESET',
  'SMS',
  'USER',
  'VERIFICATION',
]);

/**
 * Whether a query or form parameter name looks like it holds a credential:
 * `isSensitiveName`, plus `code` on its own or after a word such as `auth`,
 * `device` or `otp` (an OAuth authorization code), `code_verifier`, `sid`,
 * `JSESSIONID`, `ticket` and `sig`. `statusCode`, `code_challenge`, `state`
 * and `max_tokens` aren't.
 *
 * URL_RULE's test for parameter names.
 */
export function isSensitiveQueryName(name: string): boolean {
  if (typeof name !== 'string') {
    return false;
  }
  const words = nameWords(name);
  if (areSensitiveWords(words)) {
    return true;
  }
  const last = words[words.length - 1];
  if (last === undefined) {
    return false;
  }
  if (QUERY_LAST_WORD.has(last)) {
    return true;
  }
  if (last !== 'CODE') {
    return false;
  }
  const before = words[words.length - 2];
  return before === undefined || CODE_KINDS.has(before);
}
