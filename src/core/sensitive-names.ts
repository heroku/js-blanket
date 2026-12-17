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
  'AUTHKEY',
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

/**
 * Words before `TOKENS` that make it a count, as of an LLM's usage:
 * `MAX_TOKENS`, `totalTokens`, `input_tokens`, `cache_read_input_tokens`.
 */
const TOKEN_COUNTS = new Set([
  'CACHED',
  'COMPLETION',
  'CONTEXT',
  'GENERATED',
  'INPUT',
  'MAX',
  'MIN',
  'NUM',
  'OUTPUT',
  'PROMPT',
  'REASONING',
  'REMAINING',
  'TOTAL',
  'USAGE',
]);

/** Words after `TOKENS` that make it a count: `tokens_used`. */
const TOKEN_COUNTS_AFTER = new Set(['REMAINING', 'USED']);

/**
 * Words before `KEY` or `KEYS` that make it something other than a secret:
 * `public_key`, `cache_key`, `primary_key`, `idempotency_key`.
 */
const NOT_SECRET_KEYS = new Set([
  'CACHE',
  'COMPOSITE',
  'DEDUP',
  'DEDUPE',
  'FOREIGN',
  'HASH',
  'IDEMPOTENCY',
  'OBJECT',
  'PARTITION',
  'PRIMARY',
  'PUBLIC',
  'RANGE',
  'ROUTING',
  'SORT',
  'TRANSLATION',
  'UNIQUE',
]);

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
 * Words that make a name sensitive only as its last word, or followed by one
 * of HOLDERS: `DB_PASS`, `SENTRY_DSN`, `cookie_value` and a `JSESSIONID`
 * cookie are sensitive, `PASS_THROUGH` and `SESSION_TIMEOUT` aren't. A bare
 * `PWD` or `PW` isn't, since `PWD` is the shell's working directory.
 */
const LAST_WORD = new Set([
  'AUTH',
  'COOKIE',
  'COOKIES',
  'DSN',
  'JSESSIONID',
  'OAUTH',
  'PASS',
  'PHPSESSID',
  'PW',
  'PWD',
  'SALT',
  'SESSION',
  'SESSIONID',
]);

/**
 * Last words that, after one of LAST_WORD, name what holds its value:
 * `cookie_value`, `setCookieHeader`, `cookie_jar`, `session_data`.
 */
const HOLDERS = new Set([
  'DATA',
  'HEADER',
  'HEADERS',
  'JAR',
  'RAW',
  'STRING',
  'VALUE',
  'VALUES',
]);

/**
 * Two words that together make a name sensitive, unless a qualifier follows:
 * `connection_string`, `config_vars`, `session_id`, `heroku-two-factor-code`,
 * `payment_methods`, and a PKCE or OAuth 1.0 verifier (`code_verifier`,
 * `oauth_verifier`). A bare `verifier` is a sensitive name only in a query
 * string (isSensitiveQueryName), since elsewhere it often names an algorithm.
 */
const PAIRS = new Set([
  'AUTH CODE',
  'AUTH CODES',
  'AUTH HEADER',
  'AUTH HEADERS',
  'CODE VERIFIER',
  'CONFIG VARS',
  'CONNECTION STRING',
  'CONNECTION STRINGS',
  'FACTOR CODE',
  'FACTOR CODES',
  'OAUTH CODE',
  'OAUTH CODES',
  'OAUTH VERIFIER',
  'PAYMENT METHOD',
  'PAYMENT METHODS',
  'SECOND FACTOR',
  'SESSION ID',
  'SESSION IDS',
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
 * lower case, camelCase and snake_case spellings a name can use. A name ending in `URL`
 * or `URI` with a word, or two words run together, that contains one of
 * these is sensitive: `DATABASE_URL`, `REDIS_TLS_URL`, `REDISCLOUD_URL`,
 * `HEROKU_POSTGRESQL_BLUE_URL`, `MONGODB_URI`, `redisUrl`, `CLOUDAMQP_URL`,
 * `openSearchUrl`. HEROKU_FIELDS builds its URL patterns from the same list.
 */
export const URL_SERVICES: readonly string[] = Object.freeze([
  'amqp',
  'click[-_]?(?:house|House)',
  'database',
  'elastic[-_]?(?:search|Search)',
  'memcached?',
  'mongo(?:db|DB)?',
  'my(?:sql|Sql|SQL)',
  'open[-_]?(?:search|Search)',
  'postgres(?:ql|QL)?',
  'rabbit(?:mq|MQ)?',
  'redis',
]);

/** Whether a word contains one of URL_SERVICES, in any case. */
const URL_SERVICE = new RegExp(URL_SERVICES.join('|'), 'i');

/**
 * Heroku URLs that carry a secret, named by the word right before `URL`:
 * `logplex_url` (a log session), `resource_url` (an add-on's connection
 * URL), `attach_url` (a `heroku run` rendezvous URL), `sso_url`.
 */
const SECRET_URLS = new Set(['ATTACH', 'LOGPLEX', 'RESOURCE', 'SSO']);

/** URL words, as the last word of a name. */
const URL_WORDS = new Set(['URI', 'URIS', 'URL', 'URLS']);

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
 * `MAX_TOKENS`, `input_tokens`, `token_type`, `PASSENGERS`, `KEYSPACE`,
 * `public_key`, `cache_key`, a bare `key`, `AWS_ACCESS_KEY_ID`, `author`,
 * `statusCode` and a bare `url` aren't.
 *
 * It matches by word where `HEROKU_FIELDS` matches by substring, so the two
 * differ: `HEROKU_FIELDS` scrubs `tokenizer`, `secretary` and `max_tokens`,
 * and this doesn't; this covers `stripe_key`, `SENTRY_DSN` and `DB_PASS`,
 * which `HEROKU_FIELDS` doesn't. Pass it in `fields`, or to
 * `createNameValueRule`.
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
  return remember(verdicts, name, () => areSensitiveWords(nameWords(name)));
}

/**
 * Names are few and repeat (`status`, `request_id`), and splitting one costs
 * more than looking it up, so verdicts are kept. The cache is emptied when it
 * fills, which bounds the memory a stream of distinct names can hold.
 */
const MAX_REMEMBERED = 1024;
const verdicts = new Map<string, boolean>();

function remember(
  cache: Map<string, boolean>,
  name: string,
  compute: () => boolean
): boolean {
  let verdict = cache.get(name);
  if (verdict === undefined) {
    verdict = compute();
    if (cache.size >= MAX_REMEMBERED) {
      cache.clear();
    }
    cache.set(name, verdict);
  }
  return verdict;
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
    if (index === last - 1 && LAST_WORD.has(word) && HOLDERS.has(next ?? '')) {
      return true;
    }
    if (index === last && URL_WORDS.has(word)) {
      const before = words.slice(0, last);
      return (
        SECRET_URLS.has(before[before.length - 1] ?? '') ||
        before.some(
          (one, at) =>
            URL_SERVICE.test(one) ||
            URL_SERVICE.test(one + (before[at + 1] ?? ''))
        )
      );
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
      if (word === 'KEY' || word === 'KEYS') {
        // A bare `key` is too often a map key, and cache_key isn't a secret.
        return before !== undefined && !NOT_SECRET_KEYS.has(before);
      }
      if (word === 'TOKENS') {
        // max_tokens, input_tokens and tokens_used are counts.
        return !(
          (before !== undefined && TOKEN_COUNTS.has(before)) ||
          (next !== undefined && TOKEN_COUNTS_AFTER.has(next))
        );
      }
      return true;
    }
    return SENSITIVE_ENDINGS.some(
      (ending) => word.length > ending.length && word.endsWith(ending)
    );
  });
}

/**
 * Words that make a query or form parameter sensitive as its last word, on
 * top of `isSensitiveName`: a session ID passed in a URL (`sid`), signatures
 * (`sig`), tickets and verifiers.
 */
const QUERY_LAST_WORD = new Set(['SID', 'SIG', 'TICKET', 'VERIFIER']);

/**
 * Words before `code` that make it a one-time or authorization code. The
 * secret parameter patterns in CREDENTIAL_PATTERNS use them too.
 */
export const CODE_KINDS: ReadonlySet<string> = new Set([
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
 * `isSensitiveName`, plus a bare `key` (an API key, as in `?key=`), `code` on
 * its own or after a word such as `auth`, `device` or `otp` (an OAuth
 * authorization code), a bare `verifier`, `sid`, `ticket` and `sig`.
 * `statusCode`, `code_challenge`, `state`
 * and `max_tokens` aren't.
 *
 * URL_RULE's test for parameter names.
 */
export function isSensitiveQueryName(name: string): boolean {
  if (typeof name !== 'string') {
    return false;
  }
  return remember(queryVerdicts, name, () => isQueryNameWords(nameWords(name)));
}

const queryVerdicts = new Map<string, boolean>();

function isQueryNameWords(words: readonly string[]): boolean {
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
  if (words.length === 1 && (last === 'KEY' || last === 'KEYS')) {
    // ?key= is how many APIs take an API key.
    return true;
  }
  if (last !== 'CODE') {
    return false;
  }
  const before = words[words.length - 2];
  return before === undefined || CODE_KINDS.has(before);
}
