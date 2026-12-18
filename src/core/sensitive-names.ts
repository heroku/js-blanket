/**
 * Words that make a name sensitive wherever they appear, unless a qualifier
 * follows (see QUALIFIERS): `SECRET_KEY_BASE`, `apiKey`, `x-api-key`,
 * `client_secret`, `X-Hub-Signature-256`. Includes the one-word spellings of
 * phrases, such as `authcode` and `configvars`.
 */
const ANY_WORD = new Set([
  'ASSERTION',
  'AUTHCODE',
  'AUTHHEADER',
  'AUTHORIZATION',
  'BEARER',
  'CONFIGVARS',
  'CONNECTIONSTRING',
  'CREDENTIAL',
  'CREDENTIALS',
  'HMAC',
  'HOTP',
  'JWT',
  'KEY',
  'KEYS',
  'NONCE',
  'OAUTHCODE',
  'OTP',
  'PASSPHRASE',
  'PASSWD',
  'PASSWORD',
  'PASSWORDS',
  'SAML',
  'SECONDFACTOR',
  'SECRET',
  'SECRETS',
  'SIGNATURE',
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

/**
 * Words before `TOKEN` or `TOKENS` that make it an opaque ID rather than a
 * credential: MCP's `progressToken`, pagination's `nextToken` and
 * `page_token`, .NET's `cancellationToken`, an `idempotency_token`. The secret
 * parameter patterns in CREDENTIAL_PATTERNS use them too.
 */
export const NOT_SECRET_TOKENS: ReadonlySet<string> = new Set([
  'CANCELLATION',
  'CONTINUATION',
  'IDEMPOTENCY',
  'NEXT',
  'PAGE',
  'PAGINATION',
  'PROGRESS',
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
 * Secret words that a one-word name can end in, such as the `PASSWORD` in
 * `PGPASSWORD` or the `TOKENS` in `refreshtokens`. The ending is split off,
 * and the name is sensitive if it would be with the two spaced: `PGPASSWORD`
 * reads as `PG_PASSWORD`, so it is, and `maxtokens` reads as `max_tokens`, a
 * count, so it isn't. See endsSensitively.
 *
 * `KEY` covers the compound key words too: `stripeapikey` reads as
 * `stripeapi_key`. NOT_SECRET_KEYS and NOT_RUN_TOGETHER keep `cachekey`,
 * `publickey` and `monkey` from reading as secrets.
 *
 * Each one must also be in ANY_WORD or LAST_WORD, or splitting it off can't
 * make a name sensitive. The other LAST_WORD words aren't endings, since too
 * many ordinary words end in them: `bypass`, `oauth`, `possession`.
 */
const SENSITIVE_ENDINGS = [
  'AUTHORIZATION',
  'COOKIE',
  'COOKIES',
  'CREDENTIAL',
  'CREDENTIALS',
  'DSN',
  'JWT',
  'KEY',
  'KEYS',
  'OTP',
  'PASSPHRASE',
  'PASSWD',
  'PASSWORD',
  'PASSWORDS',
  'SALT',
  'SECRET',
  'SECRETS',
  'TOKEN',
  'TOKENS',
];

/**
 * Words before an ending that change what it means: `max` and `input` make
 * `tokens` a count, `next` and `page` make `token` a cursor, and `cache` and
 * `public` make `key` something other than a secret. Longest first, so the
 * longest match is split off.
 */
const ENDING_CONTEXTS = [
  ...TOKEN_COUNTS,
  ...NOT_SECRET_TOKENS,
  ...NOT_SECRET_KEYS,
].sort((a, b) => b.length - a.length);

/**
 * Words that end in one of SENSITIVE_ENDINGS but aren't secrets, and their
 * plurals, which aren't split: `hotkey`, `monkey`, `basalt`, `Valkey`,
 * `iovalkey`, `pubkey`, the `rekeys` in `BASTION_REKEYS_AFTER` and the
 * `allkeys` in `allkeys-lru`. They must match the whole word, since
 * `securekey` ends in `rekey`.
 */
const NOT_RUN_TOGETHER = new Set([
  'ALLKEY',
  'BASALT',
  'DONKEY',
  'EDGEKEY',
  'HOCKEY',
  'HOTKEY',
  'IOVALKEY',
  'JOCKEY',
  'LACKEY',
  'MONKEY',
  'PUBKEY',
  'REKEY',
  'TURKEY',
  'TURNKEY',
  'VALKEY',
  'WHISKEY',
]);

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
 * `cookie_value`, `setCookieHeader`, `cookie_jar`, `session_data`. A hash
 * counts, since a password's hash can be cracked offline: `pass_hash`, and
 * `passwordhash` like `password_hash`.
 */
const HOLDERS = new Set([
  'DATA',
  'HASH',
  'HASHES',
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
 * `connection_string`, `config_vars`, `session_id`, `payment_methods`, and a PKCE or OAuth 1.0 verifier (`code_verifier`,
 * `oauth_verifier`). A bare `verifier` is a sensitive name only in a query
 * string (isSensitiveQueryName), since elsewhere it often names an algorithm.
 */
const PAIRS = new Set([
  'AUTH HEADER',
  'AUTH HEADERS',
  'CODE VERIFIER',
  'CONFIG VARS',
  'CONNECTION STRING',
  'CONNECTION STRINGS',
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
 * `credential_store`, `jwt_expires_at`, `signature_algorithm`, `secretRef`,
 * `ssh_key_fingerprint`, and an OAuth `token_url` or
 * `authorization_endpoint`. `HEADER` isn't one, since `AUTHORIZATION_HEADER`
 * holds the header's value. A URL that carries a secret, such as
 * `DATABASE_URL` or `logplex_url`, is matched by its own rule.
 */
const QUALIFIERS = new Set([
  'ALG',
  'ALGORITHM',
  'CHANGED',
  'COUNT',
  'CREATED',
  'DIR',
  'DISABLED',
  'ENABLED',
  'ENDPOINT',
  'EXPIRATION',
  'EXPIRES',
  'EXPIRY',
  'FILE',
  'FINGERPRINT',
  'FORMAT',
  'HELPER',
  'ID',
  'IDS',
  'LAST',
  'LEN',
  'LENGTH',
  'LIMIT',
  'MANAGER',
  'METHOD',
  'NAME',
  'PATH',
  'POLICY',
  'PREFIX',
  'REF',
  'REFS',
  'REQUIRED',
  'RESET',
  'SIZE',
  'STORE',
  'TIMEOUT',
  'TTL',
  'TYPE',
  'UPDATED',
  'URI',
  'URIS',
  'URL',
  'URLS',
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

/**
 * First words that make a name a yes-or-no flag rather than a value:
 * `has_password`, `isSecret`, `requiresToken`.
 */
const FLAG_STARTS = new Set([
  'ALLOW',
  'ALLOWS',
  'CAN',
  'HAS',
  'IS',
  'REQUIRE',
  'REQUIRES',
  'SHOULD',
]);

/** URL words, as the last word of a name. */
const URL_WORDS = new Set(['URI', 'URIS', 'URL', 'URLS']);

/**
 * Words before `code` that make it a one-time or authorization code:
 * `auth_code`, `mfaCode`, `heroku-two-factor-code`, `verification_code`.
 * The secret parameter patterns in CREDENTIAL_PATTERNS use them too.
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
 * `statusCode` and a bare `url` aren't. Run-together names (`sshprivatekey`,
 * `redisurl`, `tokenvalue`) and one-time codes (`mfa_code`, `auth_code`) are
 * sensitive; OAuth endpoints (`token_url`), pagination and progress tokens
 * (`next_page_token`, `progressToken`), flags (`has_password`) and names for
 * something about a secret (`password_policy`, `secret_ref`) aren't.
 *
 * It matches by word where `HEROKU_FIELDS` matches by substring, so the two
 * differ: `HEROKU_FIELDS` scrubs `tokenizer`, `secretary`, `max_tokens` and
 * `progressToken`, and this doesn't; this covers `stripe_key`, `SENTRY_DSN`,
 * `DB_PASS` and `mfa_code`, which `HEROKU_FIELDS` doesn't. It covers every
 * credential name `HEROKU_FIELDS` is meant to, so pass it in `fields` on its
 * own, in place of `HEROKU_FIELDS`, or to `createNameValueRule`.
 *
 * @example
 * ```typescript
 * isSensitiveName('DATABASE_URL'); // true
 * isSensitiveName('accessToken'); // true
 * isSensitiveName('token_type'); // false
 * new Scrubber({ fields: [isSensitiveName] });
 * ```
 */
export function isSensitiveName(name: string): boolean {
  if (typeof name !== 'string') {
    return false;
  }
  return remember(verdicts, name, () =>
    areSensitiveWords(nameWords(name), true)
  );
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

/**
 * Whether a name, already split by `nameWords`, is sensitive. With `split`,
 * a word that doesn't count on its own is also read with a sensitive ending
 * split off (see endsSensitively). The words of that reading aren't split
 * again, so each word is read at most once more as a whole name. That's
 * quadratic in the number of words, which the 256-character cap in
 * `nameWords` keeps small.
 */
function areSensitiveWords(words: readonly string[], split: boolean): boolean {
  const last = words.length - 1;
  if (last > 0 && FLAG_STARTS.has(words[0] ?? '')) {
    return false;
  }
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
    if (
      (word === 'CODE' || word === 'CODES') &&
      CODE_KINDS.has(words[index - 1] ?? '')
    ) {
      return !qualified;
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
      if (
        (word === 'TOKEN' || word === 'TOKENS') &&
        before !== undefined &&
        NOT_SECRET_TOKENS.has(before)
      ) {
        return false;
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
    if (
      index === last &&
      (isOneWordSecretUrl(word) || isOneWordHolder(word, split))
    ) {
      return true;
    }
    return split && endsSensitively(words, index);
  });
}

/**
 * Whether the name is sensitive with the word at `index` read as words run
 * together that end in one of SENSITIVE_ENDINGS, as if they were spaced:
 * `refreshtokens` like `refresh_tokens`, `sessioncookie_data` like
 * `session_cookie_data`, and `maxtokens` like `max_tokens`, which isn't.
 *
 * One of ENDING_CONTEXTS right before the ending is split off too, so
 * `nextpagetoken` reads as `next_page_token` and `maxoutputtokens` as
 * `max_output_tokens`. A three-letter one is never split off, since
 * `admintokens` isn't `ad_min_tokens`; `maxtokens` doesn't need it, as
 * `max` is all that's left before the ending.
 */
function endsSensitively(words: readonly string[], index: number): boolean {
  const word = words[index] ?? '';
  if (NOT_RUN_TOGETHER.has(word.replace(/S$/, ''))) {
    return false;
  }
  return SENSITIVE_ENDINGS.some((ending) => {
    if (word.length <= ending.length || !word.endsWith(ending)) {
      return false;
    }
    const before = word.slice(0, -ending.length);
    const context = ENDING_CONTEXTS.find(
      (one) =>
        before.length > one.length && one.length > 3 && before.endsWith(one)
    );
    const spaced = context
      ? [before.slice(0, -context.length), context, ending]
      : [before, ending];
    return areSensitiveWords(
      [...words.slice(0, index), ...spaced, ...words.slice(index + 1)],
      false
    );
  });
}

/**
 * Whether one word is a secret URL's name run together: `redisurl`,
 * `DATABASEURL`, `logplexurl`.
 */
function isOneWordSecretUrl(word: string): boolean {
  const match = /^(.+?)(?:URL|URI)S?$/.exec(word);
  if (!match?.[1]) {
    return false;
  }
  return SECRET_URLS.has(match[1]) || URL_SERVICE.test(match[1]);
}

/**
 * Whether one word is a sensitive word and a holder run together, read the
 * same as its spaced form: `tokenvalue` like `token_value`, `sessiondata`
 * like `session_data`. A bare `keyvalue` isn't, as `key_value` isn't.
 */
function isOneWordHolder(word: string, split: boolean): boolean {
  for (const holder of HOLDERS) {
    if (word.length > holder.length && word.endsWith(holder)) {
      const before = word.slice(0, -holder.length);
      if (
        areSensitiveWords([before], split) ||
        areSensitiveWords([before, holder], split)
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Words that make a query or form parameter sensitive as its last word, on
 * top of `isSensitiveName`: a session ID passed in a URL (`sid`), signatures
 * (`sig`), tickets and verifiers.
 */
const QUERY_LAST_WORD = new Set(['SID', 'SIG', 'TICKET', 'VERIFIER']);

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
  if (areSensitiveWords(words, true)) {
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
