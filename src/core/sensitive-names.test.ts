import { describe, expect, it } from 'vitest';

import { HEROKU_FIELDS, isSensitiveName } from './presets.js';
import { isSensitiveQueryName } from './sensitive-names.js';
import { Scrubber } from './scrubber.js';

describe('isSensitiveName', () => {
  it.each([
    // Secrets by word, anywhere in the name
    'password',
    'PASSWORD',
    'db_password',
    'confirmPassword',
    'passwd',
    'passphrase',
    'secret',
    'client_secret',
    'SECRET_KEY_BASE',
    'AWS_SECRET_ACCESS_KEY',
    'AWSSecretKey',
    'TOKEN2',
    'DATABASE_URL_2',
    'heroku.session nonce',
    'token',
    'access_token',
    'refreshToken',
    'HEROKU_API_TOKEN',
    'tokens',
    'api_key',
    'apiKey',
    'APIKEY',
    'x-api-key',
    'stripe_key',
    'secret_key',
    'access_key',
    'ssh_key',
    'private_key',
    'privateKey',
    'pre_shared_key',
    'signing_key',
    'credentials',
    'aws_credentials',
    'gitCredential',
    'authorization',
    'Authorization',
    'bearer',
    'jwt',
    'mcpJwt',
    'nonce',
    'heroku_session_nonce',
    'otp',
    'userOtp',
    'otpCode',
    'totp_code',
    'saml',
    'SAMLResponse',
    'assertion',
    'client_assertion',
    'signature',
    'X-Hub-Signature-256',
    'X-Amz-Signature',
    'heroku-webhook-hmac-sha256',
    'sso',
    'x-addon-sso',
    // One-word spellings
    'PGPASSWORD',
    'authtoken',
    'accesstoken',
    'clientsecret',
    'gitcredentials',
    'secretkey',
    'configvars',
    'connectionstring',
    // Last word
    'auth',
    'basic_auth',
    'OAuth',
    'cookie',
    'Set-Cookie',
    'cookies',
    'SENTRY_DSN',
    'DB_PASS',
    'DB_PWD',
    'MYSQL_PW',
    'salt',
    'session',
    'heroku_user_session',
    'www-sso-session',
    'sessionId',
    'SESSIONID',
    // Last word, then what holds its value
    'cookie_value',
    'cookieHeader',
    'setCookieHeader',
    'cookie_jar',
    'session_data',
    'oauth_header',
    // Pairs
    'session_id',
    'connection_string',
    'connectionString',
    'config_vars',
    'configVars',
    'second_factor',
    'secondFactor',
    'heroku-two-factor-code',
    'auth_code',
    'authCode',
    'authorization_header',
    'auth_header',
    'payment_method',
    'payment_methods',
    'connection_strings',
    'factor_codes',
    'auth_codes',
    // Connection URLs
    'DATABASE_URL',
    'database_url',
    'databaseReadUrl',
    'REDIS_URL',
    'REDIS_TLS_URL',
    'redisUrl',
    'redis-tls-url',
    'HEROKU_POSTGRESQL_BLUE_URL',
    'herokuPostgresqlBlueUrl',
    'MONGODB_URI',
    'CLOUDAMQP_URL',
    'CLEARDB_MYSQL_URL',
    'MEMCACHEDCLOUD_URL',
    'REDIS_URLS',
    'database_uris',
    'openSearchUrl',
    'open_search_url',
    'elasticSearchUrl',
    'postgreSqlUrl',
    'database_docs_url',
    'logplex_url',
    'logplexUrl',
    'resource_url',
    'attach_url',
    'sso_url',
    // Session cookies and verifiers, as a field or header as well as in a URL
    'JSESSIONID',
    'jsessionid',
    'PHPSESSID',
    'code_verifier',
    'codeVerifier',
    'oauth_verifier',
    'authkey',
    'auth_key',
    'AuthKey',
    // Compound key names and service URLs run together in one word
    'privatekey',
    'sshprivatekey',
    'awsaccesskey',
    'SECRETKEY',
    'redisurl',
    'DATABASEURL',
    'logplexurl',
    // One-time and authorization codes, as in a query string
    'auth_code',
    'mfa_code',
    'mfaCode',
    'verification_code',
    'reset_code',
    'heroku-two-factor-code',
    // A password reset token is still a token
    'password_reset_token',
    // A secret word and a holder run together
    'tokenvalue',
    'secretvalue',
    'authorizationheader',
    'sessiondata',
    // Plurals, cookies and headers run together, read as their spaced forms
    'refreshtokens',
    'ACCESSTOKENS',
    'clientsecrets',
    'userpasswords',
    'sessioncookie',
    'setcookie',
    'sessioncookies',
    'proxyauthorization',
    'githubtoken_data',
    'sessioncookie_data',
    'passwordhash',
    'passwordhashes',
    'pass_hash',
    // Run together with a key, DSN, salt, passphrase or one-time password
    'sessionkey',
    'hmackey',
    'sshkey',
    'sshkeys',
    'sendgridkey',
    'sentrydsn',
    'passwordsalt',
    'sshpassphrase',
    'smsotp',
    // A secret word after one that ends in a count word, like MIN in ADMIN
    'admintokens',
    'sysadmintokens',
  ])('%j is sensitive', (name) => {
    expect(isSensitiveName(name)).toBe(true);
  });

  it.each([
    // Something about a secret, not the secret
    'token_type',
    'TOKEN_TTL',
    'token_expires_at',
    'jwt_expires_at',
    'key_id',
    'AWS_ACCESS_KEY_ID',
    'KEY_COUNT',
    'api_key_name',
    'password_length',
    'PASSWORD_FILE',
    'credential_store',
    'credentialHelper',
    'credential_manager',
    'secret_version',
    'SIGNATURE_VERSION',
    'sessionCount',
    'session_timeout',
    'isSSOEnabled',
    'SSO_DISABLED',
    'session_id_count',
    'cookie_value_count',
    // Run together, still read as their spaced forms
    'maxtokens',
    'inputtokens',
    'completiontokens',
    'nexttoken',
    'pagetoken',
    'haspassword',
    'authtoken_ttl',
    'sessioncookie_banner',
    'nextpagetoken',
    'nextpagetokens',
    'maxoutputtokens',
    'cachereadinputtokens',
    'totalusagetokens',
    'cachekey',
    'publickey',
    'rsapublickey',
    'idempotencykey',
    'hotkey',
    'monkey',
    'turkeys',
    'basalt',
    'valkey',
    'ValkeyClient',
    'iovalkey_options',
    'BASTION_REKEYS_AFTER',
    'allkeys-lru',
    'pubkey',
    'edgekey',
    'payment_methods_count',
    // Counts and public values
    'max_tokens',
    'MAX_TOKENS',
    'totalTokens',
    'num_tokens',
    'input_tokens',
    'output_tokens',
    'prompt_tokens',
    'completion_tokens',
    'cache_read_input_tokens',
    'cached_tokens',
    'reasoning_tokens',
    'tokens_used',
    'tokens_remaining',
    'public_key',
    'publicKey',
    // Keys that aren't secrets
    'key',
    'keys',
    'cache_key',
    'primary_key',
    'sort_key',
    'partition_key',
    'idempotency_key',
    // Words that contain a secret word
    'author',
    'authority',
    'auth_method',
    'keyword',
    'KEYSPACE',
    'monkey',
    'PASSENGERS',
    'PASS_THROUGH',
    'passive',
    'tokenizer',
    'secretary',
    'cookie_secure',
    'verifier',
    'email_verifier',
    'code_verifier_length',
    'authkey_id',
    // Ordinary names
    'PWD',
    'pw',
    'url',
    'URL',
    'callback_url',
    'redirect_uri',
    'WEB_URL',
    'KAFKA_URL',
    'resource_docs_url',
    'attach_docs_url',
    'lesson_url',
    'crossover_url',
    'statusCode',
    'code',
    'postcode',
    'name',
    'id',
    '',
    'app',
    'stack',
    // OAuth endpoints, named after what they hand out
    'token_url',
    'tokenUrl',
    'token_endpoint',
    'authorization_endpoint',
    'authorizationUrl',
    // Opaque IDs called tokens
    'progressToken',
    'nextToken',
    'next_page_token',
    'pageToken',
    'continuationToken',
    'cancellationToken',
    'idempotency_token',
    // Flags, and names for something about a secret
    'has_password',
    'isSecret',
    'requiresToken',
    'password_reset_required',
    'passwordLastChanged',
    'password_policy',
    'secret_ref',
    'secretRef',
    'signature_algorithm',
    'signatureAlgorithm',
    'signature_method',
    'ssh_key_fingerprint',
    'mfa_code_length',
    'error_code',
    'country_code',
    'keyvalue',
    'metadata',
    'statusvalue',
  ])('%j is not sensitive', (name) => {
    expect(isSensitiveName(name)).toBe(false);
  });

  it('returns false for a non-string', () => {
    expect(isSensitiveName(undefined as unknown as string)).toBe(false);
    expect(isSensitiveName(42 as unknown as string)).toBe(false);
  });

  it('reads only the first 256 characters of a long name', () => {
    expect(isSensitiveName(`${'a'.repeat(300)}_token`)).toBe(false);
    expect(isSensitiveName(`token_${'a'.repeat(300)}`)).toBe(true);
  });

  it('is fast on a long name', () => {
    const name = 'aA_'.repeat(100_000);
    const start = performance.now();
    isSensitiveName(name);
    expect(performance.now() - start).toBeLessThan(100);
  });

  it('is fast on a long name of run-together words', () => {
    // 30 of these run past the 256-character cap, so this is as long as such
    // a name gets.
    for (const word of ['maxtokens', 'nexttoken', 'haspassword', 'datahash']) {
      const name = `${word}_`.repeat(30);
      const start = performance.now();
      isSensitiveName(name);
      expect(performance.now() - start).toBeLessThan(20);
    }
  });

  // Every ending in SENSITIVE_ENDINGS, listed here so that dropping one fails,
  // plus compound key words such as APIKEY, which the KEY ending covers.
  it.each([
    'ACCESSKEY',
    'APIKEY',
    'AUTHKEY',
    'AUTHORIZATION',
    'COOKIE',
    'COOKIES',
    'CREDENTIAL',
    'CREDENTIALS',
    'DSN',
    'ENCRYPTIONKEY',
    'JWT',
    'KEY',
    'KEYS',
    'MASTERKEY',
    'OTP',
    'PASSPHRASE',
    'PASSWD',
    'PASSWORD',
    'PASSWORDS',
    'PRIVATEKEY',
    'SALT',
    'SECRET',
    'SECRETKEY',
    'SECRETS',
    'SIGNINGKEY',
    'TOKEN',
    'TOKENS',
  ])('reads a word run together with %s as its spaced form', (ending) => {
    for (const name of [`stripe${ending}`, `STRIPE${ending}`]) {
      expect(isSensitiveName(name)).toBe(true);
    }
    expect(isSensitiveName(`stripe${ending.toLowerCase()}`)).toBe(
      isSensitiveName(`stripe_${ending.toLowerCase()}`)
    );
  });

  it('works as a field matcher', () => {
    const scrubber = new Scrubber({ fields: [isSensitiveName] });
    expect(
      scrubber.scrub({ apiKey: 'k', token_type: 'bearer', DATABASE_URL: 'u' })
        .data
    ).toEqual({
      apiKey: '[SCRUBBED]',
      token_type: 'bearer',
      DATABASE_URL: '[SCRUBBED]',
    });
  });

  describe('against HEROKU_FIELDS', () => {
    const herokuScrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const matchesPreset = (name: string): boolean =>
      herokuScrubber.scrub({ [name]: 'v' }).scrubbed;

    const cores = [
      'token',
      'tokens',
      'secret',
      'password',
      'passwd',
      'passphrase',
      'api key',
      'private key',
      'ssh key',
      'pre shared key',
      'authorization',
      'cookie',
      'cookies',
      'session',
      'session id',
      'nonce',
      'signature',
      'saml',
      'assertion',
      'auth',
      'oauth',
      'auth code',
      'auth header',
      'otp',
      'totp',
      'hotp',
      'sso',
      'second factor',
      'access key',
      'signing key',
      'encryption key',
      'master key',
      'config vars',
      'connection string',
      'credential',
      'credentials',
      'jwt',
      'payment method',
      'key',
      'keys',
      'redis url',
      'database url',
      'postgresql url',
      'mongodb url',
      'mongodb uri',
      'mysql url',
      'open search url',
      'logplex url',
      'resource url',
      'attach url',
      'sso url',
      'resource docs url',
      'lesson url',
      'sso metadata url',
      'dsn',
      'salt',
      'pass',
      'hmac',
      'bearer',
    ];
    const prefixes = ['', 'heroku', 'old', 'max', 'public', 'cache'];
    const spellings = (words: string[]): string[] => [
      words.join('_'),
      words.join('-'),
      words
        .map((word, index) =>
          index === 0 ? word : word.charAt(0).toUpperCase() + word.slice(1)
        )
        .join(''),
      words.join('_').toUpperCase(),
    ];

    // Where the two differ on purpose, by the core and prefix of the name.
    // HEROKU_FIELDS matches by substring, so it also scrubs max_tokens.
    // isSensitiveName also covers a qualified key (stripe_key), words that
    // HEROKU_FIELDS would match inside longer words (pass, salt), and sso
    // anywhere in a name.
    const presetOnly = (core: string, prefix: string): boolean =>
      core === 'tokens' && prefix === 'max';
    const nameOnly = (core: string, prefix: string): boolean =>
      ((core === 'key' || core === 'keys') &&
        ['heroku', 'old', 'max'].includes(prefix)) ||
      ['dsn', 'salt', 'pass', 'hmac', 'bearer', 'sso metadata url'].includes(
        core
      );

    const cases = cores.flatMap((core) =>
      prefixes.flatMap((prefix) =>
        spellings([prefix, ...core.split(' ')].filter(Boolean)).map(
          (name) => [name, core, prefix] as const
        )
      )
    );

    it('agree on every generated name but the deliberate differences', () => {
      const unexpected = cases.flatMap(([name, core, prefix]) => {
        const preset = matchesPreset(name);
        const byName = isSensitiveName(name);
        const expected = presetOnly(core, prefix)
          ? [true, false]
          : nameOnly(core, prefix)
            ? [false, true]
            : [preset, preset];
        return preset === expected[0] && byName === expected[1]
          ? []
          : [`${name}: HEROKU_FIELDS ${preset}, isSensitiveName ${byName}`];
      });
      expect(unexpected).toEqual([]);
    });

    it.each([
      'tokenizer',
      'secretary',
      'input_tokens',
      'token_type',
      'password_length',
      'cookie_secure',
      'api_key_id',
      'redis_url_count',
      'progressToken',
      'token_url',
      'has_password',
      'secret_ref',
    ])(
      'HEROKU_FIELDS scrubs %j by substring, isSensitiveName does not',
      (name) => {
        expect(matchesPreset(name)).toBe(true);
        expect(isSensitiveName(name)).toBe(false);
      }
    );

    it.each([
      'awsaccesskey',
      'redisurl',
      'mfa_code',
      'KVS_ENCRYPTION_DATA_KEYS',
      'SENTRY_DSN',
    ])('isSensitiveName scrubs %j, HEROKU_FIELDS does not', (name) => {
      expect(matchesPreset(name)).toBe(false);
      expect(isSensitiveName(name)).toBe(true);
    });

    it.each([
      'resource_docs_url',
      'attach_docs_url',
      'lesson_url',
      'crossover_url',
      'cache_key',
    ])('neither scrubs %j', (name) => {
      expect(matchesPreset(name)).toBe(false);
      expect(isSensitiveName(name)).toBe(false);
    });
  });
});

describe('isSensitiveQueryName', () => {
  it.each([
    'key',
    'code',
    'auth_code',
    'authorization_code',
    'device_code',
    'user_code',
    'otp_code',
    'mfaCode',
    'reset_code',
    'verification_code',
    'invite_code',
    'code_verifier',
    'verifier',
    'oauth_verifier',
    'sid',
    'JSESSIONID',
    'PHPSESSID',
    'ticket',
    'sig',
    'access_token',
    'id_token',
    'X-Amz-Credential',
    'X-Amz-Security-Token',
    'SAMLRequest',
    'user[password]',
  ])('%j is sensitive', (name) => {
    expect(isSensitiveQueryName(name)).toBe(true);
  });

  it.each([
    'state',
    'code_challenge',
    'code_challenge_method',
    'statusCode',
    'error_code',
    'postcode',
    'zip_code',
    'max_tokens',
    'token_type',
    'page',
    'client_id',
    'redirect_uri',
    'RelayState',
    '',
  ])('%j is not sensitive', (name) => {
    expect(isSensitiveQueryName(name)).toBe(false);
  });

  it('returns false for a non-string', () => {
    expect(isSensitiveQueryName(null as unknown as string)).toBe(false);
  });
});
