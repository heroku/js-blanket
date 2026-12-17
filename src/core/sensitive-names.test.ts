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
    'key',
    'keys',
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
    'logplex_url',
    'resource_url',
    'attach_url',
    'sso_url',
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
    // Counts and public values
    'max_tokens',
    'MAX_TOKENS',
    'totalTokens',
    'num_tokens',
    'public_key',
    'publicKey',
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
    // Ordinary names
    'PWD',
    'pw',
    'url',
    'URL',
    'callback_url',
    'redirect_uri',
    'WEB_URL',
    'KAFKA_URL',
    'statusCode',
    'code',
    'postcode',
    'name',
    'id',
    '',
    'app',
    'stack',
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

  describe('covers HEROKU_FIELDS', () => {
    const herokuScrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const matchesPreset = (name: string): boolean =>
      herokuScrubber.scrub({ [name]: 'v' }).scrubbed;

    // Names HEROKU_FIELDS scrubs.
    const presetNames = [
      'token',
      'access_token',
      'oauth_token',
      'secret_token',
      'secret',
      'client_secret',
      'old_secret',
      'password',
      'database_password',
      'confirm_password',
      'passwd',
      'api_key',
      'api-key',
      'apikey',
      'pre_shared_key',
      'private_key',
      'authorization',
      'cookie',
      'set-cookie',
      'heroku-two-factor-code',
      'heroku-webhook-hmac-sha256',
      'payment_method',
      'logplex_url',
      'logplexUrl',
      'resource_url',
      'attach_url',
      'REDIS_URL',
      'REDIS_TLS_URL',
      'HEROKU_POSTGRESQL_BLUE_URL',
      'MONGODB_URL',
      'database_url',
      'connection_string',
      'redisUrl',
      'primaryRedisUrl',
      'herokuPostgresqlBlueUrl',
      'redis-tls-url',
      'databaseReadUrl',
      'connectionString',
      'connection-string',
      'aws_credentials',
      'gitCredentials',
      'session',
      'session_id',
      'heroku_user_session',
      'heroku_session_nonce',
      'postgres_session_nonce',
      'X-Amz-Signature',
      'X-Hub-Signature-256',
      'SAMLResponse',
      'client_assertion',
      'SAMLAssertion',
      'basic_auth',
      'OAuth',
      'otp',
      'userOtp',
      'totp_code',
      'x-addon-sso',
      'sso_url',
      'second_factor',
      'secondFactor',
      'aws_access_key',
      'signingKey',
      'config_vars',
      'configVars',
      'jwt',
      'mcpJwt',
      'git_jwt',
    ];

    // Names HEROKU_FIELDS scrubs by substring that isSensitiveName spares on
    // purpose: a count, something about a secret, or a longer word.
    const deliberateSpares = [
      'max_tokens',
      'token_type',
      'tokenizer',
      'secretary',
      'password_length',
      'cookie_secure',
      'api_key_id',
    ];

    it.each(presetNames)('%j', (name) => {
      expect(matchesPreset(name)).toBe(true);
      expect(isSensitiveName(name)).toBe(true);
    });

    it.each(deliberateSpares)('spares %j on purpose', (name) => {
      expect(matchesPreset(name)).toBe(true);
      expect(isSensitiveName(name)).toBe(false);
    });
  });
});

describe('isSensitiveQueryName', () => {
  it.each([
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
