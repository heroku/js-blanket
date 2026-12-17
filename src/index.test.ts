// Integration test to verify the public API works correctly

import { describe, expect, it } from 'vitest';
import {
  Scrubber,
  createRedactor,
  CREDENTIAL_PATTERNS,
  HEROKU_FIELDS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
  URL_RULE,
  createNameValueRule,
  createKnownValuesRule,
  createLocalPathRule,
  isSensitiveName,
} from './index.js';
import * as api from './index.js';

describe('js-blanket', () => {
  it('exports the name tests and URL scrubbing', () => {
    expect(isSensitiveName('DATABASE_URL')).to.be.true;
    expect(
      new Scrubber({ patterns: [URL_RULE] }).scrubText('/x?token=a').text
    ).to.equal('/x?token=[SCRUBBED]');
  });

  it('keeps internal helpers and dropped names out of the API', () => {
    for (const name of [
      'isSensitiveQueryName',
      'NAME_VALUE_RULES',
      'TELEMETRY_PATTERNS',
    ]) {
      expect(api).not.toHaveProperty(name);
    }
  });

  it('exports the name/value and known-value rules', () => {
    const scrubber = new Scrubber({
      patterns: [
        createKnownValuesRule(['known-value'], { minLength: 8 }),
        createNameValueRule(),
        ...CREDENTIAL_PATTERNS,
        ...PII_PATTERNS,
        ...HOME_PATH_PATTERNS,
      ],
    });
    expect(
      scrubber.scrubText('API_TOKEN=abc\nsaw known-value for a@b.co').text
    ).to.equal('API_TOKEN=[SCRUBBED]\nsaw [SCRUBBED] for [SCRUBBED]');
  });

  it('exports the local path rule', () => {
    const scrubber = new Scrubber({
      patterns: [createLocalPathRule({ homedir: '/srv/jane' })],
    });
    expect(scrubber.scrubText('open /srv/jane/x').text).to.equal('open ~/x');
  });

  it('creates and uses Scrubber instances for field-based scrubbing', () => {
    expect(Scrubber).to.be.a('function');
    const scrubber = new Scrubber({ fields: ['password'] });
    expect(scrubber).to.be.instanceOf(Scrubber);
  });

  it('creates redactor instances that scrub sensitive data', () => {
    expect(createRedactor).to.be.a('function');
    const redactor = createRedactor({ fields: ['password'] });
    const result = redactor.scrub({ password: 'secret' });
    expect(result.data.password).to.equal('[SCRUBBED]');
  });

  it('provides HEROKU_FIELDS preset with standard Heroku sensitive fields', () => {
    expect(HEROKU_FIELDS).to.be.an('array');
    expect(HEROKU_FIELDS).to.include('password');
    // Check for api_key pattern (can be string or regex)
    const hasApiKey = HEROKU_FIELDS.some(
      (field) =>
        field === 'api_key' ||
        (field instanceof RegExp && field.test('api_key'))
    );
    expect(hasApiKey).to.be.true;
  });

  it('scrubs the Heroku two-factor-code and addon-SSO headers via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const result = scrubber.scrub({
      'heroku-two-factor-code': '123456',
      'x-addon-sso': 'sso-token',
    });
    expect(result.data['heroku-two-factor-code']).to.equal('[SCRUBBED]');
    expect(result.data['x-addon-sso']).to.equal('[SCRUBBED]');
  });

  it('scrubs private keys, credential-bearing URLs, and the webhook signature header via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const result = scrubber.scrub({
      private_key: '-----BEGIN PRIVATE KEY-----',
      database_url: 'postgres://user:pass@host:5432/db',
      resource_url: 'postgres://user:pass@host:5432/db',
      database_password: 'super-secret',
      connection_string: 'redis://user:pass@host:6379',
      'heroku-webhook-hmac-sha256': 'c2lnbmF0dXJl',
    });
    expect(result.data.private_key).to.equal('[SCRUBBED]');
    expect(result.data.database_url).to.equal('[SCRUBBED]');
    expect(result.data.resource_url).to.equal('[SCRUBBED]');
    expect(result.data.database_password).to.equal('[SCRUBBED]');
    expect(result.data.connection_string).to.equal('[SCRUBBED]');
    expect(result.data['heroku-webhook-hmac-sha256']).to.equal('[SCRUBBED]');
  });

  it('scrubs credential-bearing URL fields regardless of case/separator via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const result = scrubber.scrub({
      logplex_url: 'https://logplex.heroku.com/sessions/abc?token=secret',
      resourceUrl: 'postgres://user:pass@host/db',
      'resource-url': 'postgres://user:pass@host/db',
      attach_url: 'rendezvous://rendezvous.runtime.heroku.com:5000/secret',
      REDIS_URL: 'redis://user:pass@host:6379',
      REDIS_TLS_URL: 'rediss://user:pass@host:6380',
      HEROKU_POSTGRESQL_CRIMSON_URL: 'postgres://user:pass@host:5432/db',
    });
    expect(result.data.logplex_url).to.equal('[SCRUBBED]');
    expect(result.data.resourceUrl).to.equal('[SCRUBBED]');
    expect(result.data['resource-url']).to.equal('[SCRUBBED]');
    expect(result.data.attach_url).to.equal('[SCRUBBED]');
    expect(result.data.REDIS_URL).to.equal('[SCRUBBED]');
    expect(result.data.REDIS_TLS_URL).to.equal('[SCRUBBED]');
    expect(result.data.HEROKU_POSTGRESQL_CRIMSON_URL).to.equal('[SCRUBBED]');
  });

  it('scrubs camelCase and kebab-case connection URL and JWT keys via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const keys = [
      'redisUrl',
      'redisURL',
      'primaryRedisUrl',
      'redisTlsUrl',
      'redis-url',
      'REDIS-TLS-URL',
      'postgresUrl',
      'postgresqlUrl',
      'mongodbUrl',
      'mysqlUrl',
      'memcachedUrl',
      'amqpUrl',
      'rabbitmqUrl',
      'clickhouseUrl',
      'databaseUrl',
      'herokuPostgresqlBlueUrl',
      'postgresReplicaUrl',
      'redisReplicaUrl',
      'mongoDbUrl',
      'mongoDBUrl',
      'rabbitMQUrl',
      'mySqlUrl',
      'clickHouseUrl',
      'databaseReadUrl',
      'redis-replica-url',
      'logplexUrl',
      'attachUrl',
      'elasticsearchUrl',
      'elasticSearchUrl',
      'openSearchUrl',
      'ssoUrl',
      'connectionString',
      'connection-string',
      'jwt',
      'JWT',
      'mcpJwt',
      'git_jwt',
      'MCP_JWT',
    ];
    const { data } = scrubber.scrub(
      Object.fromEntries(keys.map((key) => [key, 'secret']))
    );
    for (const key of keys) {
      expect(data[key], key).to.equal('[SCRUBBED]');
    }
  });

  it('scrubs the snake_case URL keys of every service isSensitiveName knows', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const keys = [
      'DATABASE_URL',
      'CLEARDB_DATABASE_URL',
      'REDISCLOUD_URL',
      'CLOUDAMQP_URL',
      'RABBIT_URL',
      'ELASTICSEARCH_URL',
      'OPENSEARCH_URL',
      'MEMCACHE_URL',
      'attach-url',
      'Logplex_Url',
    ];
    const { data } = scrubber.scrub(
      Object.fromEntries(keys.map((key) => [key, 'secret']))
    );
    for (const key of keys) {
      expect(data[key], key).to.equal('[SCRUBBED]');
      expect(isSensitiveName(key), key).to.be.true;
    }
  });

  it('scrubs the logplex, resource and attach URL keys with no separator', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const keys = ['logplexurl', 'ResourceURL', 'attachurl', 'LOGPLEXURL'];
    const { data } = scrubber.scrub(
      Object.fromEntries(keys.map((key) => [key, 'secret']))
    );
    for (const key of keys) {
      expect(data[key], key).to.equal('[SCRUBBED]');
    }
  });

  it('leaves keys about a connection URL or JWT visible via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const input = {
      jwt_expires_at: '2026-12-16T00:00:00Z',
      jwtIssuer: 'https://issuer.example.com',
      redisUrlCount: 2,
      databaseUrlSet: true,
      mysqlCurl: 'curl/8.0',
      kafkaUrl: 'kafka+ssl://broker:9096',
      redisplayUrl: 'https://example.com/redisplay',
      clickUrl: 'https://example.com/click',
      databaseUrlCount: 1,
      postgresVersion: '16',
    };
    expect(scrubber.scrub(input).data).to.deep.equal(input);
  });

  it('still scrubs token/secret/password-family keys via the base substring entries after dedupe', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const result = scrubber.scrub({
      access_token: 'a',
      oauth_token: 'b',
      authenticity_token: 'c',
      secret_token: 'd',
      old_secret: 'e',
      client_secret: 'f',
      confirm_password: 'g',
      password_confirmation: 'h',
    });
    expect(result.data.access_token).to.equal('[SCRUBBED]');
    expect(result.data.oauth_token).to.equal('[SCRUBBED]');
    expect(result.data.authenticity_token).to.equal('[SCRUBBED]');
    expect(result.data.secret_token).to.equal('[SCRUBBED]');
    expect(result.data.old_secret).to.equal('[SCRUBBED]');
    expect(result.data.client_secret).to.equal('[SCRUBBED]');
    expect(result.data.confirm_password).to.equal('[SCRUBBED]');
    expect(result.data.password_confirmation).to.equal('[SCRUBBED]');
  });

  it('scrubs config vars and credential, session, signature and second-factor keys via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const keys = [
      'config_vars',
      'configVars',
      'aws_credentials',
      'nonce',
      'SAMLResponse',
      'session_id',
      'signature',
      'auth',
      'basic_auth',
      'oauth',
      'second_factor',
      'secondFactor',
      'otp',
      'totp_code',
      'sso_url',
      'SSOSession',
      // camelCase and SCREAMING_SNAKE keys, and the Heroku keys these cover
      'userOtp',
      'smsOtp',
      'otpCode',
      'basicAuth',
      'OAuth',
      'sessionId',
      'X-Amz-Signature',
      'X-Hub-Signature-256',
      'AWS_CREDENTIALS',
      'heroku_session_nonce',
      'postgres_session_nonce',
      'heroku_user_session',
      'www-sso-session',
      'x-addon-sso',
      'client_assertion',
      'SAMLAssertion',
      'X-Access-Key',
      'signingKey',
      'ENCRYPTION_KEY',
      'rails_master_key',
    ];
    const { data } = scrubber.scrub(
      Object.fromEntries(keys.map((key) => [key, 'secret']))
    );
    for (const key of keys) {
      expect(data[key], key).to.equal('[SCRUBBED]');
    }
  });

  it('leaves keys that only contain auth, otp or sso inside another word alone via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    const input = {
      author: 'Jo',
      authority: 'ca',
      rootPath: '/app',
      footprint: 'small',
      processor: 'arm64',
      association: 'team',
    };
    expect(scrubber.scrub(input).data).to.deep.equal(input);
  });

  it('leaves keys about a credential, session or signature visible via HEROKU_FIELDS', () => {
    const scrubber = new Scrubber({ fields: HEROKU_FIELDS });
    // Keys whose last word is not the secret word, such as the
    // credential_operation and credential_store tags heroku-cli-command sends.
    const input = {
      credential_operation: 'login',
      credential_store: 'keychain',
      credentialsCount: 2,
      isAuthenticated: true,
      authMethod: 'browser',
      oauth_scope: 'global',
      sessionCount: 3,
      signatureAlgorithm: 'sha256',
      config_vars_count: 12,
      noncey: 'x',
      isSSOEnabled: false,
      otp_enabled: true,
      aws_access_key_id: 'id',
      cache_key: 'apps/1',
      primary_key: 'id',
      public_key: 'ssh-ed25519 AAAA',
      assertionCount: 4,
    };
    expect(scrubber.scrub(input).data).to.deep.equal(input);
  });

  it('provides PII_PATTERNS preset with common PII regex patterns', () => {
    expect(PII_PATTERNS).to.be.an('array');
    expect(PII_PATTERNS.length).to.be.greaterThan(0);
  });

  it('provides CREDENTIAL_PATTERNS for credentials in free text', () => {
    const scrubber = new Scrubber({ patterns: CREDENTIAL_PATTERNS });
    expect(
      scrubber.scrub({ message: 'Authorization: Bearer HRKU-abc123' }).data
    ).to.deep.equal({ message: 'Authorization: Bearer [SCRUBBED]' });
  });
});
