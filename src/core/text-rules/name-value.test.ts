import { describe, expect, it } from 'vitest';

import {
  CREDENTIAL_PATTERNS,
  URL_RULE,
  createNameValueRule,
} from '../patterns.js';
import { isSensitiveName } from '../presets.js';
import { Scrubber } from '../scrubber.js';
import type { TextRule } from '../types.js';
import type { NameValueForm } from './name-value.js';

/*
 * Every fake credential is built from pieces so the source never holds a
 * string that secret scanners (GitHub push protection included) recognize.
 */
const GITHUB = ['gh', 'p_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('');
const NPM = ['np', 'm_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('');
const AWS = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
const SLACK = [
  'xo',
  'xb-',
  '1234567890-1234567890123-abcdefghijklmnopqrstuvwx',
].join('');
const STRIPE = ['sk', '_live_', 'a1B2c3D4e5F6g7H8i9J0k1L2'].join('');
const HEROKU = ['HR', 'KU-', 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d'].join('');
const JWT = [
  'eyJ',
  'hbGciOiJIUzI1NiJ9',
  '.eyJ',
  'zdWIiOiJmYWtlLXVzZXIifQ',
  '.',
  'c2lnbmF0dXJlLWZvci10ZXN0cw',
].join('');
const BEARER = ['Bearer ', 'fakeAccessToken', '0123456789'].join('');
const PEM = [
  '-----BEGIN ',
  'PRIVATE KEY-----\\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\\n',
  '-----END ',
  'PRIVATE KEY-----',
].join('');
const MULTILINE_PEM = [
  '-----BEGIN RSA ',
  'PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\nq7BFUvzEXAMPLEbody2ndLine0123456789abcdefABCDEF==\n',
  '-----END RSA ',
  'PRIVATE KEY-----',
].join('');

const R = '[REDACTED]';
const scrubber = new Scrubber({
  replacement: R,
  patterns: [createNameValueRule(), ...CREDENTIAL_PATTERNS, URL_RULE],
});
const scrub = (text: string): { text: string; count: number } => {
  const { text: out, count } = scrubber.scrubText(text);
  return { text: out, count };
};

describe('createNameValueRule with CREDENTIAL_PATTERNS and URL_RULE', () => {
  describe('credentials', () => {
    it.each([
      ['a GitHub token', `pushed with ${GITHUB} today`, GITHUB],
      ['an npm token', `//registry.npmjs.org/:_authToken=${NPM}`, NPM],
      ['an AWS access key id', `aws key ${AWS} found`, AWS],
      ['a Slack token', `slack ${SLACK} end`, SLACK],
      ['a Stripe key', `stripe ${STRIPE} end`, STRIPE],
      ['a Heroku API token', `token ${HEROKU} end`, HEROKU],
      ['a JWT', `session ${JWT} end`, JWT],
      [
        'an Authorization header',
        `Authorization: ${BEARER}`,
        BEARER.slice('Bearer '.length),
      ],
      [
        'a Cookie header',
        'Cookie: _session_id=0123456789abcdef0123456789abcdef; theme=dark',
        '0123456789abcdef0123456789abcdef',
      ],
      [
        'a URL password',
        'DATABASE=postgres://admin:s3cr3tPassw0rd@db.example.com:5432/app',
        's3cr3tPassw0rd',
      ],
      [
        'a PEM private key',
        `key: ${PEM}`,
        'MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA',
      ],
      [
        'an access_token parameter',
        'GET /cb?access_token=abc123def456ghi789 HTTP/1.1',
        'abc123def456ghi789',
      ],
    ])('replaces %s', (_label, input, secret) => {
      const { text, count } = scrub(input);
      expect(text).not.toContain(secret);
      expect(text).toContain(R);
      expect(count).toBeGreaterThan(0);
    });

    it('keeps the scheme of an Authorization value', () => {
      expect(scrub(`Authorization: ${BEARER}`)).toEqual({
        text: `Authorization: Bearer ${R}`,
        count: 1,
      });
    });
  });

  describe('sample output', () => {
    it('replaces credentials in heroku logs and keeps the rest', () => {
      const logs = [
        '2026-12-11T10:00:00.123456+00:00 app[web.1]: Started GET "/" for 10.0.0.1',
        `2026-12-11T10:00:01.000000+00:00 app[web.1]: Authorization: ${BEARER}`,
        '2026-12-11T10:00:02.000000+00:00 heroku[router]: at=info method=GET path="/cb?code=oauthCodeValue123&state=xyz" host=x.herokuapp.com request_id=3f1c2b5e-1a2b-4c3d-8e9f-0a1b2c3d4e5f status=200',
        `2026-12-11T10:00:03.000000+00:00 app[web.1]: using ${GITHUB} for deploy`,
      ].join('\n');
      const { text, count } = scrub(logs);
      expect(text).not.toContain('fakeAccessToken0123456789');
      expect(text).not.toContain('oauthCodeValue123');
      expect(text).not.toContain(GITHUB);
      expect(count).toBe(3);
      expect(text).toContain('app[web.1]: Started GET "/" for 10.0.0.1');
      expect(text).toContain('state=xyz');
      expect(text).toContain('request_id=3f1c2b5e-1a2b-4c3d-8e9f-0a1b2c3d4e5f');
    });

    it('replaces a token in a psql result', () => {
      const psql = [
        ' id |      name      |                  token',
        '----+----------------+------------------------------------------',
        ` 1  | deploy-bot     | ${GITHUB}`,
        ' 2  | someone@x.test | not-a-secret',
        '(2 rows)',
      ].join('\n');
      const { text, count } = scrub(psql);
      expect(text).not.toContain(GITHUB);
      expect(text).toContain('someone@x.test');
      expect(text).toContain('(2 rows)');
      expect(count).toBe(1);
    });

    it('replaces the sensitive lines of env and heroku config output', () => {
      const env = [
        'PATH=/usr/local/bin:/usr/bin',
        'DYNO=run.1234',
        'WEB_CONCURRENCY=2',
        'FAKE_API_TOKEN=plainlookingvalue',
        'SECRET_KEY_BASE=0123456789abcdef',
        'export DB_PASSWORD="hunter2"',
        'REDIS_URL=redis://redis.example.com:6379',
        '=== my-app Config Vars',
        'STRIPE_API_KEY:        plainlookingvalue2',
        'LANG:                  en_US.UTF-8',
      ].join('\n');
      const { text, count } = scrub(env);
      for (const secret of [
        'plainlookingvalue',
        'plainlookingvalue2',
        '0123456789abcdef',
        'hunter2',
        'redis.example.com',
      ]) {
        expect(text, secret).not.toContain(secret);
      }
      expect(text).toContain(`FAKE_API_TOKEN=${R}`);
      expect(text).toContain(`STRIPE_API_KEY:        ${R}`);
      expect(text).toContain('PATH=/usr/local/bin:/usr/bin');
      expect(text).toContain('WEB_CONCURRENCY=2');
      expect(text).toContain('LANG:                  en_US.UTF-8');
      expect(count).toBe(5);
    });
  });

  describe('text that is left alone', () => {
    it.each([
      '2026-12-11T10:00:00.123456+00:00',
      '1765447200000',
      '{"max_tokens":256,"temperature":0.2}',
      'max_tokens=256',
      'request_id=3f1c2b5e-1a2b-4c3d-8e9f-0a1b2c3d4e5f',
      'release 9d3c1a7b2e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b',
      'app[web.1]: Started GET "/"',
      'Basic size dynos cost $7/month',
      'The key to the problem is the token bucket',
      'status_code=500 hotpath=1',
      'https://example.com:443/users/a/profile',
      'ada@example.com | +1 555-123-4567 | 123-45-6789',
    ])('%j', (input) => {
      expect(scrub(input)).toEqual({ text: input, count: 0 });
    });
  });

  describe('query parameters', () => {
    it('replaces OAuth, SSO and one-time values', () => {
      const input =
        '/x?code=c0de1&key=k3y1&auth=au7h1&sso=s5o1&assertion=as3rt&saml=sam1&nonce=n0nc3&otp=123456&state=keep';
      expect(scrub(input)).toEqual({
        text: `/x?code=${R}&key=${R}&auth=${R}&sso=${R}&assertion=${R}&saml=${R}&nonce=${R}&otp=${R}&state=keep`,
        count: 8,
      });
    });

    it('matches whole words, so sso_token is replaced and hotpath is not', () => {
      expect(scrub('?sso_token=abc&hotpath=abc').text).toBe(
        `?sso_token=${R}&hotpath=abc`
      );
    });
  });

  describe('counts', () => {
    it('counts each value once', () => {
      expect(scrub(`${GITHUB} and ${NPM} and ${AWS}`).count).toBe(3);
    });

    it('counts a DATABASE_URL line once, not once per pattern', () => {
      expect(
        scrub('DATABASE_URL=postgres://u:p4ssw0rd@h.example.com/db')
      ).toEqual({ text: `DATABASE_URL=${R}`, count: 1 });
    });

    it('does not count text that already is the replacement', () => {
      const already = `Authorization: Bearer ${R}\nSet-Cookie: sid=${R}\nAPI_TOKEN=${R}`;
      expect(scrub(already)).toEqual({ text: already, count: 0 });
    });

    it('cannot be inflated by repeating the replacement', () => {
      expect(scrub(`${GITHUB} ${R} ${R} ${R}`).count).toBe(1);
    });

    it('counts nothing on a second pass', () => {
      const once = scrub(`log ${GITHUB} Authorization: ${BEARER}`);
      expect(scrub(once.text)).toEqual({ text: once.text, count: 0 });
    });
  });

  describe('private keys', () => {
    it.each([
      [
        'an env line with a sensitive name',
        `SSH_PRIVATE_KEY=${MULTILINE_PEM}\nNEXT=1`,
      ],
      ['an env line with a plain name', `FOO=${MULTILINE_PEM}\nNEXT=1`],
      ['a quoted env value', `SSH_PRIVATE_KEY="${MULTILINE_PEM}"\nNEXT=1`],
      ['an inline pair', `app[web.1]: private_key=${MULTILINE_PEM}\nNEXT=1`],
      ['a JSON value', `{"private_key": "${PEM}"}\nNEXT=1`],
      ['a value after text', `KEY=x ${MULTILINE_PEM}\nNEXT=1`],
    ])('replaces the whole of a key in %s', (_label, input) => {
      const { text, count } = scrub(input);
      expect(text).not.toContain('MIIBVQIBADAN');
      expect(text).not.toContain('body2ndLine');
      expect(text).not.toContain('-----END');
      expect(text).toContain('NEXT=1');
      expect(count).toBeGreaterThanOrEqual(1);
    });

    it('counts a key under a sensitive name once', () => {
      expect(scrub(`SSH_PRIVATE_KEY=${MULTILINE_PEM}\nNEXT=1`).count).toBe(1);
    });
  });

  describe('name=value pairs inside a line', () => {
    it.each([
      [
        'a logfmt password',
        'at=info user=alice password=hunter2hunter2 status=200',
        'hunter2hunter2',
      ],
      [
        'an env var in a prefixed log line',
        '2026-12-11T10:00:00+00:00 app[web.1]: SECRET_KEY=abc123def456',
        'abc123def456',
      ],
      [
        'a CLI flag',
        'running: deploy --token=abc123def456 --app my-app',
        'abc123def456',
      ],
      ['a double-quoted value', 'config api_key="abc 123 def"', 'abc 123 def'],
      [
        'a single-quoted value',
        "set client_secret='abc123def456'",
        'abc123def456',
      ],
      ['a camelCase name', 'auth apiKey=abc123def456 ok', 'abc123def456'],
      ['a dashed name', 'header x-api-key=abc123def456', 'abc123def456'],
      [
        'a value in a query string',
        'GET /cb?state=1&client_secret=abc123def456&x=1',
        'abc123def456',
      ],
    ])('replaces %s', (_label, input, secret) => {
      const { text, count } = scrub(input);
      expect(text).not.toContain(secret);
      expect(count).toBe(1);
    });

    it('keeps the text around a pair', () => {
      expect(scrub('at=info password=hunter2hunter2 status=200').text).toBe(
        `at=info password=${R} status=200`
      );
    });

    it('replaces an unquoted value up to whitespace, separators and all', () => {
      expect(
        scrub('app[web.1]: starting with --db-password=Xy7;Qz9&mK,a<b>c now')
      ).toEqual({
        text: `app[web.1]: starting with --db-password=${R} now`,
        count: 1,
      });
    });

    it('stops at & in a query string', () => {
      expect(scrub('GET /cb?state=1&client_secret=abc123def456&x=1').text).toBe(
        `GET /cb?state=1&client_secret=${R}&x=1`
      );
    });

    it.each([
      ['a form body', 'password=abc&user=1', `password=${R}&user=1`],
      [
        'a fragment',
        'GET /cb#access_token=abc&state=2',
        `GET /cb#access_token=${R}&state=2`,
      ],
      [
        'a query and fragment',
        'GET /x?a=1#access_token=abc&state=2',
        `GET /x?a=1#access_token=${R}&state=2`,
      ],
      ['; separators', 'a=1;password=abc;b=2', `a=1;password=${R};b=2`],
      [
        'a value before a fragment',
        'GET /x?token=abc#top',
        `GET /x?token=${R}#top`,
      ],
    ])(
      'replaces one value in %s, counted once, with or without URL_RULE',
      (_label, text, out) => {
        expect(scrub(text)).toEqual({ text: out, count: 1 });
        const alone = new Scrubber({
          replacement: R,
          patterns: [createNameValueRule()],
        });
        expect(alone.scrubText(text)).toEqual({
          text: out,
          scrubbed: true,
          count: 1,
        });
      }
    );

    it('reads a flag at the start of the text to whitespace', () => {
      expect(scrub('--db-password=Xy7;Qz9&mK now')).toEqual({
        text: `--db-password=${R} now`,
        count: 1,
      });
    });

    it('replaces a quoted value with no closing quote to the end of the line', () => {
      expect(scrub('app[web.1]: token="abc123 truncated\nnext=1')).toEqual({
        text: `app[web.1]: token="${R}\nnext=1`,
        count: 1,
      });
      expect(scrub("app[web.1]: token='abc123 truncated").text).toBe(
        `app[web.1]: token='${R}`
      );
    });

    it('replaces a quoted value of any length', () => {
      expect(scrub(`app[web.1]: TOKEN="${'a'.repeat(5000)}" ok`)).toEqual({
        text: `app[web.1]: TOKEN="${R}" ok`,
        count: 1,
      });
    });

    it('leaves an empty value alone', () => {
      const text = 'app[web.1]: password="" ok';
      expect(scrub(text)).toEqual({ text, count: 0 });
    });
  });

  describe('quoted values', () => {
    it.each([
      [
        'JSON',
        '{"password":"hunter2","user":"u"}',
        `{"password":"${R}","user":"u"}`,
      ],
      ['JSON with spaces', '{ "apiKey" : "abc 123" }', `{ "apiKey" : "${R}" }`],
      [
        'JSON inside a JSON string',
        '"{\\"password\\":\\"hunter2\\",\\"user\\":\\"u\\"}"',
        `"{\\"password\\":\\"${R}\\",\\"user\\":\\"u\\"}"`,
      ],
      [
        'util.inspect output',
        "{ password: 'hunter2', user: 'u' }",
        `{ password: '${R}', user: 'u' }`,
      ],
      [
        'an escaped quote in the value',
        '{"password":"hun\\"ter2"}',
        `{"password":"${R}"}`,
      ],
    ])('replaces a value in %s', (_label, input, expected) => {
      expect(scrub(input)).toEqual({ text: expected, count: 1 });
    });

    it('leaves an unquoted value after a name and : inside a line alone', () => {
      const text = 'logged in with { password: 42 }';
      expect(scrub(text)).toEqual({ text, count: 0 });
    });
  });

  describe('values that run on into more of a shell word', () => {
    it.each([
      [
        'an escaped quote in a single-quoted env line',
        "SECRET='a'\\''b c d'",
        `SECRET=${R}`,
      ],
      [
        'an escaped quote in a single-quoted name: value line',
        "secret: 'it'\\''s a secret'",
        `secret: ${R}`,
      ],
      ['a double-quoted part glued on', 'TOKEN="a b"c', `TOKEN=${R}`],
      [
        'a quoted part glued to an unquoted value',
        "run --token=abc'def ghi' next",
        `run --token=${R} next`,
      ],
      [
        'a quoted part glued on in a query string',
        "?token='a b'c&x=1",
        `?token=${R}&x=1`,
      ],
    ])('replaces %s whole', (_label, input, expected) => {
      expect(scrub(input)).toEqual({ text: expected, count: 1 });
    });

    it('stops at punctuation, whitespace and the end of the line', () => {
      expect(scrub("{ password: 'a', user: 'u' }").text).toBe(
        `{ password: '${R}', user: 'u' }`
      );
      expect(scrub('SECRET="a b" c d').text).toBe(`SECRET="${R}" c d`);
      expect(scrub("SECRET='a'\nNEXT=1").text).toBe(`SECRET='${R}'\nNEXT=1`);
    });
  });

  describe('name: value lines in any case', () => {
    it.each([
      ['a lower-case name', 'password: hunter2', `password: ${R}`],
      ['a camelCase name', 'apiKey: abc123', `apiKey: ${R}`],
      ['a capitalized name', 'Password: hunter2', `Password: ${R}`],
      [
        'an indented YAML key',
        '  client_secret: abc123',
        `  client_secret: ${R}`,
      ],
      [
        'a name after a log prefix',
        'app[web.1]: DB_PASSWORD: x',
        `app[web.1]: DB_PASSWORD: ${R}`,
      ],
      [
        'a name after a timestamped log prefix',
        '2026-12-11T10:00:00+00:00 app[web.1]: password: Sup3rSecret',
        `2026-12-11T10:00:00+00:00 app[web.1]: password: ${R}`,
      ],
    ])('replaces %s', (_label, input, expected) => {
      expect(scrub(input)).toEqual({ text: expected, count: 1 });
    });

    it.each([
      'Error: connection refused',
      'app[web.1]: Status: ok',
      'heroku[router]: at=info path="/"',
    ])('leaves %j alone', (text) => {
      expect(scrub(text)).toEqual({ text, count: 0 });
    });
  });

  describe('names', () => {
    it.each([
      'PASSENGERS',
      'MONKEY',
      'KEYSPACE',
      'KEY_COUNT',
      'MAX_TOKENS',
      'PUBLIC_KEY',
      'PUBLIC_KEY_ID',
      'AWS_ACCESS_KEY_ID',
      'PASS_THROUGH',
      'TOKEN_TTL',
      'PWD',
      'SESSION_TIMEOUT',
      'COOKIE_DOMAIN',
      'AUTH_ENABLED',
      'SALT_ROUNDS',
      'WEB_CONCURRENCY',
      'max_tokens',
      'status_code',
      'request_id',
    ])('leaves %s alone', (name) => {
      expect(scrub(`${name}=some-value`).text).toBe(`${name}=some-value`);
    });

    it.each([
      'DATABASE_URL',
      'REDIS_URI',
      'SECRET_KEY_BASE',
      'DB_PASSWORD',
      'DB_PASS',
      'DB_PWD',
      'STRIPE_API_KEY',
      'FAKE_API_TOKEN',
      'GITHUB_TOKEN_V2',
      'AWS_SECRET_ACCESS_KEY',
      'BASIC_AUTH',
      'SENTRY_DSN',
      'HASH_SALT',
      'ADMIN_SESSION',
      'AUTH_COOKIE',
      'SSH_PRIVATE_KEY',
      'GPG_PASSPHRASE',
      'GOOGLE_CREDENTIALS',
      'TOKEN2',
      'SECRET1',
      'ADMIN_PASSWORD2',
      'DATABASE_URL_2',
      'AWSKey',
      'APIKey',
      'apiKey',
      'accessToken',
      'client_secret',
      'x-api-key',
    ])('replaces %s', (name) => {
      expect(scrub(`${name}=some-value`).text).toBe(`${name}=${R}`);
    });
  });

  describe('createNameValueRule', () => {
    it('takes a name test', () => {
      const rule = createNameValueRule({
        isSensitiveName: (name) =>
          isSensitiveName(name) || /_UR[LI]$/i.test(name),
      });
      const custom = new Scrubber({ replacement: R, patterns: [rule] });
      expect(
        custom.scrubText('WEBHOOK_URL=https://h.example.com/x\nPORT=5000').text
      ).toBe(`WEBHOOK_URL=${R}\nPORT=5000`);
      expect(scrub('WEBHOOK_URL=https://h.example.com/x').count).toBe(0);
    });

    it('takes isSensitiveName: undefined as the default', () => {
      const rule = createNameValueRule({ isSensitiveName: undefined });
      expect(
        new Scrubber({ patterns: [rule] }).scrubText('token=abc').text
      ).toBe('token=[SCRUBBED]');
    });

    it('returns one frozen rule named name-value', () => {
      const rule = createNameValueRule();
      expect(Object.isFrozen(rule)).toBe(true);
      expect(rule.name).toBe('name-value');
    });

    it.each([
      ['env-line', 'API_KEY=abc def', 'API_KEY=[SCRUBBED]'],
      ['colon-line', 'api_key: abc def', 'api_key: [SCRUBBED]'],
      ['quoted', '{"api_key":"abc def"}', '{"api_key":"[SCRUBBED]"}'],
      ['inline', 'x api_key=abc def', 'x api_key=[SCRUBBED] def'],
    ] as const)('finds only the %s form when asked: %s', (form, text, out) => {
      const only = new Scrubber({
        patterns: [createNameValueRule({ forms: [form] })],
      });
      expect(only.scrubText(text).text).toBe(out);
    });

    it('leaves out the forms not asked for', () => {
      const prose = new Scrubber({
        patterns: [createNameValueRule({ forms: ['quoted', 'inline'] })],
      });
      expect(prose.scrubText('Token: expired, run heroku login').text).toBe(
        'Token: expired, run heroku login'
      );
      expect(scrub('Token: expired, run heroku login').text).toBe(
        `Token: ${R}`
      );
    });

    it('applies the forms in its own order, whatever order they are given in', () => {
      const text = 'API_KEY="abc" def';
      const given = new Scrubber({
        patterns: [createNameValueRule({ forms: ['quoted', 'env-line'] })],
      });
      const listed = new Scrubber({
        patterns: [createNameValueRule({ forms: ['env-line', 'quoted'] })],
      });
      expect(given.scrubText(text)).toEqual(listed.scrubText(text));
    });

    it('finds nothing with forms: []', () => {
      const none = new Scrubber({
        patterns: [createNameValueRule({ forms: [] })],
      });
      expect(none.scrubText('API_KEY=abc\ntoken=x').scrubbed).toBe(false);
    });

    it('throws a RangeError for an unknown form', () => {
      expect(() =>
        createNameValueRule({ forms: ['yaml' as NameValueForm] })
      ).toThrow(new RangeError('Unknown name/value form: yaml'));
    });

    it('works when the name test scrubs text with the same rule', () => {
      const inner = new Scrubber({ patterns: [createNameValueRule()] });
      const rule = createNameValueRule({
        isSensitiveName: (name) => {
          inner.scrubText('password=x token=y\nAPI_KEY=z');
          return isSensitiveName(name);
        },
      });
      const outer = new Scrubber({ patterns: [rule] });
      expect(
        outer.scrubText('password=a user=b token=c\nAPI_KEY=d\nPORT=1').text
      ).toBe(
        'password=[SCRUBBED] user=b token=[SCRUBBED]\nAPI_KEY=[SCRUBBED]\nPORT=1'
      );
    });

    it('works when the name test reuses the rule', () => {
      let inside = false;
      const rule: TextRule = createNameValueRule({
        isSensitiveName: (name) => {
          if (!inside) {
            inside = true;
            rule.apply('a=1 password=2', (secret) => secret);
            inside = false;
          }
          return isSensitiveName(name);
        },
      });
      const outer = new Scrubber({ patterns: [rule] });
      expect(outer.scrubText('x=1 password=a y=2 token=b').text).toBe(
        'x=1 password=[SCRUBBED] y=2 token=[SCRUBBED]'
      );
    });
  });

  describe('time', () => {
    const FIVE_MB = 5 * 1024 * 1024;

    it('scans a 5 MB log in under 10 seconds', () => {
      const line = (i: number): string =>
        i % 500 === 0
          ? `2026-12-11T10:00:00.000000+00:00 app[web.1]: Authorization: Bearer fakeAccessToken${i}0123\n`
          : `2026-12-11T10:00:00.000000+00:00 app[web.1]: GET /items/${i} 200 3ms request_id=3f1c2b5e-1a2b-4c3d-8e9f-0a1b2c3d4e5f\n`;
      const parts: string[] = [];
      for (let i = 0, size = 0; size < FIVE_MB; i++) {
        const next = line(i);
        parts.push(next);
        size += next.length;
      }
      const started = Date.now();
      const { text, count } = scrub(parts.join(''));
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(count).toBeGreaterThan(50);
      expect(text).not.toContain('fakeAccessToken500');
    }, 30_000);

    it('scans 5 MB of text that invites backtracking in under 20 seconds', () => {
      const adversarial = [
        `${'a:'.repeat(1000)}\n`,
        `${'://'.repeat(1000)}\n`,
        `${'Bearer '.repeat(500)}\n`,
        `${'x'.repeat(5000)}@\n`,
        `${' '.repeat(5000)}=\n`,
        `${'AB_'.repeat(2000)}\n`,
        `${'?code'.repeat(1000)}\n`,
        `${'a='.repeat(2000)}\n`,
        `${'-'.repeat(5000)}=x\n`,
        `${'a.'.repeat(3000)}=\n`,
        `password=${'"'.repeat(3000)}\n`,
        `${'token'.repeat(1000)}=${'v'.repeat(5000)}\n`,
        `${'"a":'.repeat(2000)}\n`,
        `${'\\"a\\":'.repeat(1000)}\n`,
        `password=${'-----BEGIN'.repeat(1000)}\n`,
        `${'k: '.repeat(2000)}\n`,
        `password='a'${"\\''b".repeat(2000)}\n`,
        `${"token=a'".repeat(2000)}\n`,
      ].join('');
      const big = adversarial.repeat(Math.ceil(FIVE_MB / adversarial.length));
      const started = Date.now();
      scrub(big);
      expect(Date.now() - started).toBeLessThan(20_000);
    }, 60_000);

    it('scans a 5 MB logfmt log in under 10 seconds', () => {
      const line =
        'at=info method=GET path="/items" host=example.com request_id=abc fwd="1.2.3.4" dyno=web.1 connect=1ms service=5ms status=200 bytes=512 password=hunter2hunter2\n';
      const big = line.repeat(Math.ceil(FIVE_MB / line.length));
      const started = Date.now();
      const { text } = scrub(big);
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(text).not.toContain('hunter2hunter2');
      expect(text).toContain('status=200');
    }, 30_000);
  });
});
