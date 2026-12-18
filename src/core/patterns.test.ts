import { describe, expect, it } from 'vitest';
import { CREDENTIAL_PATTERNS, PII_PATTERNS } from './patterns.js';
import { Scrubber } from './scrubber.js';

const scrubber = new Scrubber({ patterns: CREDENTIAL_PATTERNS });

function scrub(text: string): string {
  return scrubber.scrub(text).data;
}

describe('CREDENTIAL_PATTERNS', () => {
  it('is frozen', () => {
    expect(Object.isFrozen(CREDENTIAL_PATTERNS)).to.equal(true);
  });

  describe('Heroku API tokens', () => {
    it('scrubs an HRKU token', () => {
      expect(scrub('token HRKU-AAbc_12-xyz expired')).to.equal(
        'token [SCRUBBED] expired'
      );
    });

    it('scrubs a token right after an ANSI color code', () => {
      expect(scrub('\x1b[1mHRKU-AAbc123\x1b[22m')).to.equal(
        '\x1b[1m[SCRUBBED]\x1b[22m'
      );
    });
  });

  describe('PEM private keys', () => {
    const body = 'MIIEpAIBAAKCAQEA1x+/9z\nQk7wR2s0pX=\n';

    it('keeps the BEGIN line and scrubs the body and END line', () => {
      for (const label of [
        'RSA PRIVATE KEY',
        'PRIVATE KEY',
        'ENCRYPTED PRIVATE KEY',
        'EC PRIVATE KEY',
        'OPENSSH PRIVATE KEY',
        'PGP PRIVATE KEY BLOCK',
      ]) {
        expect(
          scrub(
            `invalid key: -----BEGIN ${label}-----\n${body}-----END ${label}-----\nretry`
          )
        ).to.equal(`invalid key: -----BEGIN ${label}-----[SCRUBBED]\nretry`);
      }
    });

    it('scrubs an encrypted key with Proc-Type and DEK-Info headers', () => {
      expect(
        scrub(
          '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n\n' +
            body +
            '-----END RSA PRIVATE KEY-----'
        )
      ).to.equal('-----BEGIN RSA PRIVATE KEY-----[SCRUBBED]');
    });

    it('scrubs a key cut off before its END line', () => {
      expect(scrub(`-----BEGIN PRIVATE KEY-----\n${body}`)).to.equal(
        '-----BEGIN PRIVATE KEY-----[SCRUBBED]'
      );
    });

    it('scrubs a JSON-escaped key and keeps the next field', () => {
      const json = JSON.stringify({
        key: `-----BEGIN PRIVATE KEY-----\n${body}-----END PRIVATE KEY-----\n`,
        name: 'x',
      });
      expect(scrub(json)).to.equal(
        '{"key":"-----BEGIN PRIVATE KEY-----[SCRUBBED]\\n","name":"x"}'
      );
    });

    it('scrubs a key split across lines by util.inspect', () => {
      // What Node's util.inspect prints for an object holding a PEM key.
      const inspected = [
        '{',
        "  key: '-----BEGIN PRIVATE KEY-----\\n' +",
        "    'MIIEpAIBAAKCAQEA1x+/9z\\n' +",
        "    'MIIEpAIBAAKCAQEA1x+/9z\\n' +",
        "    '-----END PRIVATE KEY-----\\n',",
        "  name: 'x'",
        '}',
      ].join('\n');
      expect(scrub(inspected)).to.equal(
        [
          '{',
          "  key: '-----BEGIN PRIVATE KEY-----[SCRUBBED]\\n',",
          "  name: 'x'",
          '}',
        ].join('\n')
      );
    });

    it('leaves certificates and public keys alone', () => {
      for (const text of [
        `-----BEGIN CERTIFICATE-----\n${body}-----END CERTIFICATE-----`,
        `-----BEGIN PUBLIC KEY-----\n${body}-----END PUBLIC KEY-----`,
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('long credentials', () => {
    const long = 'A1'.repeat(8000);

    it('scrubs a credential up to 16,384 characters in full', () => {
      expect(scrub(`Authorization: Bearer ${long}`)).to.equal(
        'Authorization: Bearer [SCRUBBED]'
      );
      expect(
        scrub(`{"authorization":"Digest response=\\"${long}\\""}`)
      ).to.equal('{"authorization":"Digest [SCRUBBED]"}');
      expect(scrub(`Authorization: Foo sig="${long}"`)).to.equal(
        'Authorization: [SCRUBBED]'
      );
      expect(scrub(`sent Bearer ${long} to the API`)).to.equal(
        'sent Bearer [SCRUBBED] to the API'
      );
      expect(scrub(`Basic ${long}==`)).to.equal('Basic [SCRUBBED]');
      expect(scrub(`HRKU-${long}`)).to.equal('[SCRUBBED]');
    });
  });

  describe('Authorization header values', () => {
    it('keeps the scheme and scrubs the credential', () => {
      expect(scrub('Authorization: Basic dXNlcjpwYXNz')).to.equal(
        'Authorization: Basic [SCRUBBED]'
      );
      expect(scrub('authorization: bearer x1')).to.equal(
        'authorization: bearer [SCRUBBED]'
      );
    });

    it('scrubs a value without a scheme', () => {
      expect(scrub("headers: { authorization: 'abcdef' }")).to.equal(
        "headers: { authorization: '[SCRUBBED]' }"
      );
    });

    it('scrubs a JSON header value', () => {
      expect(scrub('{"authorization":"Bearer x1"}')).to.equal(
        '{"authorization":"Bearer [SCRUBBED]"}'
      );
    });

    it('scrubs a short value the standalone Bearer pattern would skip', () => {
      expect(scrub('Authorization: Bearer abc')).to.equal(
        'Authorization: Bearer [SCRUBBED]'
      );
    });

    it('scrubs every parameter of a Digest, OAuth or Token value', () => {
      expect(
        scrub('Authorization: Digest username="u", response="deadbeef0123"')
      ).to.equal('Authorization: Digest [SCRUBBED]');
      expect(scrub('Authorization: OAuth oauth_token="tok123456"')).to.equal(
        'Authorization: OAuth [SCRUBBED]'
      );
      expect(scrub('Authorization: Token token="abc123secret"')).to.equal(
        'Authorization: Token [SCRUBBED]'
      );
    });

    it('scrubs a Negotiate or NTLM value', () => {
      const blob = ['TlRMTVNTUAAB', 'AAAAB4IIog'].join('');
      expect(scrub(`Authorization: Negotiate ${blob}==`)).to.equal(
        'Authorization: Negotiate [SCRUBBED]'
      );
      expect(scrub(`Authorization: NTLM ${blob}==`)).to.equal(
        'Authorization: NTLM [SCRUBBED]'
      );
      expect(scrub(`{"authorization":"Negotiate ${blob}=="}`)).to.equal(
        '{"authorization":"Negotiate [SCRUBBED]"}'
      );
    });

    it('scrubs a Digest parameter containing & inside quotes', () => {
      expect(
        scrub('Authorization: Digest uri="/a?x=1&y=2", response="deadbeef0123"')
      ).to.equal('Authorization: Digest [SCRUBBED]');
    });

    it('scrubs the scheme word along with the value for an unknown scheme', () => {
      expect(
        scrub(
          'Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261113/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5f'
        )
      ).to.equal('Authorization: [SCRUBBED]');
    });

    it('stops a quoted value at its closing quote', () => {
      expect(
        scrub(
          '{"authorization":"Digest username=\\"u\\", response=\\"deadbeef\\"","host":"h"}'
        )
      ).to.equal('{"authorization":"Digest [SCRUBBED]","host":"h"}');
      expect(
        scrub(
          `{ authorization: 'Digest username="u", response="deadbeef"', host: 'h' }`
        )
      ).to.equal(`{ authorization: 'Digest [SCRUBBED]', host: 'h' }`);
    });

    it('keeps the punctuation that closes the value', () => {
      expect(scrub('failed (Authorization: Bearer abc123)')).to.equal(
        'failed (Authorization: Bearer [SCRUBBED])'
      );
      expect(scrub('[Authorization: Bearer abc123]')).to.equal(
        '[Authorization: Bearer [SCRUBBED]]'
      );
      expect(scrub('<Authorization: Basic dXNlcjpwYXNz>')).to.equal(
        '<Authorization: Basic [SCRUBBED]>'
      );
      expect(scrub('failed (Authorization: Digest response="x1")')).to.equal(
        'failed (Authorization: Digest [SCRUBBED])'
      );
    });

    it('keeps the rest of a query string', () => {
      expect(scrub('authorization=abc12345&user=bob')).to.equal(
        'authorization=[SCRUBBED]&user=bob'
      );
    });

    it('scrubs an HRKU token in a header without doubling the replacement', () => {
      expect(
        scrub(
          'connect to postgres://u:p4ss@host/db failed (Authorization: Bearer HRKU-abc123)'
        )
      ).to.equal(
        'connect to postgres://[SCRUBBED]@host/db failed (Authorization: Bearer [SCRUBBED])'
      );
    });

    it('leaves a value already replaced by an earlier pattern alone', () => {
      const combined = new Scrubber({
        patterns: [...PII_PATTERNS, ...CREDENTIAL_PATTERNS],
      });
      expect(
        combined.scrub('(Authorization: Bearer eyJhbGc.eyJzdWI.c2lnbmF0dXJl)')
          .data
      ).to.equal('(Authorization: Bearer [SCRUBBED])');
    });
  });

  describe('Bearer and Basic values', () => {
    it('scrubs a Bearer credential', () => {
      expect(scrub('sent Bearer abc123def456 to the API')).to.equal(
        'sent Bearer [SCRUBBED] to the API'
      );
    });

    it('scrubs a Basic credential, padding included', () => {
      expect(scrub('Basic dXNlcjpwYXNzd29yZA==')).to.equal('Basic [SCRUBBED]');
    });

    it('scrubs a UUID-format token', () => {
      expect(
        scrub('sent Bearer 01234567-89ab-cdef-0123-456789abcdef')
      ).to.equal('sent Bearer [SCRUBBED]');
    });

    it('scrubs a credential after an uppercase scheme', () => {
      expect(scrub('sent BEARER abc123def456 to the API')).to.equal(
        'sent BEARER [SCRUBBED] to the API'
      );
      expect(scrub('BASIC dXNlcjpwYXNzd29yZA==')).to.equal('BASIC [SCRUBBED]');
    });

    it('scrubs a whole Bearer value with characters outside RFC 6750', () => {
      expect(
        scrub('authorization failed: Bearer abc:def-secret!value')
      ).to.equal('authorization failed: Bearer [SCRUBBED]');
      expect(scrub('sent Bearer HRKU-abc!def,ghi to the API')).to.equal(
        'sent Bearer [SCRUBBED] to the API'
      );
    });

    it('keeps punctuation after a Bearer value', () => {
      for (const [text, expected] of [
        ['rejected Bearer abc123def456.', 'rejected Bearer [SCRUBBED].'],
        ['(sent Bearer abc123def456)', '(sent Bearer [SCRUBBED])'],
        ['Bearer abc123def456, then', 'Bearer [SCRUBBED], then'],
        ['tried Bearer abc:def-secret!', 'tried Bearer [SCRUBBED]!'],
      ] as const) {
        expect(scrub(text)).to.equal(expected);
      }
    });

    it('stops a Bearer value at a backslash, so a JSON-escaped quote is kept', () => {
      expect(scrub('{"error":"rejected \\"Bearer abc123def456\\""}')).to.equal(
        '{"error":"rejected \\"Bearer [SCRUBBED]\\""}'
      );
    });

    it('leaves a Bearer value that is already scrubbed alone', () => {
      expect(scrub('sent Bearer [SCRUBBED]!')).to.equal(
        'sent Bearer [SCRUBBED]!'
      );
    });

    it('leaves short and all-lowercase values alone', () => {
      for (const text of [
        'sent Bearer abc123',
        'sent Bearer abcdefghijkl',
        'sent Basic dTpw',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });

    it('leaves prose alone', () => {
      for (const text of [
        'Basic size dynos are not available in this region',
        'Upgrade from the Basic Professional plan',
        'the bearer instrument',
        'Bearer tokens expire after eight hours',
        'BASIC PLAN',
        'BEARER TOKEN REQUIRED',
        'BASIC AUTHENTICATION FAILED',
        'BEARER AUTHENTICATION REQUIRED',
        'Bearer AUTHENTICATION',
        'Bearer AUTHENTICATION, or',
        'the bearer authentication.',
        'Bearer authentication failed: retry',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('URL credentials', () => {
    it('scrubs the username and password', () => {
      expect(scrub('postgres://user:pass@host:5432/db')).to.equal(
        'postgres://[SCRUBBED]@host:5432/db'
      );
    });

    it('scrubs a password with an empty username', () => {
      expect(
        scrub('rediss://:p4ssw0rd@ec2-1-2-3-4.compute-1.amazonaws.com:6379')
      ).to.equal(
        'rediss://[SCRUBBED]@ec2-1-2-3-4.compute-1.amazonaws.com:6379'
      );
    });

    it('scrubs a password with an unencoded / or @', () => {
      expect(scrub('postgres://u:p@ss/word@h/db')).to.equal(
        'postgres://[SCRUBBED]@h/db'
      );
    });

    it('scrubs each URL on its own', () => {
      expect(
        scrub('from postgres://u:p@a/db to https://b.example.com')
      ).to.equal('from postgres://[SCRUBBED]@a/db to https://b.example.com');
    });

    it('stays inside one JSON string or quoted value', () => {
      expect(scrub('{"db":"postgres://u:p@h/db","email":"x@y.com"}')).to.equal(
        '{"db":"postgres://[SCRUBBED]@h/db","email":"x@y.com"}'
      );
      expect(scrub("{ db: 'postgres://u:p@h/db', email: 'x@y.com' }")).to.equal(
        "{ db: 'postgres://[SCRUBBED]@h/db', email: 'x@y.com' }"
      );
      expect(scrub('see <postgres://u:p@h/db> or x@y.com')).to.equal(
        'see <postgres://[SCRUBBED]@h/db> or x@y.com'
      );
    });

    it('leaves a URL without a password alone', () => {
      for (const text of [
        'https://user@github.com/heroku/cli.git',
        'https://devcenter.heroku.com/articles/heroku-cli',
        'https://api.heroku.com:443/apps',
        'contact support@heroku.com',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('Cookie, X-Api-Key and Heroku-Two-Factor-Code values', () => {
    it('scrubs the whole header value', () => {
      expect(
        scrub(
          'Cookie: heroku_session=1; heroku_user_session=abc123\nAccept: */*'
        )
      ).to.equal('Cookie: [SCRUBBED]\nAccept: */*');
      expect(scrub('Set-Cookie: sid=s%3Aabc123; Path=/; HttpOnly')).to.equal(
        'Set-Cookie: [SCRUBBED]'
      );
      expect(scrub('X-Api-Key: 0123456789abcdef')).to.equal(
        'X-Api-Key: [SCRUBBED]'
      );
      expect(scrub('Heroku-Two-Factor-Code: 123456')).to.equal(
        'Heroku-Two-Factor-Code: [SCRUBBED]'
      );
    });

    it('scrubs JSON and object-literal values', () => {
      expect(scrub('{"cookie":"sid=abc; user=1","accept":"*/*"}')).to.equal(
        '{"cookie":"[SCRUBBED]","accept":"*/*"}'
      );
      expect(scrub("{ 'x-api-key': 'abc123', accept: '*/*' }")).to.equal(
        "{ 'x-api-key': '[SCRUBBED]', accept: '*/*' }"
      );
    });

    it('scrubs a Set-Cookie array as Node gives it', () => {
      expect(
        scrub(
          "{ 'set-cookie': [ 'sid=abc; Path=/', 'csrf=def' ], vary: 'Accept' }"
        )
      ).to.equal("{ 'set-cookie': [[SCRUBBED]], vary: 'Accept' }");
      expect(scrub('{"set-cookie":["sid=abc"],"vary":"Accept"}')).to.equal(
        '{"set-cookie":[[SCRUBBED]],"vary":"Accept"}'
      );
    });

    it('scrubs the rest of an unquoted Cookie value after quotes and brackets', () => {
      expect(scrub("Cookie: a=b; x='y'; session=s3cr3t\nAccept: */*")).to.equal(
        'Cookie: [SCRUBBED]\nAccept: */*'
      );
      expect(scrub('Cookie: a="x y"; session=s3cr3t')).to.equal(
        'Cookie: [SCRUBBED]'
      );
      expect(
        scrub('{"msg":"sent Cookie: sid=abc; x=1","level":"info"}')
      ).to.equal('{"msg":"sent Cookie: [SCRUBBED]","level":"info"}');
    });

    it('gives the same text, and reports nothing scrubbed, when scrubbed twice', () => {
      for (const text of [
        'Cookie: sid=abc; user=1',
        'Set-Cookie: sid=abc; Path=/',
        'cookie=sid=abc; csrf=def status=500',
        '{"cookie":"sid=abc"}',
        "{ 'set-cookie': [ 'sid=abc; Path=/', 'csrf=def' ], vary: 'Accept' }",
        'X-Api-Key: 0123456789abcdef',
      ]) {
        const once = scrub(text);
        const twice = scrubber.scrub(once);
        expect(twice.data, text).to.equal(once);
        expect(twice.scrubbed, text).to.equal(false);
      }
    });

    it('scrubs the cookies after a replacement marker', () => {
      for (const marker of ['[SCRUBBED]', '[REDACTED]']) {
        expect(scrub(`Cookie: ${marker}; sid=s3cr3t`)).to.equal(
          'Cookie: [SCRUBBED]'
        );
        expect(scrub(`cookie=${marker};sid=s3cr3t status=500`)).to.equal(
          'cookie=[SCRUBBED] status=500'
        );
      }
    });

    it('scrubs a Cookie value in full with either preset first', () => {
      const text = 'Cookie: email=jo@example.com; heroku_session=s3cr3t';
      for (const patterns of [
        [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
        [...PII_PATTERNS, ...CREDENTIAL_PATTERNS],
      ]) {
        expect(new Scrubber({ patterns }).scrub(text).data).to.equal(
          'Cookie: [SCRUBBED]'
        );
      }
    });

    it('stops a cookie= parameter at whitespace or &', () => {
      expect(scrub('?cookie=1&page=2&request_id=abc status=500')).to.equal(
        '?cookie=[SCRUBBED]&page=2&request_id=abc status=500'
      );
      expect(scrub('set-cookie=none status=500 request_id=abc')).to.equal(
        'set-cookie=[SCRUBBED] status=500 request_id=abc'
      );
      expect(scrub('cookie=sid=abc; csrf=def status=500')).to.equal(
        'cookie=[SCRUBBED] status=500'
      );
      expect(scrub('cookie=[SCRUBBED] status=500')).to.equal(
        'cookie=[SCRUBBED] status=500'
      );
    });

    it('leaves other uses of the words alone', () => {
      for (const text of [
        'cookies are disabled',
        'the cookie was not set',
        'set an api key with --api-key',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('query and form parameters', () => {
    it('scrubs secret parameters in a URL', () => {
      expect(
        scrub(
          'GET https://api.example.com/cb?code=abc&access_token=s3cr3t&state=x'
        )
      ).to.equal(
        'GET https://api.example.com/cb?code=[SCRUBBED]&access_token=[SCRUBBED]&state=x'
      );
      expect(
        scrub('redirect to https://app.example.com/#id_token=abc.def')
      ).to.equal('redirect to https://app.example.com/#id_token=[SCRUBBED]');
      expect(
        scrub('see https://x.blob.core.windows.net/c/f?sv=2024&sig=abc%2Bdef')
      ).to.equal(
        'see https://x.blob.core.windows.net/c/f?sv=2024&sig=[SCRUBBED]'
      );
    });

    it('scrubs a presigned S3 URL', () => {
      expect(
        scrub(
          'https://s3.amazonaws.com/b/slug.tgz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ID%2F20261210%2Fus-east-1%2Fs3&X-Amz-Security-Token=FwoGZXIvYXdz&X-Amz-SignedHeaders=host&X-Amz-Signature=abc123'
        )
      ).to.equal(
        'https://s3.amazonaws.com/b/slug.tgz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=[SCRUBBED]&X-Amz-Security-Token=[SCRUBBED]&X-Amz-SignedHeaders=host&X-Amz-Signature=[SCRUBBED]'
      );
    });

    it('scrubs secret parameters in a form body', () => {
      expect(
        scrub(
          'grant_type=password&username=u&password=hunter2&client_secret=abc'
        )
      ).to.equal(
        'grant_type=password&username=u&password=[SCRUBBED]&client_secret=[SCRUBBED]'
      );
      expect(scrub('user%5Bpassword%5D=hunter2&user%5Bemail%5D=a')).to.equal(
        'user%5Bpassword%5D=[SCRUBBED]&user%5Bemail%5D=a'
      );
      expect(
        scrub(
          'user[password]=a&password_confirmation=b&aws_secret_access_key=c'
        )
      ).to.equal(
        'user[password]=[SCRUBBED]&password_confirmation=[SCRUBBED]&aws_secret_access_key=[SCRUBBED]'
      );
    });

    it('scrubs OAuth and one-time codes and verifiers', () => {
      expect(
        scrub(
          'GET /cb?code=AbC123xyz&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p&state=q'
        )
      ).to.equal('GET /cb?code=[SCRUBBED]&code_verifier=[SCRUBBED]&state=q');
      expect(
        scrub(
          '#auth_code=a&deviceCode=b&user[otp_code]=c&OTP-CODE=d&oauth_verifier=e'
        )
      ).to.equal(
        '#auth_code=[SCRUBBED]&deviceCode=[SCRUBBED]&user[otp_code]=[SCRUBBED]&OTP-CODE=[SCRUBBED]&oauth_verifier=[SCRUBBED]'
      );
      expect(scrub('request body: code=abc&grant_type=x')).to.equal(
        'request body: code=[SCRUBBED]&grant_type=x'
      );
    });

    it('leaves other codes alone', () => {
      for (const text of [
        '?error_code=E42&statusCode=500&code_challenge=abc&promo_code=x&superuser_code=y',
        'status=500 code=E123 request_id=abc',
        'exit code=1',
        '{"body":"code=abc"}',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });

    it('leaves parameters whose name only starts with a secret word alone', () => {
      const text = '?max_tokens=100&password_policy=strict&token_type=bearer';
      expect(scrub(text)).to.equal(text);
    });

    it('leaves pagination and progress tokens alone', () => {
      const text =
        '?next_page_token=abc&pageToken=def&progressToken=p1&nextToken=n&continuation_token=c';
      expect(scrub(text)).to.equal(text);
      expect(scrub('?page=2&access_token=abc&csrf_token=def')).to.equal(
        '?page=2&access_token=[SCRUBBED]&csrf_token=[SCRUBBED]'
      );
    });

    it('scrubs a form body inside other text', () => {
      expect(scrub('request body: password=hunter2&user=u')).to.equal(
        'request body: password=[SCRUBBED]&user=u'
      );
      expect(
        scrub('{"body":"client_secret=abc&grant_type=client_credentials"}')
      ).to.equal(
        '{"body":"client_secret=[SCRUBBED]&grant_type=client_credentials"}'
      );
      expect(scrub('POST /token (refresh_token=abc&scope=x)')).to.equal(
        'POST /token (refresh_token=[SCRUBBED]&scope=x)'
      );
    });

    it('leaves a single parameter in other text alone', () => {
      for (const text of [
        '{"body":"password=hunter2"}',
        'the password=x & y form',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });

    it('leaves other parameters and prose alone', () => {
      for (const text of [
        'https://api.heroku.com/apps?page=2&sort=name',
        'export DATABASE_PASSWORD=hunter2',
        'the token=value form is deprecated',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('JSON Web Tokens', () => {
    it('scrubs a signed JWT', () => {
      expect(
        scrub(
          'jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk expired'
        )
      ).to.equal('jwt [SCRUBBED] expired');
    });

    it('scrubs an unsigned JWT', () => {
      expect(
        scrub('jwt eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0. expired')
      ).to.equal('jwt [SCRUBBED] expired');
    });

    it('scrubs a JWT after a hyphenated prefix', () => {
      expect(
        scrub('sent Bearer-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln now')
      ).to.equal('sent Bearer-[SCRUBBED] now');
    });

    it('scrubs a JWT with a segment longer than 16,384 characters in full', () => {
      expect(scrub(`jwt eyJ${'a'.repeat(20_000)}.eyJb.c2ln end`)).to.equal(
        'jwt [SCRUBBED] end'
      );
    });

    it('leaves a lone base64 JSON object alone', () => {
      const text = 'header eyJhbGciOiJIUzI1NiJ9 only';
      expect(scrub(text)).to.equal(text);
    });
  });

  describe('third-party tokens', () => {
    const alnum36 = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789';

    it('scrubs tokens with a known prefix', () => {
      // These are all fake, made-up values in each provider's token format, not real credentials.
      for (const token of [
        // Fake GitHub tokens
        `ghp_${alnum36}`,
        `gho_${alnum36}`,
        `ghs_${alnum36}`,
        `github_pat_11ABCDEFG0123456789_${alnum36}`,
        // Fake npm token
        `npm_${alnum36}`,
        // AWS's documented example access key IDs
        'AKIAIOSFODNN7EXAMPLE',
        'ASIAIOSFODNN7EXAMPLE',
        // Fake Slack tokens
        'xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOp',
        'xoxp-123456789012-abcdefABCDEF',
        // Fake Stripe keys
        'sk_live_51HabcdefghijklmnopqrstuvWXYZ',
        'rk_test_51HabcdefghijklmnopqrstuvWXYZ',
        // Fake Anthropic and OpenAI keys
        'sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789',
        'sk-proj-abcdefghijklmnopqrstuvwxyz0123456789',
      ]) {
        expect(scrub(`token ${token} leaked`), token).to.equal(
          'token [SCRUBBED] leaked'
        );
      }
    });

    it('keeps the org ID of a Salesforce session ID', () => {
      expect(
        scrub(
          'sid 00D5g000004XyZ1!AQ4AQFzExample_SessionId.abcdefghijklmnopqrstuvwxyz0123456789 rejected'
        )
      ).to.equal('sid 00D5g000004XyZ1![SCRUBBED] rejected');
    });

    it('leaves near misses alone', () => {
      for (const text of [
        'npm_config_registry=https://registry.npmjs.org/',
        'npm_package_version is set',
        'ghp_short',
        'AKIA1234',
        'task_live_abcdefghijklmnopqrstuvwxyz',
        'sk-learn is a Python library',
        'org 00D5g000004XyZ1 has no session',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  describe('webhook URLs', () => {
    // Fake values in each service's format, split so secret scanners don't
    // take them for real webhook URLs.
    const slack = 'https://hooks.slack' + '.com';
    const discord = 'https://discord' + '.com/api';
    const secret = 'AbCdEfGhIjKlMnOpQrStUvWx';

    it('replaces the path of Slack webhook URLs', () => {
      for (const kind of ['services', 'workflows', 'triggers', 'commands']) {
        expect(
          scrub(
            `posting to ${slack}/${kind}/T00000000/B00000000/${secret} failed`
          )
        ).to.equal(`posting to ${slack}/${kind}/[SCRUBBED] failed`);
      }
      expect(
        scrub(`https://hooks.slack-gov.com/services/T0/B0/${secret}`)
      ).to.equal('https://hooks.slack-gov.com/services/[SCRUBBED]');
      expect(
        scrub(`HTTPS://HOOKS.SLACK.COM/SERVICES/T0/B0/${secret}`)
      ).to.equal('HTTPS://HOOKS.SLACK.COM/SERVICES/[SCRUBBED]');
    });

    it('replaces the path after a port or a trailing dot on the host', () => {
      expect(scrub(`${slack}:443/services/T0/B0/${secret}`)).to.equal(
        `${slack}:443/services/[SCRUBBED]`
      );
      expect(scrub(`${slack}./services/T0/B0/${secret}`)).to.equal(
        `${slack}./services/[SCRUBBED]`
      );
    });

    it('replaces the path of a JSON-escaped or percent-encoded webhook URL', () => {
      const escaped = String.raw`{"body":"{\"url\":\"https:\/\/hooks.slack.com\/services\/T0\/B0\/${secret}\"}"}`;
      expect(scrub(escaped)).to.equal(
        String.raw`{"body":"{\"url\":\"https:\/\/hooks.slack.com\/services\/[SCRUBBED]\"}"}`
      );
      expect(
        scrub(
          `/notify?url=https%3A%2F%2Fhooks.slack.com%2Fservices%2FT0%2FB0%2F${secret}&retry=1`
        )
      ).to.equal(
        '/notify?url=https%3A%2F%2Fhooks.slack.com%2Fservices%2F[SCRUBBED]&retry=1'
      );
    });

    it('replaces a long path in full', () => {
      expect(
        scrub(`${slack}/services/T0/B0/${'a'.repeat(5_000)}TAIL`)
      ).to.equal(`${slack}/services/[SCRUBBED]`);
    });

    it('replaces the ID and token of Discord webhook URLs, and keeps the query', () => {
      expect(
        scrub(`${discord}/webhooks/123456789012345678/${secret}-_x?wait=true`)
      ).to.equal(`${discord}/webhooks/[SCRUBBED]?wait=true`);
      expect(
        scrub(`https://canary.discordapp.com/api/v10/webhooks/123/${secret}`)
      ).to.equal('https://canary.discordapp.com/api/v10/webhooks/[SCRUBBED]');
      expect(
        scrub(`https://ptb.discord.com/api/webhooks/123/${secret}/slack`)
      ).to.equal('https://ptb.discord.com/api/webhooks/[SCRUBBED]');
    });

    it('replaces the path of Microsoft Teams and Zapier webhook URLs', () => {
      const guid = '0a1b2c3d-0000-4000-8000-00000000abcd';
      expect(
        scrub(
          `https://contoso.webhook.office.com/webhookb2/${guid}@${guid}/IncomingWebhook/${secret}/${guid}`
        )
      ).to.equal('https://contoso.webhook.office.com/webhookb2/[SCRUBBED]');
      for (const url of [
        'https://contoso.webhook.office.com/webhook',
        'https://contoso.webhook.office365.us/webhookb2',
        'https://contoso.webhook.office.us/webhookb2',
        'https://outlook.office.com/webhook',
        'https://outlook.office365.com/webhook',
      ]) {
        expect(
          scrub(`${url}/${guid}@${guid}/IncomingWebhook/${secret}/${guid}`)
        ).to.equal(`${url}/[SCRUBBED]`);
      }
      expect(
        scrub(
          `https://contoso.webhook.office.com/webhookb2/${guid}%40${guid}/IncomingWebhook/${secret}/${guid}`
        )
      ).to.equal('https://contoso.webhook.office.com/webhookb2/[SCRUBBED]');
      for (const kind of ['catch', 'standard']) {
        expect(
          scrub(`https://hooks.zapier.com/hooks/${kind}/123456/abcdefg/`)
        ).to.equal(`https://hooks.zapier.com/hooks/${kind}/[SCRUBBED]`);
      }
    });

    it('stops at a quote or the end of a sentence, and scrubbing twice gives the same text', () => {
      const json = `{"webhook_url":"${slack}/services/T00000000/B00000000/${secret}","channel":"#ops"}`;
      const once = scrub(json);
      expect(once).to.equal(
        `{"webhook_url":"${slack}/services/[SCRUBBED]","channel":"#ops"}`
      );
      expect(scrub(once)).to.equal(once);
      expect(scrub(`Set it to ${discord}/webhooks/1/${secret}.`)).to.equal(
        `Set it to ${discord}/webhooks/[SCRUBBED].`
      );
      expect(scrub(`(${slack}/services/T0/B0/${secret}), next`)).to.equal(
        `(${slack}/services/[SCRUBBED]), next`
      );
      expect(scrub(`${slack}/services/T0/B0/${secret}#top`)).to.equal(
        `${slack}/services/[SCRUBBED]#top`
      );
    });

    it('leaves the secret in a parameter to the parameter patterns', () => {
      expect(
        scrub(
          'https://chat.googleapis.com/v1/spaces/AAAA/messages?key=AIzaExample&token=abcDEF123'
        )
      ).to.equal(
        'https://chat.googleapis.com/v1/spaces/AAAA/messages?key=AIzaExample&token=[SCRUBBED]'
      );
      expect(
        scrub(
          'https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sv=1.0&sig=abcDEF123'
        )
      ).to.equal(
        'https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sv=1.0&sig=[SCRUBBED]'
      );
    });

    it('leaves other webhook URLs and near misses alone', () => {
      for (const text of [
        'https://my-app.herokuapp.com/webhooks/github',
        'https://example.com/api/webhooks/123/abc',
        'https://example.com/hooks/catch/123/abc',
        'https://notdiscord.com/api/webhooks/123/abc',
        'https://xhooks.slack.com/services/T0/B0/abc',
        'https://hooks.slack.com.example.com/services/T0/B0/abc',
        'https://xhooks.zapier.com/hooks/catch/123/abc',
        'https://webhook.office.com/webhookb2/abc',
        'https://hooks.slack.com/archives/C0/p123',
        `${slack}/`,
        `${slack}/services/`,
        `${discord}/webhooks`,
        'webhook_url: https://api.example.com/heroku/events',
      ]) {
        expect(scrub(text)).to.equal(text);
      }
    });
  });

  it('stays fast on long input', () => {
    const inputs = [
      'a.'.repeat(100_000),
      'a-'.repeat(100_000),
      `Basic ${'a'.repeat(200_000)}`,
      `x://${':'.repeat(200_000)}`,
      'Bearer '.repeat(30_000),
      `Bearer ${':'.repeat(200_000)}`,
      `Bearer a${'.'.repeat(200_000)}`,
      `Bearer ${'aB'.repeat(100_000)}`,
      'authorization: '.repeat(15_000),
      `authorization: Digest ${'"a'.repeat(100_000)}`,
      `authorization: "${'\\'.repeat(200_000)}`,
      `authorization: '${"\\'".repeat(100_000)}`,
      `x://u:${'"@'.repeat(100_000)}`,
      'x://a:'.repeat(170_000),
      `HRKU-${'-'.repeat(200_000)}`,
      `-----BEGIN PRIVATE KEY-----${'-'.repeat(200_000)}`,
      ('-----BEGIN PRIVATE KEY-----' + 'a '.repeat(10_000)).repeat(50),
      '-----BEGIN PRIVATE KEY-----'.repeat(40_000),
      'cookie: '.repeat(25_000),
      `cookie: [${'a'.repeat(200_000)}`,
      `cookie: [${' '.repeat(200_000)}`,
      `cookie: ${'="a'.repeat(70_000)}`,
      `cookie: "${'\\'.repeat(200_000)}`,
      '?token='.repeat(25_000),
      `?${'a'.repeat(200_000)}token=`,
      `?token=${'a'.repeat(200_000)}`,
      ' token='.repeat(25_000),
      ` token=${'a'.repeat(200_000)}`,
      ` ${'a'.repeat(200_000)}token=`,
      `cookie=${'; '.repeat(100_000)}`,
      'cookie='.repeat(25_000),
      'eyJ'.repeat(70_000),
      'eyJ-'.repeat(50_000),
      'a-eyJ'.repeat(40_000),
      `eyJa.${'eyJa.'.repeat(40_000)}`,
      `eyJ${'a'.repeat(200_000)}.eyJ${'a'.repeat(200_000)}`,
      'ghp_'.repeat(50_000),
      `sk-ant-${'-'.repeat(200_000)}`,
      `00D${'a'.repeat(200_000)}!`,
      '00Daaaaaaaaaaaa!'.repeat(12_000),
      'hooks.slack.com/services/'.repeat(8_000),
      `hooks.slack.com/services/${'/'.repeat(200_000)}`,
      'discord.com/api/v10/webhooks/'.repeat(7_000),
      `${'a'.repeat(200_000)}.webhook.office.com/webhookb2/`,
      'a.webhook.office.com/webhookb2/'.repeat(6_000),
      `outlook.office.com/webhook/${'@'.repeat(200_000)}`,
      'hooks.zapier.com/hooks/catch/'.repeat(7_000),
      `hooks.slack.com/services/${'\\/'.repeat(100_000)}`,
      `hooks.slack.com/services/${'%2F'.repeat(70_000)}`,
      'https%3A%2F%2Fhooks.slack.com%2Fservices%2F'.repeat(5_000),
      'hooks.slack.com:'.repeat(12_000),
      `${'a-'.repeat(100_000)}.webhook.office365.us/webhookb2/`,
    ];
    for (const input of inputs) {
      const start = performance.now();
      scrub(input);
      expect(performance.now() - start).to.be.lessThan(500);
    }
    // Each input has its own limit; all of them together can take more than
    // vitest's default 5 seconds on a slow runner with coverage on.
  }, 30_000);
});

describe('PII_PATTERNS', () => {
  const pii = new Scrubber({ patterns: PII_PATTERNS });

  function scrubPii(text: string): string {
    return pii.scrub(text).data;
  }

  it('scrubs US phone numbers with separators', () => {
    for (const phone of [
      '555-123-4567',
      '555.123.4567',
      '(555) 123-4567',
      '(555)123-4567',
    ]) {
      expect(scrubPii(`call ${phone} now`), phone).to.equal(
        'call [SCRUBBED] now'
      );
    }
  });

  it('leaves ten digits with no separators alone', () => {
    for (const text of ['unix ts 1765400000 in log', 'build id 2026121012']) {
      expect(scrubPii(text)).to.equal(text);
    }
  });

  it('scrubs email addresses', () => {
    expect(scrubPii('contact bob.smith+cli@example.co.uk today')).to.equal(
      'contact [SCRUBBED] today'
    );
  });

  it('scrubs JWTs, including after a hyphenated prefix and with long segments', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln';
    expect(scrubPii(`jwt ${jwt} end`)).to.equal('jwt [SCRUBBED] end');
    expect(scrubPii(`Bearer-${jwt} end`)).to.equal('Bearer-[SCRUBBED] end');
    expect(scrubPii(`jwt eyJ${'a'.repeat(20_000)}.eyJb.c2ln end`)).to.equal(
      'jwt [SCRUBBED] end'
    );
  });

  it('does not treat | as part of a top-level domain', () => {
    const text = 'bob@example.c|m';
    expect(scrubPii(text)).to.equal(text);
  });

  it('stays fast on long input', () => {
    for (const input of [
      'a.'.repeat(100_000),
      'a@'.repeat(100_000),
      `a@${'a.'.repeat(100_000)}`,
      'eyJ-'.repeat(50_000),
      '555-'.repeat(50_000),
    ]) {
      const start = performance.now();
      scrubPii(input);
      expect(performance.now() - start).to.be.lessThan(500);
    }
  });
});
