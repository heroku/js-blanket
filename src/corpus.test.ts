// Shared cases from the packages that use js-blanket: what each relies on
// being scrubbed, and what each relies on being left alone. Each case names
// the repo it came from, so a change that breaks one shows whose behaviour
// moved. When a package starts relying on a behaviour, add its case here.

import { describe, expect, it } from 'vitest';
import {
  CREDENTIAL_PATTERNS,
  HEROKU_FIELDS,
  PII_PATTERNS,
  Scrubber,
} from './index.js';

/** The text patterns in the order the README recommends. */
const textScrubber = new Scrubber({
  patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
});
const fieldScrubber = new Scrubber({ fields: HEROKU_FIELDS });

// Built at runtime so the source holds no token-shaped literal.
const hrkuToken = ['HRKU', 'AAbbCC11-dd22_EE33ffGG44hh55II66jj77KK88'].join(
  '-'
);
const pemBody = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC';
const longJwt = `eyJhbGciOiJIUzI1NiJ9.eyJ${'a'.repeat(20_000)}.c2ln`;

interface Redact {
  readonly source: string;
  readonly text: string;
  /** Fragments that must not appear in the scrubbed text. */
  readonly secrets: readonly string[];
}

const MUST_REDACT: readonly Redact[] = [
  {
    source: 'heroku-cli-command',
    text: `Failed: postgres://u:p4ss@db.example.com/d (Authorization: Bearer ${hrkuToken}), contact x@y.com`,
    secrets: ['u:p4ss', 'p4ss', hrkuToken, 'x@y.com'],
  },
  {
    source: 'heroku-cli-command v14',
    text: 'connect postgres://admin:hunter2@db.example.com:5432/d failed',
    secrets: ['admin', 'hunter2'],
  },
  {
    source: 'heroku-cli',
    text: 'GET https://api.example.com/x?token=abc123def456 failed',
    secrets: ['abc123def456'],
  },
  {
    source: 'security review',
    text: 'postgres://u:pa/ss@h/db',
    secrets: ['pa/ss', 'u:pa'],
  },
  {
    source: 'heroku-mcp-server',
    text: 'redirect to https://app.example.com/cb#access_token=abc123def456&state=xyz',
    secrets: ['abc123def456'],
  },
  {
    source: 'heroku-mcp-server',
    text: `SECRET_KEY=base64:-----BEGIN PRIVATE KEY-----\n${pemBody}\n-----END PRIVATE KEY-----`,
    secrets: [pemBody, 'END PRIVATE KEY'],
  },
  {
    source: 'heroku-mcp-server',
    text: `PRIVATE_KEY: base64:-----BEGIN PRIVATE KEY-----\\n${pemBody}\\n-----END PRIVATE KEY-----`,
    secrets: [pemBody, 'END PRIVATE KEY'],
  },
  {
    source: 'security review',
    text: 'Cookie: [REDACTED]; sid=s3cr3tvalue',
    secrets: ['s3cr3tvalue'],
  },
  {
    source: 'security review',
    text: `token ${longJwt} expired`,
    secrets: ['eyJ', 'c2ln'],
  },
];

const MUST_SURVIVE: readonly {
  readonly source: string;
  readonly text: string;
}[] = [
  {
    source: 'heroku-cli-command',
    text: 'Failed to retrieve token from macOS Keychain: security exited with code 44',
  },
  {
    source: 'heroku-cli',
    text: 'event at 1765843200 from /usr/local/bin/node',
  },
  { source: 'heroku-mcp-server', text: 'Error: connection refused' },
  { source: 'heroku-mcp-server', text: 'Status: ok' },
  {
    source: 'heroku-mcp-server',
    text: 'GET /oauth?code_challenge=abc&state=xyz&public_key=ssh-ed25519',
  },
  {
    source: 'heroku-fetch',
    text: 'GET /v1/chat?max_tokens=4096&token_type=bearer',
  },
  { source: 'heroku-cli', text: 'Basic size dynos are not available' },
];

const REDACTED_NAMES: readonly {
  readonly source: string;
  readonly names: readonly string[];
}[] = [
  { source: 'mcp-portal', names: ['redisUrl', 'jwt', 'mcpJwt', 'git_jwt'] },
  {
    source: 'heroku-mcp-server',
    names: [
      'SECRET_KEY_BASE',
      'apiKey',
      'PGPASSWORD',
      'MYSQLPASSWORD',
      'AUTHTOKEN',
      'accesstoken',
      'clientsecret',
      'secretkey',
      'sessiontoken',
      'connection_string',
      'SESSION_ID',
      'otp',
      'nonce',
      'signature',
      'sso',
      'SAMLResponse',
      'assertion',
      'config_vars',
      'authorization',
    ],
  },
];

const VISIBLE_NAMES: readonly {
  readonly source: string;
  readonly names: readonly string[];
}[] = [
  {
    source: 'mcp-portal',
    names: [
      'jwt_expires_at',
      'session_count',
      'sentryDsn',
      'error_name',
      'json_rpc_error_code',
      'stderr',
    ],
  },
  {
    source: 'heroku-mcp-server',
    names: [
      'KEYSPACE',
      'PUBLIC_KEY',
      'AWS_ACCESS_KEY_ID',
      'SESSION_TIMEOUT',
      'SALT_ROUNDS',
    ],
  },
  {
    source: 'heroku-cli-command',
    names: ['credential_operation', 'credential_store'],
  },
  {
    source: 'heroku-fetch',
    names: ['postcode', 'statusCode', 'keyword', 'author'],
  },
];

describe('shared corpus', () => {
  describe('text, with CREDENTIAL_PATTERNS then PII_PATTERNS', () => {
    for (const { source, text, secrets } of MUST_REDACT) {
      it(`scrubs ${JSON.stringify(text.slice(0, 60))} (${source})`, () => {
        const result = textScrubber.scrub(text);
        expect(result.scrubbed).to.equal(true);
        for (const secret of secrets) {
          expect(result.data).not.to.include(secret);
        }
      });
    }

    for (const { source, text } of MUST_SURVIVE) {
      it(`leaves ${JSON.stringify(text)} alone (${source})`, () => {
        expect(textScrubber.scrub(text)).to.deep.equal({
          data: text,
          scrubbed: false,
          scrubbedPaths: [],
          count: 0,
        });
      });
    }
  });

  describe('field names, with HEROKU_FIELDS', () => {
    for (const { source, names } of REDACTED_NAMES) {
      it(`scrubs the ${source} names`, () => {
        const { data } = fieldScrubber.scrub(
          Object.fromEntries(names.map((name) => [name, 'value']))
        );
        for (const name of names) {
          expect(data[name], name).to.equal('[SCRUBBED]');
        }
      });
    }

    for (const { source, names } of VISIBLE_NAMES) {
      it(`leaves the ${source} names visible`, () => {
        const input = Object.fromEntries(names.map((name) => [name, 'value']));
        expect(fieldScrubber.scrub(input).data).to.deep.equal(input);
      });
    }
  });
});
