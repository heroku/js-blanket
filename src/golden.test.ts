// The output of the default options, pinned. The snapshot was written by
// js-blanket 1.6.0, so a change to what a Scrubber returns when no new option
// is set fails here. When a change to the default output is intended, update
// the snapshot in the same commit and say so in the changelog.

import { describe, expect, it } from 'vitest';
import {
  CREDENTIAL_PATTERNS,
  GDPR_FIELDS,
  HEROKU_FIELDS,
  HOME_PATH_PATTERNS,
  PCI_FIELDS,
  PII_PATTERNS,
  Scrubber,
} from './index.js';
import type { ScrubConfig } from './index.js';

// Built at runtime so the source holds no token-shaped literal.
const hrkuToken = ['HRKU', 'AAbbCC11-dd22_EE33ffGG44hh55II66jj77KK88'].join(
  '-'
);
const ghToken = ['ghp', 'A'.repeat(36)].join('_');

const TEXT = [
  `Failed: postgres://u:p4ss@db.example.com/d (Authorization: Bearer ${hrkuToken})`,
  'GET https://api.example.com/x?token=abc123def456&page=2 failed',
  'redirect https://app.example.com/cb#access_token=abc123def456&state=xyz',
  'Cookie: sid=abc; csrf=def',
  'cookie=sid=abc; csrf=def status=500',
  'set-cookie: [SCRUBBED]',
  'Cookie: [SCRUBBED]; sid=s3cr3tvalue',
  // Text scrubbed once already.
  'Cookie: sid=[SCRUBBED]; csrf=[SCRUBBED]',
  `"authorization":"Digest username=\\"u\\", response=\\"r\\""`,
  `token ${ghToken} used by jane@example.com, call 555-123-4567`,
  'SSN 123-45-6789 on file',
  'at /Users/jane/proj/index.js:1:2 and C:\\Users\\jane\\proj',
  `-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----`,
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln',
  'DATABASE_URL=postgres://u:p@h/db',
  'Basic size dynos and BEARER AUTHENTICATION REQUIRED',
  'nothing to see here',
  '',
];

function makeError(): Error {
  const cause = new Error('connect to /home/jane/app failed', {
    cause: new TypeError(`token ${hrkuToken}`),
  });
  const err = new Error(
    'GET https://api.example.com/x?token=abc123def456 failed',
    { cause }
  );
  Object.assign(err, { statusCode: 401, password: 'hunter2' });
  err.stack = 'Error: failed\n    at /Users/jane/proj/index.js:1:2';
  return err;
}

function makeValue(): Record<string, unknown> {
  const circular: Record<string, unknown> = { name: 'loop' };
  circular.self = circular;
  return {
    user: { name: 'jane', email: 'jane@example.com', password: 'hunter2' },
    headers: {
      authorization: 'Bearer abc',
      cookie: 'sid=abc',
      'x-request-id': 'req-1',
      'heroku-two-factor-code': '123456',
    },
    config_vars: { FOO: 'bar' },
    redisUrl: 'redis://h:p@host:6379',
    REDIS_TLS_URL: 'rediss://:p@host:6379',
    session_id: 'abc',
    sessionCount: 3,
    public_key: 'ssh-rsa AAAA',
    statusCode: 500,
    items: [
      { token: 'abc', id: 1 },
      { note: `use ${hrkuToken}` },
      ['nested', { secret: 'x' }],
    ],
    messages: TEXT,
    circular,
    nil: null,
    flag: true,
    count: 4,
    error: makeError(),
    errors: [new Error('first'), 'text'],
    __proto__x: 'kept',
  };
}

const CONFIGS: Record<string, ScrubConfig> = {
  'heroku fields': { fields: HEROKU_FIELDS },
  'all presets': {
    fields: [...HEROKU_FIELDS, ...GDPR_FIELDS, ...PCI_FIELDS],
    patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
  },
  'credential patterns': { patterns: CREDENTIAL_PATTERNS },
  'home paths, custom replacement': {
    patterns: HOME_PATH_PATTERNS,
    replacement: '[REDACTED]',
  },
  'paths and fields': {
    fields: ['password', /^token$/],
    paths: ['user.email', 'items[1]', 'headers.x-request-id'],
  },
  'not recursive': {
    fields: HEROKU_FIELDS,
    patterns: CREDENTIAL_PATTERNS,
    recursive: false,
  },
  'max depth 2': { fields: HEROKU_FIELDS, maxDepth: 2 },
  errors: {
    fields: HEROKU_FIELDS,
    patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
    errors: true,
  },
  'errors, max error depth 0': {
    patterns: CREDENTIAL_PATTERNS,
    errors: true,
    maxErrorDepth: 0,
  },
};

/** A JSON view of a result that shows prototypes, so a change to them fails. */
function describeValue(value: unknown, seen = new Set<object>()): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '<cycle>';
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => describeValue(item, seen));
  }
  const proto = Object.getPrototypeOf(value);
  const out: Record<string, unknown> = {
    '<proto>': proto === null ? 'null' : proto.constructor?.name,
  };
  for (const key of Object.keys(value)) {
    out[key] = describeValue((value as Record<string, unknown>)[key], seen);
  }
  seen.delete(value);
  return out;
}

describe('default output (written by 1.6.0)', () => {
  for (const [name, config] of Object.entries(CONFIGS)) {
    it(`${name}: object`, () => {
      const result = new Scrubber(config).scrub(makeValue());
      expect(Object.keys(result).sort()).toEqual([
        'data',
        'scrubbed',
        'scrubbedPaths',
      ]);
      expect({
        data: describeValue(result.data),
        scrubbed: result.scrubbed,
        scrubbedPaths: result.scrubbedPaths,
      }).toMatchSnapshot();
    });

    it(`${name}: text`, () => {
      const scrubber = new Scrubber(config);
      expect(
        TEXT.map((text) => {
          const { data, scrubbed, scrubbedPaths } = scrubber.scrub(text);
          return { data, scrubbed, scrubbedPaths };
        })
      ).toMatchSnapshot();
    });

    it(`${name}: Error`, () => {
      const result = new Scrubber(config).scrub(makeError());
      expect({
        data: describeValue(result.data),
        scrubbed: result.scrubbed,
        scrubbedPaths: result.scrubbedPaths,
      }).toMatchSnapshot();
    });
  }
});
