// Shared Error cases from the packages that use js-blanket, scrubbed with
// the default `errors` option: what each relies on being scrubbed out of an
// Error, and what each relies on being kept. Each case names the repo it came
// from, so a change that breaks one shows whose behaviour moved.

import { describe, expect, it } from 'vitest';
import {
  CREDENTIAL_PATTERNS,
  HEROKU_FIELDS,
  PII_PATTERNS,
  Scrubber,
} from './index.js';

const scrubber = new Scrubber({
  errors: true,
  fields: HEROKU_FIELDS,
  patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
});

// Built at runtime so the source holds no token-shaped literal.
const hrkuToken = ['HRKU', 'AAbbCC11-dd22_EE33ffGG44hh55II66jj77KK88'].join(
  '-'
);

function systemError(message: string, fields: Record<string, unknown>) {
  return Object.assign(new Error(message), fields);
}

function selfCaused(message: string): Error {
  const err = new Error(message);
  err.cause = err;
  return err;
}

interface Redact {
  readonly source: string;
  readonly name: string;
  readonly value: unknown;
  /** Fragments that must not appear anywhere in the scrubbed output. */
  readonly secrets: readonly string[];
}

const MUST_REDACT: readonly Redact[] = [
  {
    source: 'heroku-fetch',
    name: 'a Bearer token in the message and a URL password in the cause',
    value: new Error(`request failed: Authorization: Bearer ${hrkuToken}`, {
      cause: new Error('connect postgres://u:hunter2@db.example.com/d'),
    }),
    secrets: [hrkuToken, 'hunter2'],
  },
  {
    source: 'heroku-credential-manager',
    name: 'a token in an Error whose cause is itself',
    value: selfCaused(`could not save ${hrkuToken}`),
    secrets: [hrkuToken],
  },
  {
    source: 'heroku-cli-command v14',
    name: 'an email in an AggregateError item',
    value: new AggregateError(
      [new Error('no account for x@y.com')],
      'login failed'
    ),
    secrets: ['x@y.com'],
  },
  {
    source: 'heroku-mcp-server',
    name: 'a token in the message of a nested error',
    value: { result: { error: new Error(`invalid key ${hrkuToken}`) } },
    secrets: [hrkuToken],
  },
  {
    source: 'mcp-portal',
    name: 'an Error under a key that names a secret',
    value: { authorization: new Error('Bearer token rejected') },
    secrets: ['Bearer token rejected'],
  },
  {
    source: 'heroku-fetch',
    name: 'a header on an Error property',
    value: systemError('Unauthorized', {
      statusCode: 401,
      headers: { authorization: `Bearer ${hrkuToken}` },
    }),
    secrets: [hrkuToken],
  },
  {
    source: 'heroku-cli',
    name: 'the username in a .netrc path',
    value: systemError(
      "ENOENT: no such file or directory, open '/Users/jdoe/.netrc'",
      { code: 'ENOENT', path: '/Users/jdoe/.netrc' }
    ),
    secrets: ['jdoe'],
  },
  {
    source: 'heroku-credential-manager',
    name: 'the username in a Windows credential path',
    value: new Error('Failed to save credentials', {
      cause: new Error('cannot write C:\\Users\\jdoe\\AppData\\Local\\heroku'),
    }),
    secrets: ['jdoe'],
  },
];

interface Keep {
  readonly source: string;
  readonly name: string;
  readonly value: unknown;
  /** The key the Error sits under, if it isn't the value itself. */
  readonly at?: string;
  /** A subset of the scrubbed Error that must be present as given. */
  readonly kept: Record<string, unknown>;
}

const MUST_KEEP: readonly Keep[] = [
  {
    source: 'heroku-cli',
    name: 'code, message and name',
    value: systemError('connect ECONNREFUSED 127.0.0.1:5432', {
      code: 'ECONNREFUSED',
    }),
    kept: {
      name: 'Error',
      message: 'connect ECONNREFUSED 127.0.0.1:5432',
      code: 'ECONNREFUSED',
    },
  },
  {
    source: 'heroku-cli-command v14',
    name: 'a system error’s errno and syscall',
    value: systemError('read ETIMEDOUT', {
      code: 'ETIMEDOUT',
      errno: -60,
      syscall: 'read',
    }),
    kept: { code: 'ETIMEDOUT', errno: -60, syscall: 'read' },
  },
  {
    source: 'heroku-fetch',
    name: 'an HTTP status on an Error property',
    value: systemError('Not Found', { statusCode: 404 }),
    kept: { message: 'Not Found', statusCode: 404 },
  },
  {
    source: 'mcp-portal',
    name: 'an Error under a key that names no secret',
    value: { lastError: new Error('Error: connection refused') },
    at: 'lastError',
    kept: { name: 'Error', message: 'Error: connection refused' },
  },
  {
    source: 'heroku-mcp-server',
    name: 'the name of an Error subclass',
    value: new RangeError('Status: ok'),
    kept: { name: 'RangeError', message: 'Status: ok' },
  },
];

describe('shared Error corpus', () => {
  for (const { source, name, value, secrets } of MUST_REDACT) {
    it(`scrubs ${name} (${source})`, () => {
      const result = scrubber.scrub(value);
      const text = JSON.stringify(result.data);
      expect(result.scrubbed).to.equal(true);
      for (const secret of secrets) {
        expect(text).not.to.include(secret);
      }
    });
  }

  for (const { source, name, value, at, kept } of MUST_KEEP) {
    it(`keeps ${name} (${source})`, () => {
      const data = scrubber.scrub(value).data as Record<string, object>;
      expect({ ...(at ? data[at] : data) }).to.include(kept);
    });
  }

  it('keeps the cause message (heroku-credential-manager)', () => {
    const { data } = scrubber.scrub(
      new Error('Failed to save credentials', {
        cause: new Error('security exited with code 44'),
      })
    ) as { data: { cause: { message: string } } };

    expect(data.cause.message).to.equal('security exited with code 44');
  });
});
