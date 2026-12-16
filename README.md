# Heroku JS Blanket

A framework-agnostic sensitive data scrubbing library for logging, exception
handling, and monitoring services for NodeJS and JavaScript projects. If you
need to remove PII from structured data, JS Blanket has you covered.

This project provides a core scrubbing engine with preset field lists for common
PII patterns, making it easy to integrate with any logging or error monitoring
service.

## Features

- **Deep Object Traversal**: Handles nested objects, arrays, and circular
  references safely. A property whose getter throws is left out, and an array
  item whose getter throws becomes `undefined`. An object that appears more than
  once is copied in full each time, unless writing out every copy would pass
  100,000 values; then each repeat becomes `[Circular Reference]`.
- **Multiple Scrubbing Modes**: Field-based, path-based, and pattern-based
  scrubbing
- **Immutable Operations**: Never modifies input data - always returns new
  objects
- **Preset Field Lists**: Battle-tested PII patterns (HEROKU_FIELDS,
  GDPR_FIELDS, PCI_FIELDS)

## Quick Start

### Installation

```bash
# npm
npm install @heroku/js-blanket

# pnpm
pnpm add @heroku/js-blanket

# yarn
yarn add @heroku/js-blanket
```

### Usage Examples

Framework-specific examples
[here](https://github.com/heroku/js-blanket/tree/main/docs/examples).

## Core Scrubber API

The `Scrubber` class provides flexible PII scrubbing with three modes:

### Field-Based Scrubbing

Scrubs values based on field names (exact match or regex):

```typescript
import { Scrubber } from '@heroku/js-blanket';

const scrubber = new Scrubber({
  fields: ['password', 'apiToken', /.*_token$/i],
  replacement: '[REDACTED]',
});

const data = {
  user: 'john',
  password: 'secret123',
  oauth_token: 'abc-def-ghi',
};

const result = scrubber.scrub(data);
// Result: { user: 'john', password: '[REDACTED]', oauth_token: '[REDACTED]' }
```

### Path-Based Scrubbing

Scrubs values at specific paths using dot notation:

```typescript
const scrubber = new Scrubber({
  paths: ['user.email', 'user.profile.ssn'],
});

const data = {
  user: {
    name: 'John',
    email: 'john@example.com',
    profile: { ssn: '123-45-6789' },
  },
};

const result = scrubber.scrub(data);
// Result: { user: { name: 'John', email: '[SCRUBBED]', profile: { ssn: '[SCRUBBED]' } } }
```

### Pattern-Based Scrubbing

Scrubs content matching regex patterns:

```typescript
const scrubber = new Scrubber({
  patterns: [
    /\b[\w._%+-]+@[\w.-]+\.[a-zA-Z]{2,}\b/g, // Email addresses
    /\b\d{3}-\d{2}-\d{4}\b/g, // SSN patterns
    /\b\d{13,19}\b/g, // Credit card numbers
  ],
});

const data = {
  message: 'Contact john@example.com or call 123-45-6789',
};

const result = scrubber.scrub(data);
// Result: { message: 'Contact [SCRUBBED] or call [SCRUBBED]' }
```

Two pattern presets are exported:

- `PII_PATTERNS`: SSNs, email addresses, US phone numbers and JWTs. A phone
  number needs separators (`555-123-4567`, `(555) 123-4567`), so ten digits in a
  row, which in logs are usually timestamps or IDs, are left alone.
- `CREDENTIAL_PATTERNS`: credentials in free text, such as error messages and
  log lines. Heroku API tokens (`HRKU-…`); GitHub, npm, AWS access key ID,
  Slack, Stripe, Anthropic, OpenAI and Salesforce session tokens; JWTs;
  `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and
  `Heroku-Two-Factor-Code` header values; `Bearer`/`Basic` credentials; the
  password in a URL; secret query and form parameters such as `access_token=` or
  `X-Amz-Signature=`; and PEM private keys. Only the secret is replaced, so the
  surrounding text still reads. A credential is replaced in full up to 16,384
  characters, Node's default maximum HTTP header size.

```typescript
import { CREDENTIAL_PATTERNS, Scrubber } from '@heroku/js-blanket';

const scrubber = new Scrubber({ patterns: CREDENTIAL_PATTERNS });

scrubber.scrub({
  message:
    'connect to postgres://u:p4ss@host/db failed (Authorization: Bearer HRKU-abc123)',
}).data;
// { message: 'connect to postgres://[SCRUBBED]@host/db failed (Authorization: Bearer [SCRUBBED])' }
```

An `Authorization` value with any other scheme, such as
`Digest username="u", response="…"`, is replaced up to the end of the header
value, because its credential can span several parameters. The scheme word is
kept for Digest, Negotiate, NTLM, OAuth and Token.

A PEM private key keeps its `-----BEGIN … PRIVATE KEY-----` line, and its body
and END line are replaced. Certificates and public keys are left alone.

A query or form parameter is replaced when its name ends in `token`, `secret`,
`secret_key`, `password`, `passwd`, `api_key`, `signature` or `credential`
(`access_token`, `user[password]`, `X-Amz-Signature`), or is `sig`, and it
follows `?`, `#`, `&` or `;` or starts the text. A form body inside other text
(`request body: password=…&user=u`) is covered too: after whitespace, a quote or
`(`, the parameter is replaced when an `&` follows its value. A name that only
starts with one of those words, like `max_tokens` or `token_type`, is left
alone, and so is a `NAME=value` elsewhere in prose. That includes a form body
with a single parameter inside other text (`{"body":"password=…"}`), so redact a
field like that with `fields` instead.

An unquoted `Cookie: …` or `Set-Cookie: …` header value is replaced to the end
of the line, since a cookie value can contain quotes and brackets. A `cookie=…`
parameter or logfmt field stops at whitespace or `&`, so the rest of a log line
is kept.

`CREDENTIAL_PATTERNS` matches a standalone `Bearer`/`Basic` value only when it
looks like a credential, so prose like "Basic size dynos" or "BEARER
AUTHENTICATION REQUIRED" is left alone. Legacy UUID-format Heroku tokens look
like any other ID, so redact those by exact value.

When you use both presets, put `CREDENTIAL_PATTERNS` first:
`[...CREDENTIAL_PATTERNS, ...PII_PATTERNS]`. Patterns run in order, so a
credential pattern then sees the whole header or token rather than one with part
of it already replaced.

### Error Values

By default an Error keeps only its own enumerable properties, often none,
because its `name`, `message`, `stack` and `cause` aren't enumerable. Set
`errors: true` to keep its text: an Error under an object key or in an array, or
passed to `scrub` itself, becomes a plain null-prototype object with its `name`,
`message`, `stack`, own enumerable properties (such as `code`), `cause` and, for
an AggregateError, `errors`. The username in home-directory paths in that text
is replaced, and then it's scrubbed like any other value:

```typescript
const scrubber = new Scrubber({
  errors: true,
  patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
});

const cause = Object.assign(
  new Error("ENOENT: no such file or directory, open '/Users/jdoe/.netrc'"),
  { code: 'ENOENT', path: '/Users/jdoe/.netrc' }
);
scrubber.scrub({ lastError: new Error('login failed', { cause }) }).data;
// { lastError: { name: 'Error', message: 'login failed',
//   stack: 'Error: login failed\n    at … (/Users/[SCRUBBED]/proj/index.js:1:2)…',
//   cause: { name: 'Error',
//     message: "ENOENT: no such file or directory, open '/Users/[SCRUBBED]/.netrc'",
//     stack: '…', code: 'ENOENT', path: '/Users/[SCRUBBED]/.netrc' } } }
```

- Only `HOME_PATH_PATTERNS` apply to Error text on their own. Pass
  `CREDENTIAL_PATTERNS` and `PII_PATTERNS` too, as above, or tokens and emails
  in messages and stacks are kept.
- `HOME_PATH_PATTERNS` replace the name in `/Users/<name>/`, `/home/<name>/`,
  `/mnt/c/Users/<name>/`, `C:\Users\<name>\` and
  `C:\Documents and Settings\<name>\`, and their `file://` and `\\?\` forms, so
  a stack frame still shows where it is. A name with spaces is replaced up to
  the next separator. They match only where a path starts, so a URL path like
  `https://example.com/home/page` is left alone. They apply to the text of
  Errors whatever `patterns` is set to, and the export lets you add them to
  `patterns` for other strings.
- `cause` and `errors` are followed `maxErrorDepth` levels deep (default 8). The
  value past the limit becomes `[MAX_DEPTH_EXCEEDED]`, and this never throws,
  whatever `maxDepthBehavior` is. A cause that loops back becomes
  `[Circular Reference]`. An `errors` list keeps its first 100 items, followed
  by `[MAX_ERRORS_EXCEEDED]`. One call converts at most 1,000 Errors and 100,000
  values inside them, and later ones become `[MAX_ERRORS_EXCEEDED]` too, so a
  value that shares its parts many times over can't make the work or the output
  grow without bound. An Error found more than once is converted each time.
- A property whose getter throws is left out, and a cause that isn't an Error is
  kept and scrubbed like any other value. An Error from another realm, such as a
  `vm` context, is recognized too.
- A field or path match on the Error's key still replaces the whole Error, so
  `fields: ['error']` keeps dropping it. A match on `message` replaces only the
  message: the same text stays at the start of `stack`.
- Errors are kept as in 1.x with `recursive: false`, inside a `Map` or `Set`,
  and where their properties would be past `maxDepth`.

Own properties are only scrubbed by `fields` and `patterns`. An HTTP error's
request or response, a database error's query and parameters, and a child
process's output can carry app names, customer data and headers that no field or
pattern covers, so drop those properties before scrubbing if you don't need
them. Hostnames, IP addresses (a system error's `address`), URL query values
that aren't named like secrets, and a username outside a home-directory path
aren't caught either; pass those as `fields` or exact values if they matter.

## Preset Field Lists

Use battle-tested preset field lists for common PII patterns:

```typescript
import { HEROKU_FIELDS, GDPR_FIELDS, PCI_FIELDS } from '@heroku/js-blanket';

// Heroku-specific sensitive fields
const scrubber = new Scrubber({
  fields: HEROKU_FIELDS, // heroku_oauth_token, sudo_oauth_token, www-sso-session, etc.
});

// GDPR compliance fields
const gdprScrubber = new Scrubber({
  fields: GDPR_FIELDS, // email, ip_address, phone_number, ssn, date_of_birth, etc.
});

// PCI compliance fields
const pciScrubber = new Scrubber({
  fields: PCI_FIELDS, // credit_card, cvv, card_number, expiration_date, etc.
});

// Combine multiple presets
const scrubber = new Scrubber({
  fields: [...HEROKU_FIELDS, ...GDPR_FIELDS, ...PCI_FIELDS],
});
```

Most `HEROKU_FIELDS` entries match any key that contains them, in any case, so
`token` covers `access_token` and `oauth_token`. Credential, session, nonce,
signature, SAML, assertion, auth, OTP, SSO, second-factor and config-var keys
match only when that word is the last word of the key, optionally followed by a
qualifier such as `id`, `code` or `url`. The key then names the secret itself:
`aws_credentials`, `session_id`, `basicAuth`, `userOtp` and `sso_url` are
scrubbed, while `credential_store`, `sessionCount`, `isAuthenticated`,
`isSSOEnabled` and `config_vars_count` are left visible. The word has to start a
word in the key, so `author`, `rootPath` and `processor` are left alone. Keys
ending in `access_key`, `signing_key`, `encryption_key` or `master_key` match
the same way. `key` on its own isn't listed, since it would also cover
`cache_key`, `primary_key` and `public_key`. So do keys ending in `jwt`
(`mcpJwt`, `git_jwt`, but not `jwt_expires_at`), and connection strings
(`connectionString`). Database and broker URLs are also matched in camelCase or
kebab-case when the key ends in `Url` and names the service or `database` as a
word anywhere before it: `redisUrl`, `herokuPostgresqlBlueUrl`, `redis-tls-url`,
`databaseReadUrl`. Keys that only start with such a word (`redisplayUrl`) or
don't end in `Url` (`redisUrlCount`) are left visible.

## Scrubbing Safely

js-blanket replaces what its fields and patterns match. These habits keep the
rest out of logs and error reports:

- **Scrub before you truncate.** A cut through a credential leaves a piece that
  no pattern recognizes. Scrub the whole text, then shorten it. If the text is
  too long to scrub in full, scrub what you keep and then drop its last 16,384
  characters, the longest match a pattern makes, so a credential that ran past
  the cut isn't left half-replaced. A JWT can be longer than that, and is only
  replaced in full when the whole token is scrubbed.
- **Scrub objects, not their JSON.** `fields` match object keys. Once an object
  is serialized into a string, only `patterns` apply, and they don't know that
  the value after `"DATABASE_PASSWORD":` is a secret.
- **Keep an Error's text with `errors: true`.** By default, scrubbing an Error
  keeps only its own enumerable properties, often none, because its `message`,
  `stack` and `cause` aren't enumerable. With `errors: true` they're kept and
  scrubbed. So are its other own properties, such as an HTTP error's request or
  response, which can carry headers and bodies that no field or pattern covers.
  For an error like that, copy `name`, `message` and `stack` into a plain object
  and scrub that instead.
- **Leave the value out of messages.** Write `token is malformed`, not
  `token abc… is malformed`. Patterns only catch the formats they know.
- **Redact known values exactly.** When you hold the secret itself, such as a
  legacy UUID-format token or a password, replace that exact value as well,
  before the patterns run.

## Code Quality and Testing

This project uses pnpm for package management and includes comprehensive code
quality tools to maintain high standards.

### Available Scripts

A list of useful scripts when developing against the codebase:

```bash
# All code quality checks and tests
pnpm check

# Run the test suite
pnpm test

# Run the test suite with coverage reporting
pnpm test:coverage

# Check code quality with ESLint
pnpm lint

# Automatically fix linting issues and format code with Prettier
pnpm format

# Run TypeScript type checking
pnpm type-check
```

## Development Workflow

For the best development experience:

1. **Before starting work**: Ensure dependencies are installed with
   `pnpm install`.
2. **During development**: Run `pnpm type-check` periodically to catch type
   errors early.
3. **Before committing**: Run `pnpm check` to ensure all quality standards are
   met.
4. **Fix issues quickly**: Use `pnpm format` to auto-fix formatting and linting
   issues.

### Testing Requirements

Tests are located in `src/**/*.test.ts` and run with Vitest directly against the
TypeScript sources. The test suite includes:

- Unit tests for all public APIs
- Type safety validation tests
- Coverage reporting with Vitest's v8 provider (text-summary and lcov)

### Build Outputs

The library produces dual builds for maximum compatibility:

- **CommonJS** (`dist/cjs/`): Use for Node.js and older bundlers
- **ES Modules** (`dist/esm/`): Use for modern bundlers and tree-shaking support

Both outputs include TypeScript declaration files (`.d.ts`) for type
information.

## License

Apache-2.0. See `LICENSE` for details.

## Contributing

We welcome issues and PRs. Please follow conventional commits, keep changes
under 200 lines per commit, and ensure tests and type checks pass. See
`CONTRIBUTING.md` for details.

## Documentation

For more detailed examples and use cases:

- [Sentry Integration Examples](docs/examples/sentry-integration.md) - Using
  js-blanket with Sentry's beforeSend hooks
- [Logging Integration Examples](docs/examples/logging-integration.md) - Using
  js-blanket with logging libraries
- [Migration Guides](docs/MIGRATION.md)
- [Project Status](docs/PROJECT-STATUS.md)
