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

Three pattern presets are exported:

- `PII_PATTERNS`: SSNs, email addresses, US phone numbers and JWTs. A phone
  number needs separators (`555-123-4567`, `(555) 123-4567`), so ten digits in a
  row, which in logs are usually timestamps or IDs, are left alone.
- `CREDENTIAL_PATTERNS`: credentials in free text, such as error messages and
  log lines. Heroku API tokens (`HRKU-…`); GitHub, npm, AWS access key ID,
  Slack, Stripe, Anthropic, OpenAI and Salesforce session tokens; JWTs;
  `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and
  `Heroku-Two-Factor-Code` header values; `Bearer`/`Basic` credentials; the
  password in a URL; Slack, Discord, Microsoft Teams and Zapier webhook URLs,
  whose path is the credential; secret query and form parameters such as
  `access_token=`, an OAuth `code=` or `code_verifier=`, or `X-Amz-Signature=`;
  and PEM private keys. Only the secret is replaced, so the surrounding text
  still reads. A credential is replaced in full up to 16,384 characters, Node's
  default maximum HTTP header size.
- `HOME_PATH_PATTERNS`: the user name in home directory paths (`/Users/<name>/`,
  `/home/<name>/`, `C:\Users\<name>\`), and UNC paths whole; see
  [Error Values](#error-values).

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
AUTHENTICATION REQUIRED" is left alone. A standalone `Bearer` value runs to the
next whitespace, quote or backslash, leaving out punctuation at its end, so a
token with unusual characters is replaced whole. Legacy UUID-format Heroku
tokens look like any other ID, so redact those by exact value with
`createKnownValuesRule` (see [Known Values](#known-values)).

For error messages and other text sent to telemetry, use
`[...CREDENTIAL_PATTERNS, ...PII_PATTERNS, ...HOME_PATH_PATTERNS]`, or
`createLocalPathRule()` in place of `HOME_PATH_PATTERNS` to cover more paths
(see [Local Paths](#local-paths)). Put `CREDENTIAL_PATTERNS` first: patterns run
in order, so a credential pattern then sees the whole header or token rather
than one with part of it already replaced.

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
- `HOME_PATH_PATTERNS` replace the name in the home paths
  [`createLocalPathRule`](#local-paths) covers: `/Users/<name>/`,
  `/home/<name>/`, `C:\Users\<name>\`, `C:\Documents and Settings\<name>\`, WSL,
  Git Bash and Cygwin paths, and their `file://` and `\\?\` forms, so a stack
  frame still shows where it is. UNC paths (`\\server\share\...`) are replaced
  whole, since a name can sit at any depth in them. A name with spaces is
  replaced up to the next separator or closing quote. A URL path like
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

### Free Text

`scrubText` runs the patterns over a string and says how many values it
replaced. With `maxLength`, it cuts long text without leaving part of a
credential behind: it scans at least 16,384 characters past the cut, so a token
that crosses it is still replaced, and adds `truncatedMarker` (default
`' [truncated]'`). `truncatedMarker` can also be a function, given how many
characters were left out:

```typescript
const scrubber = new Scrubber({
  patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
});

scrubber.scrubText('GET /x?token=abc123 failed');
// { text: 'GET /x?token=[SCRUBBED] failed', scrubbed: true, count: 1 }

scrubber.scrubText(hugeLogOutput, { maxLength: 65_536 }).text;
// at most 65,536 characters, then ' [truncated]'
```

Scanning time grows with length, so `maxLength` also bounds the work. Text that
scrubbing shortens comes out about that much shorter than `maxLength`, rather
than be scanned again, unless more than an eighth of `maxLength` would be lost.
A cut never splits a replacement or a character. Output that `scrubText` already
cut, scrubbed again with the same options, isn't cut a second time. The count
includes anything replaced in the part scanned past the cut.

### Text Rules

Some secrets need more than a RegExp to find, such as a value whose name is
sensitive. A `patterns` entry can be a text rule, an object with an
`apply(text, replace)` method. Call `replace` with each secret and use what it
returns; it gives back the replacement, or the secret unchanged if it's already
scrubbed text, and it's how the rule's replacements are counted:

```typescript
import {
  CREDENTIAL_PATTERNS,
  Scrubber,
  type TextRule,
} from '@heroku/js-blanket';

const pin: TextRule = {
  name: 'pin',
  apply: (text, replace) => text.replace(/(?<=\bPIN )\d{4,8}\b/g, replace),
};
new Scrubber({ patterns: [...CREDENTIAL_PATTERNS, pin] });
```

`replace` uses only its first argument, so it can be passed straight to
`String.prototype.replace`. To use a replacement of your own, such as `~` for a
home directory, call the third argument, `replaceWith(secret, replacement)`,
instead. It's counted the same way, and `scrubText` uses the replacement's
length to place a `maxLength` cut safely. With `scrubText`'s `maxLength`,
`apply` may be given only the start of the text, a little past the cut, so a
match of your own that can be longer than 16,384 characters may be kept in part.

Patterns and rules run in order, each on the output of the one before. A match
that is already scrubbed text, the replacement or `name=` pairs of it
(`sid=[SCRUBBED]; csrf=[SCRUBBED]`), is left as it is and not counted, so
scrubbing text twice gives the same text and reports nothing the second time.

### Sensitive Names

`isSensitiveName(name)` says whether a variable, key or parameter name looks
like it holds a credential. It splits the name into words, at `_`, `.`, `-`,
`[`, `]`, whitespace and camelCase, and checks the words rather than substrings:

```typescript
import { isSensitiveName, Scrubber } from '@heroku/js-blanket';

isSensitiveName('DATABASE_URL'); // true
isSensitiveName('x-api-key'); // true
isSensitiveName('PGPASSWORD'); // true
isSensitiveName('max_tokens'); // false
isSensitiveName('AWS_ACCESS_KEY_ID'); // false
isSensitiveName('progressToken'); // false

new Scrubber({ fields: [isSensitiveName] });
```

A name is sensitive when:

- any word is a secret word, such as `password`, `secret`, `token`,
  `credentials`, `authorization`, `jwt`, `nonce`, `otp`, `saml`, `signature` or
  `sso`, unless a qualifier such as `id`, `type`, `ttl`, `count`, `expires`,
  `file`, `store`, `helper`, `url`, `endpoint`, `policy`, `ref`, `algorithm` or
  `fingerprint` follows it (`key_id`, `token_type`, `credential_store`,
  `token_url`, `password_policy`, `secret_ref`, `signature_algorithm`). Token
  counts (`max_tokens`, `input_tokens`, `cache_read_input_tokens`,
  `tokens_used`) aren't sensitive, and neither are tokens that are cursors or
  IDs (`next_page_token`, `pageToken`, `continuationToken`, `progressToken`,
  `cancellationToken`, `idempotency_token`);
- a word is `key` after another word (`stripe_key`, `secret_key`, `ssh_key`),
  except a key that isn't a secret: `public_key`, `cache_key`, `primary_key`,
  `sort_key`, `partition_key`, `idempotency_key`. A bare `key` isn't sensitive;
- a one-word name is sensitive when spaced out. It's split before a secret word
  it ends in: `token`, `secret`, `password`, `passwd`, `passphrase`, `key`,
  `credential`, `authorization`, `cookie`, `jwt`, `dsn`, `salt` or `otp`, or a
  plural one. So `PGPASSWORD` reads as `PG_PASSWORD`, `refreshtokens` as
  `refresh_tokens` and `sentrydsn` as `sentry_dsn`, and they're sensitive, while
  `maxtokens` reads as `max_tokens` and `cachekey` as `cache_key`, and they
  aren't. A word for a token count or a key that isn't a secret is also split
  off, so `maxoutputtokens` reads as `max_output_tokens`. A secret word run
  together with a word for what holds it is sensitive too (`tokenvalue`,
  `sessiondata`, `passwordhash`). Words such as `monkey` and `basalt` aren't
  split;
- the last word is `code` after a word for a one-time or authorization code,
  such as `auth`, `oauth`, `mfa`, `otp`, `sms`, `two factor`, `verification`,
  `reset` or `device` (`auth_code`, `mfaCode`, `heroku-two-factor-code`).
  `error_code`, `country_code` and `mfa_code_length` aren't sensitive;
- the last word is `auth`, `cookie`, `dsn`, `pass`, `pwd`, `salt`, `session` or
  a session cookie's name (`sessionid`, `JSESSIONID`, `PHPSESSID`) (`DB_PASS`,
  `SENTRY_DSN`, `Set-Cookie`), or one of those is followed by a word for what
  holds its value: `value`, `header`, `jar`, `data`, `raw`, `string` or `hash`,
  or a plural one (`cookie_value`, `setCookieHeader`, `session_data`,
  `pass_hash`). A bare `PWD`, the shell's working directory, isn't sensitive;
- it has a pair such as `connection string`, `config vars`, `session id`,
  `second factor`, `auth code`, `code verifier`, `oauth verifier` or
  `payment method`, or a plural one such as `payment methods` or
  `connection strings`;
- it ends in `url`, `uri`, `urls` or `uris`, and an earlier word, or two words
  run together, contains a service whose URLs carry credentials (AMQP,
  ClickHouse, database, Elasticsearch, Memcache, Mongo, MySQL, OpenSearch,
  Postgres, Rabbit, Redis): `DATABASE_URL`, `REDIS_TLS_URL`, `REDISCLOUD_URL`,
  `HEROKU_POSTGRESQL_BLUE_URL`, `MONGODB_URI`, `openSearchUrl`, and the
  run-together `redisurl` and `databaseurl`;
- the word right before `url` is `logplex`, `resource`, `attach` or `sso`,
  Heroku URLs that carry a secret: `logplex_url`, `resource_url`. A bare `url`,
  `callback_url`, `resource_docs_url` and `KAFKA_URL` aren't sensitive.

A name with more than one word that starts with `is`, `has`, `can`, `should`,
`allow(s)` or `require(s)` is a flag, and isn't sensitive: `has_password`,
`isSecret`, `requiresToken`.

It matches by word where `HEROKU_FIELDS` matches by substring, so the two
differ. `HEROKU_FIELDS` scrubs `tokenizer`, `secretary`, `token_type`,
`password_length`, `max_tokens` and `progressToken`, and this doesn't; this
covers `stripe_key`, `SENTRY_DSN`, `DB_PASS`, `salt` and `mfa_code`, which
`HEROKU_FIELDS` doesn't. It covers every credential name `HEROKU_FIELDS` is
meant to, so use `fields: [isSensitiveName]` in place of `HEROKU_FIELDS`.

### URLs

`URL_RULE` is a text rule for URLs and form bodies. It replaces the value of
each query, fragment or form parameter whose name `isSensitiveName` says is
sensitive, or that is a credential in a query string, and the username of a URL
with no password. The query-string names are `code` on its own or after `auth`,
`device`, `otp` and the like (an OAuth code), a bare `verifier`, `sid`,
`ticket`, `sig` and a bare `key` (as in `?key=`); `statusCode`, `code_challenge`
and `state` are kept. The rest of the URL is kept as written; it isn't parsed or
re-encoded, so `[SCRUBBED]` doesn't become `%5BSCRUBBED%5D`. Names are
percent-decoded before they're checked, so `user%5Bpassword%5D=` counts as
`user[password]=`. Put it first, before `createNameValueRule()` and
`CREDENTIAL_PATTERNS` (which replaces a password in a URL and tokens anywhere in
it), so each URL is read whole:

```typescript
import { CREDENTIAL_PATTERNS, Scrubber, URL_RULE } from '@heroku/js-blanket';

const urls = new Scrubber({ patterns: [URL_RULE, ...CREDENTIAL_PATTERNS] });

urls.scrubText('https://user:pass@api.example.com/v1?token=abc&page=2').text;
// 'https://[SCRUBBED]@api.example.com/v1?token=[SCRUBBED]&page=2'

urls.scrubText('/callback?code=abc123&state=xyz').text;
// '/callback?code=[SCRUBBED]&state=xyz'
```

### Name/Value Pairs

`createNameValueRule()` builds a text rule for values labelled with a name that
`isSensitiveName` says is sensitive, in command output, logs and config dumps.
It reads four forms:

- `NAME=value` and `NAME: value` lines, such as `env`, `.env` files and
  `heroku config` output, also after `export`;
- `name: value` lines in any case, also after a log prefix ending in `]:`
  (`app[web.1]: password: …`);
- quoted values after a name and `:` anywhere: JSON, JSON inside a JSON string,
  and `util.inspect` output;
- `name=value` pairs anywhere: logfmt, `--token=…` flags and query strings.

A quoted value is replaced inside its quotes. An unquoted value on a line of its
own runs to the end of the line, so a value with spaces is replaced whole.
Inside a line it runs to whitespace, and a pair at the start of the text or
after `?`, `&`, `;` or `#` also stops at `&`, `;` or `#`, so the next pair is
kept. A value glued to more of the same shell word, as in `SECRET='it'\''s'`, is
replaced whole, quotes and all. An `Authorization` value keeps its scheme word.
Use the rule before `CREDENTIAL_PATTERNS`, which replaces a PEM private key
across lines; a value from a key's BEGIN line on is left to it.

```typescript
import {
  CREDENTIAL_PATTERNS,
  Scrubber,
  URL_RULE,
  createNameValueRule,
} from '@heroku/js-blanket';

const output = new Scrubber({
  patterns: [URL_RULE, createNameValueRule(), ...CREDENTIAL_PATTERNS],
});

output.scrubText(
  'DATABASE_URL: postgres://u:p@h/db\nWEB_CONCURRENCY: 2\nat=info password=hunter2 status=200'
).text;
// 'DATABASE_URL: [SCRUBBED]\nWEB_CONCURRENCY: 2\nat=info password=[SCRUBBED] status=200'
```

To change which names count, pass your own test:

```typescript
import { createNameValueRule, isSensitiveName } from '@heroku/js-blanket';

const rule = createNameValueRule({
  isSensitiveName: (name) => isSensitiveName(name) || /_UR[LI]$/i.test(name),
});
```

### Known Values

`createKnownValuesRule` builds a text rule that replaces values you already
know, such as the user's API token or an app's config var values, however
they're labelled. It also matches each value escaped as in a JSON string or
`util.inspect` output, with its newlines written the other way, and
percent-encoded as `encodeURIComponent`, `encodeURI`, `URLSearchParams` and
other common encoders write it (a space as `%20` or `+`, hex digits in either
case). Add `'hex'` or `'base64'` to `variants` to match the value hex- or
base64-encoded too; base64 is matched only where the value was encoded on its
own, not as part of longer data such as a Basic credential. The values are
matched in one pass, longest first. Put the rule before the other patterns,
which could replace part of a value and keep the rest from matching.

```typescript
import {
  CREDENTIAL_PATTERNS,
  Scrubber,
  createKnownValuesRule,
} from '@heroku/js-blanket';

const scrubber = new Scrubber({
  patterns: [
    createKnownValuesRule([token, ...Object.values(configVars)], {
      minLength: 8,
      // Config vars hold short values such as `2` that aren't secret.
      onShort: 'skip',
    }),
    ...CREDENTIAL_PATTERNS,
  ],
});
```

`minLength` is required, since a short value like `1` or `true` would be
replaced all over the text. Text that contains a shorter value is replaced
whole, so a short secret can't get through. With `onShort: 'skip'` the value is
ignored instead; use it when some values aren't secret, as config var values
such as `2` often aren't. With `onShort: 'throw'` building the rule throws.
Values are matched in any case; pass `caseInsensitive: false` to match them only
as given. A rule takes any number of values, of any length: scanning takes about
as long for 50,000 values as for 10, and building the rule takes time and memory
in proportion to them. `scrubText` with `maxLength` replaces a value that
crosses the cut whole only if it's at most 16,384 characters in the form found,
the most it scans past the cut; a longer one there can be kept in part.

### Local Paths

`createLocalPathRule` builds a text rule for local paths, which usually hold the
user's name. It replaces the user's home directory, if you give it, with `~`
wherever it appears; other homes under a standard location with `~`; and UNC
paths with `<unc>`, whole, since a user's name can sit at any depth.

```typescript
import os from 'node:os';
import {
  CREDENTIAL_PATTERNS,
  PII_PATTERNS,
  Scrubber,
  createLocalPathRule,
} from '@heroku/js-blanket';

const scrubber = new Scrubber({
  patterns: [
    ...CREDENTIAL_PATTERNS,
    ...PII_PATTERNS,
    createLocalPathRule({ homedir: os.homedir() }),
  ],
});
scrubber.scrubText('ENOENT: open C:\\Users\\jane doe\\.netrc').text;
// 'ENOENT: open ~\\.netrc'
```

- `homedir` is matched as given, with forward slashes, URL-encoded and with
  doubled backslashes, and only as a whole path segment, so `/home/jane` leaves
  `/home/janet` alone. It's matched in any case when it's a Windows path; set
  `caseInsensitive` to choose. A root home (`/`, `C:\`) is ignored.
- Other homes are `/Users/<name>`, `/home/<name>`, Windows profiles
  (`C:\Users\<name>`, `C:\Documents and Settings\<name>`, with either slash,
  doubled backslashes, or in a `file:///` or `\\?\` path), WSL
  (`/mnt/c/Users/<name>`, `\\wsl$\Ubuntu\home\<name>`), Git Bash
  (`/c/Users/<name>`) and Cygwin (`/cygdrive/c/Users/<name>`).
- UNC paths are `\\server\share\...`, `//server/share/...`,
  `file://server/share/...` and `smb://server/share/...`.
- A name with spaces is replaced up to the next separator or closing quote; with
  neither after it, only its first word is. URLs, device paths (`\\.\pipe\x`)
  and paths outside a home (`/opt/home/x`) are left alone.
- `replacement` and `uncReplacement` change `~` and `<unc>`. The replacements
  are counted, and `scrubText` allows for them when it places a cut.

It covers the same paths as `HOME_PATH_PATTERNS`, which replace only the name
(`/Users/[SCRUBBED]/x`); the rule replaces the home location with it (`~/x`).
Put it after `CREDENTIAL_PATTERNS` and `PII_PATTERNS`, so a token or an email
address is replaced whole before a name inside it is.

### Other Options

- `fetchObjects: true` summarizes fetch API objects, which otherwise copy to
  `{}`. A `Headers` becomes an object of its entries, so `fields` such as
  `authorization` apply; a `Request` becomes `{ method, url }`, a `Response`
  `{ status, statusText, url }`, and a `URL` its string. Bodies are left out.
  They're found anywhere, including on an Error, such as ky's `HTTPError`
  `request` and `response`. Whatever `fields` and `patterns` say, the
  `authorization`, `proxy-authorization`, `cookie` and `set-cookie` headers are
  replaced and the URLs are scrubbed with `URL_RULE`, so a summary shows no more
  credentials than `{}` did. Use `fields` such as `HEROKU_FIELDS` for other
  secret headers.
- `plainObjects: true` builds the output from ordinary objects instead of
  null-prototype ones, so `util.inspect` doesn't print
  `[Object: null prototype]`. A `__proto__` key is still kept as an own
  property, so the output can't change a prototype.
- `fields` can include a function, `(key) => boolean`, alongside strings and
  RegExps.
- Since 1.6.0, a property whose getter throws is left out of the output, with or
  without `errors`, instead of making `scrub` throw.

## Preset Field Lists

Use battle-tested preset field lists for common PII patterns. For credentials,
prefer `fields: [isSensitiveName]` (see [Sensitive Names](#sensitive-names)) to
`HEROKU_FIELDS`, which matches by substring and also scrubs keys that aren't
secrets, such as `tokenizer`, `max_tokens` and `progressToken`. Either combines
with `GDPR_FIELDS` and `PCI_FIELDS`:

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
`cache_key`, `primary_key` and `public_key`; private keys, SSH keys, pre-shared
keys and passphrases are (`private_key`, `privateKey`, `sshKey`, `passphrase`).
Keys ending in `jwt` (`mcpJwt`, `git_jwt`, but not `jwt_expires_at`) and
connection strings (`connectionString`) match by last word too. URL keys use the
same services as `isSensitiveName`. A snake_case key matches when a service
appears anywhere in it, even inside a longer word, before `_url`, `-url`, `_uri`
or `-uri`, in any case: `REDIS_URL`, `REDISCLOUD_URL`,
`HEROKU_POSTGRESQL_BLUE_URL`, `MONGODB_URI`, and also `redisplay_url`. A
camelCase or kebab-case key matches when it ends in `Url` or `Uri` and names the
service as a whole word anywhere before it: `redisUrl`,
`herokuPostgresqlBlueUrl`, `redis-tls-url`, `databaseReadUrl`. There, keys that
only start with such a word (`redisplayUrl`) or don't end in `Url`
(`redisUrlCount`) are left visible. Logplex, resource and attach URL keys match
when the word comes right before `url`, with or without a separator, in any case
and anywhere in the key: `logplex_url`, `ResourceURL`, `attachUrlToken`, but not
`resource_docs_url`.

## Scrubbing Safely

js-blanket replaces what its fields and patterns match. These habits keep the
rest out of logs and error reports:

- **Scrub before you truncate.** A cut through a credential leaves a piece that
  no pattern recognizes. Scrub the whole text, then shorten it, or use
  `scrubText` with `maxLength`, which does both safely. A JWT can be longer than
  the 16,384 characters it scans past the cut, and is only replaced in full when
  the whole token is scrubbed.
- **Scrub objects, not their JSON.** `fields` match object keys at any depth.
  Once an object is serialized into a string, only `patterns` apply.
  `createNameValueRule()` finds `"DATABASE_PASSWORD":"…"` in JSON, but not a
  value whose key `HEROKU_FIELDS` would match and `isSensitiveName` wouldn't, or
  one under a key that isn't next to it, such as an array of secrets.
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

For logs, a scrubber like this covers objects, Errors and free text:

```typescript
import {
  CREDENTIAL_PATTERNS,
  PII_PATTERNS,
  Scrubber,
  URL_RULE,
  createNameValueRule,
  isSensitiveName,
} from '@heroku/js-blanket';

const logScrubber = new Scrubber({
  fields: [isSensitiveName],
  patterns: [
    URL_RULE,
    createNameValueRule(),
    ...CREDENTIAL_PATTERNS,
    ...PII_PATTERNS,
  ],
  errors: true,
  plainObjects: true,
});

logScrubber.scrub({ msg: 'login', apiKey: key, err }).data; // objects and Errors
logScrubber.scrubText(line, { maxLength: 65_536 }).text; // a line of output
```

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
