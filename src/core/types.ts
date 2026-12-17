/**
 * A field matcher: a string (case-insensitive substring of the key), a RegExp
 * tested against the key, or a function given the key that returns whether
 * its value is sensitive, such as `isSensitiveName`.
 */
export type FieldMatcher = string | RegExp | ((key: string) => boolean);

/**
 * A text rule: scrubbing that a single RegExp can't express, such as the
 * rules from `createNameValueRule`, which replace a value only when its name
 * is sensitive.
 * Pass one in `patterns` alongside RegExps.
 *
 * `apply` gets the text and a `replace` function, and returns the new text.
 * Call `replace` with each secret the rule finds and put what it returns in
 * place of the secret. `replace` returns the Scrubber's replacement, or the
 * secret unchanged when it's already scrubbed text (the replacement, or
 * `name=` pairs of it), and counts only the replacements. Calling it is how a
 * rule's replacements reach `scrubbed`, `scrubbedPaths` and `count`.
 * `apply` must return a string; anything else throws a TypeError.
 *
 * `replace` uses only its first argument, so it can be passed straight to
 * `String.prototype.replace` as below. To put something other than the
 * Scrubber's replacement in place of a secret, such as `~` for a home
 * directory, call `replaceWith(secret, replacement)` instead: it skips
 * already-scrubbed text and counts the same way, and tells `scrubText` how
 * much longer the replacement made the text, which it needs to place a
 * `maxLength` cut safely. With `scrubText`'s `maxLength`,
 * `apply` may be given only the start of the text, a little past the cut, so
 * a match longer than 16,384 characters that crosses the cut can be kept in
 * part.
 *
 * @example
 * ```typescript
 * const pin: TextRule = {
 *   name: 'pin',
 *   apply: (text, replace) =>
 *     text.replace(/(?<=\bPIN )\d{4,8}\b/g, replace),
 * };
 * new Scrubber({ patterns: [pin] }).scrubText('PIN 1234').text;
 * // 'PIN [SCRUBBED]'
 * ```
 */
export interface TextRule {
  /** A name for the rule, for error messages and debugging. */
  readonly name?: string;
  apply(
    text: string,
    replace: (secret: string) => string,
    replaceWith: (secret: string, replacement: string) => string
  ): string;
}

/**
 * Configuration for the Scrubber
 *
 * Defines how the scrubber should identify and replace sensitive data.
 * Supports three complementary scrubbing strategies:
 *
 * 1. **Field-based scrubbing** (`fields`): Matches field names at any depth in the object tree
 * 2. **Path-based scrubbing** (`paths`): Matches specific dot-notation paths
 * 3. **Pattern-based scrubbing** (`patterns`): Matches regex patterns in string content
 *
 * All three strategies can be used together for comprehensive data scrubbing.
 *
 * @example Field-based configuration
 * ```typescript
 * const config: ScrubConfig = {
 *   fields: ['password', 'apiToken', /api[-_]?key/i], // Strings and regex patterns
 *   replacement: '[REDACTED]'
 * };
 * ```
 *
 * @example Path-based configuration
 * ```typescript
 * const config: ScrubConfig = {
 *   paths: [
 *     'user.email',
 *     'request.headers.authorization',
 *     'items[0].password'  // Array index notation
 *   ]
 * };
 * ```
 *
 * @example Pattern-based configuration
 * ```typescript
 * const config: ScrubConfig = {
 *   patterns: [
 *     /\b\d{3}-\d{2}-\d{4}\b/g,           // SSN
 *     /\d{4}-\d{4}-\d{4}-\d{4}/g,        // Credit card
 *     /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}/g  // Email
 *   ]
 * };
 * ```
 */
export interface ScrubConfig {
  /**
   * Field-based scrubbing: matches field names at any depth
   *
   * Supports both exact string matches and regular expressions for flexible matching.
   * String matches are case-insensitive and use substring matching.
   *
   * @example
   * ```typescript
   * fields: [
   *   'password',           // Matches 'password', 'Password', 'old_password', etc.
   *   'apiToken',           // Matches 'apiToken', 'api_token', etc.
   *   /api[-_]?key/i,       // Regex: matches 'api_key', 'api-key', 'apikey' (case insensitive)
   *   /^secret$/,           // Exact match: only 'secret', not 'my_secret'
   *   isSensitiveName       // A function: (key) => boolean
   * ]
   * ```
   */
  fields?: readonly FieldMatcher[];

  /**
   * Path-based scrubbing: matches specific dot-notation paths
   *
   * Use dot notation to target specific fields in nested objects.
   * Supports array index notation (e.g., `items[0].password`).
   *
   * @example
   * ```typescript
   * paths: [
   *   'user.email',                        // Scrubs obj.user.email
   *   'request.headers.authorization',     // Nested path
   *   'items[0].secret',                   // Array index notation
   *   'users[0]'                           // Scrubs entire array element
   * ]
   * ```
   */
  paths?: readonly string[];

  /**
   * Pattern-based scrubbing: regex patterns for content scrubbing
   *
   * Scans string values and replaces content matching the patterns.
   * Use the global flag (`/pattern/g`) to replace all matches in a string.
   *
   * **Note**: Patterns are applied to string values only, not to field names or paths.
   *
   * An entry can also be a `TextRule` (see `createNameValueRule` and
   * `URL_RULE`). Entries run in order, each on the output of the one before.
   *
   * @example
   * ```typescript
   * patterns: [
   *   /\b\d{3}-\d{2}-\d{4}\b/g,      // Social Security Number
   *   /\d{4}-\d{4}-\d{4}-\d{4}/g,    // Credit Card
   *   /Bearer\s+[A-Za-z0-9._-]+/g    // Bearer tokens
   * ]
   * ```
   */
  patterns?: readonly (RegExp | TextRule)[];

  /**
   * Replacement string for scrubbed values
   *
   * @default '[SCRUBBED]'
   *
   * @example
   * ```typescript
   * replacement: '[REDACTED]'     // Custom replacement text
   * replacement: '***'            // Simple masking
   * replacement: ''               // Empty string (removes content)
   * ```
   */
  replacement?: string;

  /**
   * Whether to recursively scrub nested objects
   *
   * When `true`, the scrubber traverses the entire object tree.
   * When `false`, only top-level fields are scrubbed.
   *
   * @default true
   *
   * @example
   * ```typescript
   * recursive: false  // Only scrub top-level fields
   * ```
   */
  recursive?: boolean;

  /**
   * Maximum depth for object traversal (F5: DoS prevention)
   *
   * Limits how deep the scrubber will traverse nested objects to prevent
   * stack overflow from maliciously crafted deeply nested payloads.
   *
   * @default 100
   *
   * @example
   * ```typescript
   * maxDepth: 50  // Limit to 50 levels of nesting
   * maxDepth: Infinity  // No limit (backward compatible)
   * ```
   */
  maxDepth?: number;

  /**
   * Behavior when max depth is exceeded
   *
   * - 'truncate': Replace the value with '[MAX_DEPTH_EXCEEDED]' (default)
   * - 'throw': Throw an error with the path where depth was exceeded
   *
   * @default 'truncate'
   */
  maxDepthBehavior?: 'truncate' | 'throw';

  /**
   * Keep the text of Error values
   *
   * When `true`, an Error under any key (or passed to `scrub` itself) becomes
   * a plain object with its `name`, `message` and `stack`, its own enumerable
   * properties (such as `code`), its `cause`, and an AggregateError's
   * `errors`. The username in home-directory paths, and UNC paths whole, in
   * those strings are scrubbed (see `HOME_PATH_PATTERNS`), and then they are
   * scrubbed like any other value, so `fields` and `patterns` apply to them.
   * A field or path match on the Error's own key still replaces the whole
   * Error.
   *
   * The output for an Error is a null-prototype object, not an Error. With
   * `recursive: false`, or where an Error's properties would be past
   * `maxDepth`, it's handled as when `errors` is `false`.
   *
   * When `false`, an Error keeps only its own enumerable properties, often
   * none, because `name`, `message`, `stack` and `cause` aren't enumerable.
   *
   * Only `HOME_PATH_PATTERNS` are applied to Error text automatically. Pass
   * `CREDENTIAL_PATTERNS` and `PII_PATTERNS` in `patterns` to catch tokens and
   * emails in messages and stacks.
   *
   * @default false
   */
  errors?: boolean;

  /**
   * How many levels of `cause` and `errors` to follow when `errors` is on.
   * The value past the limit is replaced with '[MAX_DEPTH_EXCEEDED]', whatever
   * `maxDepthBehavior` is set to.
   *
   * @default 8
   */
  maxErrorDepth?: number;

  /**
   * Summarize fetch API objects, which otherwise copy to `{}`: a `Headers`
   * becomes an object of its entries (a repeated name's values joined with
   * `', '`), so `fields` such as `authorization` apply to it; a `Request`
   * becomes `{ method, url }`, a `Response` `{ status, statusText, url }`, and
   * a `URL` its string. Their bodies and other properties are left out. They're
   * recognized wherever they are, including on an Error's own properties, such
   * as ky's `HTTPError` `request` and `response`, from the global fetch API or
   * any other implementation that tags them the same way (`Symbol.toStringTag`).
   *
   * So that a summary shows no more credentials than the `{}` it replaces,
   * the `authorization`, `proxy-authorization`, `cookie` and `set-cookie`
   * headers are replaced, and the URLs are scrubbed with `URL_RULE`, whatever
   * `fields` and `patterns` say. Use `fields` such as `HEROKU_FIELDS` for
   * other secret headers. With `recursive: false`, objects are copied as when
   * this is off.
   *
   * @default false
   */
  fetchObjects?: boolean | undefined;

  /**
   * Build the output from ordinary objects instead of null-prototype ones, so
   * `util.inspect` and `console.log` don't print `[Object: null prototype]`.
   * A `__proto__` key is still kept as an own property, so the output can't
   * change an object's prototype.
   *
   * @default false
   */
  plainObjects?: boolean | undefined;
}

/**
 * Result of a scrub operation
 *
 * Contains the scrubbed data along with metadata about what was scrubbed.
 *
 * @template T - The type of the scrubbed data (same as input type)
 *
 * @example
 * ```typescript
 * const scrubber = new Scrubber({ fields: ['password'] });
 * const result = scrubber.scrub({ user: 'john', password: 'secret' });
 *
 * console.log(result.data);           // { user: 'john', password: '[SCRUBBED]' }
 * console.log(result.scrubbed);       // true
 * console.log(result.scrubbedPaths);  // ['password']
 * ```
 */
export interface ScrubResult<T> {
  /**
   * The scrubbed data with sensitive values replaced
   *
   * This is a deep clone of the input with scrubbed values replaced.
   * The original input is never mutated.
   */
  data: T;

  /**
   * Whether any scrubbing occurred
   *
   * `true` if at least one value was scrubbed, `false` if no sensitive data was found.
   *
   * Useful for logging or metrics to track scrubbing activity.
   */
  scrubbed: boolean;

  /**
   * Array of paths that were scrubbed
   *
   * Contains dot-notation paths for all fields that were scrubbed.
   * Useful for debugging, auditing, or understanding what data was redacted.
   *
   * @example
   * ```typescript
   * ['password', 'user.email', 'request.headers.authorization']
   * ```
   */
  scrubbedPaths: string[];

  /**
   * How many values were replaced. A field or path match counts one, and so
   * does each pattern match. A match that is already scrubbed text isn't
   * replaced and doesn't count.
   */
  count: number;
}

/** Options for `Scrubber.scrubText`. */
export interface ScrubTextOptions {
  /**
   * The most characters to keep. Longer text is scanned somewhat past the cut
   * (at least 16,384 characters, the longest match of the built-in patterns),
   * so a credential that crosses the cut is still replaced, and then cut, with
   * `truncatedMarker` added. Scanning time grows with the length scanned, so
   * this also bounds the work for very long text. The output is at most
   * `maxLength` characters plus the marker, and is shorter when scrubbing
   * shortened the text scanned: about as many characters fewer as the
   * replacements saved, up to an eighth of `maxLength`. Past that, a longer
   * window is scanned to make up the rest. A cut never splits a replacement.
   * Text that already ends in a string `truncatedMarker` and is at most
   * `maxLength` before it, such as output of an earlier `scrubText` call, is
   * scrubbed without being cut again.
   *
   * A JWT is matched at any length, so one longer than the margin that crosses
   * the cut can be kept in part. Its signature, past the cut, is dropped. The
   * same goes for a TextRule or RegExp of your own whose match can be longer
   * than the margin.
   */
  maxLength?: number | undefined;

  /**
   * Added to text cut at `maxLength`: a string, or a function given how many
   * characters were left out (the length of the text less the length kept)
   * that returns one.
   *
   * @default ' [truncated]'
   */
  truncatedMarker?: string | ((omitted: number) => string) | undefined;
}

/** The result of `Scrubber.scrubText`. */
export interface ScrubTextResult {
  /** The scrubbed text. */
  text: string;
  /** Whether anything was replaced. */
  scrubbed: boolean;
  /**
   * How many values were replaced, including any in the part scanned past a
   * `maxLength` cut.
   */
  count: number;
}

/**
 * The result of running the patterns over one string. Internal: not
 * exported from the package.
 */
export interface PatternResult {
  text: string;
  count: number;
  /**
   * How much longer the replacements made the text, summed over those that
   * made it longer.
   */
  growth: number;
}
