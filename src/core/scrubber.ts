import { ErrorConverter, type ErrorScrub } from './errors.js';
import { HOME_PATH_PATTERNS } from './patterns.js';
import { deepClone, newObject, setOwn } from './clone.js';
import { scrubWithin } from './scrub-text.js';
import { isSensitiveName } from './sensitive-names.js';
import { URL_RULE } from './text-rules/url.js';
import type {
  PatternResult,
  ScrubConfig,
  ScrubResult,
  ScrubTextOptions,
  ScrubTextResult,
  TextRule,
} from './types.js';

/** What a fetch object's URL is always scrubbed with (`fetchObjects`). */
const URL_PATTERNS = [URL_RULE];

/** How many keys' field verdicts a Scrubber keeps. */
const MAX_FIELD_VERDICTS = 4096;

/** What one scrub call tracks, so a Scrubber can be used re-entrantly. */
interface ScrubState {
  /** The paths replaced, in order. */
  paths: string[];
  /** The paths replaced whole, by `paths` or `fields`. */
  whole: string[];
  /** How many values were replaced. */
  count: number;
  /** Objects already walked, for cycles. */
  seen: WeakSet<object>;
}

/** ScrubConfig with every option set. */
type ResolvedConfig = {
  [K in keyof ScrubConfig]-?: Exclude<ScrubConfig[K], undefined>;
};

/**
 * Core Scrubber - Deep object traversal with PII scrubbing
 *
 * A high-performance, immutable scrubbing engine that removes sensitive data from structured objects.
 * Supports three scrubbing modes:
 * - **Field-based**: Scrubs values based on field names (e.g., 'password', 'apiToken')
 * - **Path-based**: Scrubs values at specific paths (e.g., 'user.email', 'request.headers.authorization')
 * - **Pattern-based**: Scrubs content matching regex patterns (e.g., SSN, credit cards)
 *
 * ### Design Principles
 * - **Immutable**: All operations create new objects, never mutate inputs
 * - **Type-safe**: Preserves TypeScript types through generic constraints
 * - **Circular-safe**: Handles circular references without crashing
 * - **Performance**: <1ms p95 for logging, <10ms p95 for exception handling (544k+ ops/sec)
 *
 * ### Pattern Adoption
 * Patterns adopted from `@heroku/oauth-provider-adapters-for-mcp/src/logging/redaction.ts`:
 * - Deep recursive traversal with circular reference detection
 * - Immutable cloning strategy with fallback for complex objects
 * - Nested path resolution (e.g., 'user.profile.email')
 * - General array path handling (e.g., 'users[0].password')
 * - Type-safe generics preserving input types
 *
 * Enhanced with:
 * - Field-based matching supporting both strings and regular expressions
 * - Pattern-based content scrubbing for SSN, credit cards, etc.
 * - Dual scrubbing: both field/path matching AND content pattern replacement
 *
 * @example Basic Usage
 * ```typescript
 * const scrubber = new Scrubber({
 *   fields: ['password', 'apiToken'],
 *   replacement: '[REDACTED]'
 * });
 *
 * const result = scrubber.scrub({
 *   user: { name: 'John', password: 'secret123' }
 * });
 * // Result: { user: { name: 'John', password: '[REDACTED]' } }
 * ```
 *
 * @example Advanced Usage with All Modes
 * ```typescript
 * const scrubber = new Scrubber({
 *   fields: ['password', /api[-_]?key/i],  // Regex matches api_key, api-key, apikey
 *   paths: ['user.email', 'request.headers.authorization'],
 *   patterns: [/\b\d{3}-\d{2}-\d{4}\b/g],  // SSN pattern
 *   replacement: '[SCRUBBED]'
 * });
 *
 * const result = scrubber.scrub({
 *   user: { name: 'John', email: 'john@example.com', password: 'secret' },
 *   request: { headers: { authorization: 'Bearer token123' } },
 *   message: 'User SSN is 123-45-6789'
 * });
 * ```
 */
export class Scrubber {
  private config: ResolvedConfig;
  private pathSet: Set<string>;
  /** Each string field in lower case, or undefined for a RegExp or function. */
  private loweredFields: (string | undefined)[];
  /**
   * Verdicts by key, kept when every field gives the same answer each time:
   * a string, a RegExp or `isSensitiveName`. Undefined when any other
   * function is a field, so that function is still called for each key.
   */
  private fieldVerdicts: Map<string, boolean> | undefined;
  /** Scrubbed text: the replacement, optionally as the value of `name=`. */
  private markers: RegExp;

  /**
   * Creates a new Scrubber instance with the specified configuration
   *
   * @param config - Scrubbing configuration
   * @param config.fields - Field names to scrub (strings or regex patterns)
   * @param config.paths - Dot-notation paths to scrub (e.g., 'user.email', 'items[0].password')
   * @param config.patterns - Regex patterns for content scrubbing (must include global flag for multiple matches)
   * @param config.replacement - Replacement string for scrubbed values (default: '[SCRUBBED]')
   * @param config.recursive - Whether to recursively scrub nested objects (default: true)
   *
   * @example
   * ```typescript
   * const scrubber = new Scrubber({
   *   fields: ['password', /api[-_]?key/i],
   *   paths: ['user.email'],
   *   patterns: [/\b\d{3}-\d{2}-\d{4}\b/g],
   *   replacement: '[REDACTED]'
   * });
   * ```
   */
  constructor(config: ScrubConfig) {
    this.config = {
      fields: config.fields || [],
      paths: config.paths || [],
      patterns: config.patterns || [],
      replacement: config.replacement || '[SCRUBBED]',
      recursive: config.recursive !== undefined ? config.recursive : true,
      maxDepth: config.maxDepth ?? 100, // F5: DoS prevention
      maxDepthBehavior: config.maxDepthBehavior ?? 'truncate',
      errors: config.errors ?? false,
      maxErrorDepth: config.maxErrorDepth ?? 8,
      fetchObjects: config.fetchObjects ?? false,
      plainObjects: config.plainObjects ?? false,
    };

    // Pre-compute path set for O(1) lookups
    this.pathSet = new Set(this.config.paths);
    this.loweredFields = this.config.fields.map((field) =>
      typeof field === 'string' ? field.toLowerCase() : undefined
    );
    this.fieldVerdicts = this.config.fields.some(
      (f) => typeof f === 'function' && f !== isSensitiveName
    )
      ? undefined
      : new Map();
    this.markers = new RegExp(
      `(?:[\\w.-]{1,64}=)?${this.config.replacement.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`,
      'g'
    );
  }

  /**
   * Scrubs sensitive data from an object
   *
   * This is the main entry point for the scrubbing engine. It performs three types of scrubbing:
   * 1. **Field-based**: Replaces values of fields matching configured field names/patterns
   * 2. **Path-based**: Replaces values at specific dot-notation paths
   * 3. **Pattern-based**: Replaces content within string values matching regex patterns
   *
   * The operation is immutable - the input object is not modified. A deep clone is created
   * and scrubbed values are replaced in the clone.
   *
   * ### Performance Characteristics
   * - Small objects (typical logs): ~0.003ms p95
   * - Medium objects (typical errors): ~0.034ms p95
   * - Large objects (10KB+): ~1.2ms p95
   * - Throughput: 54,000+ events/sec
   *
   * @template T - The type of the input object (preserved in output)
   * @param obj - The object to scrub
   * @returns A result object containing the scrubbed data, whether scrubbing occurred, and which paths were scrubbed
   *
   * @example Basic scrubbing
   * ```typescript
   * const scrubber = new Scrubber({ fields: ['password'] });
   * const result = scrubber.scrub({ user: 'john', password: 'secret' });
   * // result.data === { user: 'john', password: '[SCRUBBED]' }
   * // result.scrubbed === true
   * // result.scrubbedPaths === ['password']
   * ```
   *
   * @example Type preservation
   * ```typescript
   * interface User { name: string; email: string; password: string; }
   * const scrubber = new Scrubber({ fields: ['password', 'email'] });
   * const user: User = { name: 'John', email: 'john@example.com', password: 'secret' };
   * const result = scrubber.scrub(user);
   * // result.data is still typed as User
   * ```
   */
  scrub<T>(obj: T): ScrubResult<T> {
    const state: ScrubState = {
      paths: [],
      whole: [],
      count: 0,
      seen: new WeakSet(),
    };
    // Errors and fetch objects are converted before cloning, because cloning
    // drops an Error's non-enumerable message, stack and cause, and copies a
    // Headers, Request or Response to `{}`. Without recursive, the text inside
    // a converted Error wouldn't be scrubbed, so they stay as in 1.x.
    const errorScrubs: ErrorScrub[] = [];
    const input =
      (this.config.errors || this.config.fetchObjects) && this.config.recursive
        ? this.convertErrors(obj, errorScrubs)
        : obj;
    const cloned = deepClone(
      input,
      this.config.maxDepth,
      this.config.plainObjects
    );

    const scrubbed = this.scrubObject(cloned, '', state, 0);

    // A string scrubbed for a home path may be scrubbed again by a pattern;
    // list its path once. Leave out a value that scrubObject replaced whole,
    // and any path inside one, since they're no longer in the output.
    // Counting them too would count the one value twice.
    let allPaths = state.paths;
    let count = state.count;
    if (errorScrubs.length) {
      const kept = errorScrubs.filter(
        ({ path }) =>
          !state.whole.some(
            (replaced) =>
              path === replaced ||
              path.startsWith(`${replaced}.`) ||
              path.startsWith(`${replaced}[`)
          )
      );
      allPaths = [...new Set([...kept.map(({ path }) => path), ...allPaths])];
      for (const scrub of kept) {
        count += scrub.count;
      }
    }

    return {
      data: scrubbed,
      scrubbed: allPaths.length > 0,
      scrubbedPaths: allPaths,
      count,
    };
  }

  /**
   * Scrubs free text, such as an error message or a log line, with the
   * configured `patterns`. Field and path options don't apply, since text has
   * no keys. With `maxLength`, long text is cut, and a credential that
   * crosses the cut is still replaced (see `ScrubTextOptions.maxLength`).
   *
   * @example
   * ```typescript
   * const scrubber = new Scrubber({ patterns: CREDENTIAL_PATTERNS });
   * scrubber.scrubText(`GET /x?token=abc123 failed`, { maxLength: 65_536 });
   * // { text: 'GET /x?token=[SCRUBBED] failed', scrubbed: true, count: 1 }
   * ```
   */
  scrubText(text: string, options: ScrubTextOptions = {}): ScrubTextResult {
    if (typeof text !== 'string') {
      throw new TypeError('scrubText expects a string');
    }
    const { maxLength, truncatedMarker = ' [truncated]' } = options;
    const { replacement } = this.config;
    if (maxLength === undefined) {
      const { text: scrubbed, count } = this.applyPatterns(text);
      return { text: scrubbed, scrubbed: count > 0, count };
    }
    if (!Number.isInteger(maxLength) || maxLength < 0) {
      throw new RangeError('maxLength must be a non-negative integer');
    }

    return scrubWithin(
      text,
      maxLength,
      truncatedMarker,
      replacement,
      (window) => this.applyPatterns(window)
    );
  }

  private scrubObject(
    obj: any,
    path: string,
    state: ScrubState,
    depth: number = 0
  ): any {
    // F5: Check depth limit for DoS prevention
    if (depth > this.config.maxDepth) {
      if (this.config.maxDepthBehavior === 'throw') {
        throw new Error(`Max depth exceeded at path: ${path}`);
      }
      return '[MAX_DEPTH_EXCEEDED]';
    }

    // Handle circular references
    if (obj && typeof obj === 'object') {
      if (state.seen.has(obj)) {
        return '[Circular Reference]';
      }
      state.seen.add(obj);
    }

    // Handle primitives
    if (obj === null || typeof obj !== 'object') {
      return this.scrubValue(obj, path, state);
    }

    // Handle arrays
    if (Array.isArray(obj)) {
      return obj.map((item, index) => {
        const indexStr = index.toString();
        const arrayPath = path ? `${path}[${index}]` : indexStr;

        // Check if this specific array index path should be scrubbed
        if (this.pathSet.has(indexStr) || this.pathSet.has(arrayPath)) {
          state.paths.push(arrayPath);
          state.whole.push(arrayPath);
          state.count++;
          return this.config.replacement;
        }

        // Recursively scrub array items
        return this.scrubObject(item, arrayPath, state, depth + 1);
      });
    }

    // Handle objects - by default a null-prototype object (F2: prevent
    // prototype pollution); with plainObjects, an ordinary one, with a
    // `__proto__` key still kept as an own property.
    const result = newObject(this.config.plainObjects);
    for (const [key, value] of Object.entries(obj)) {
      const keyPath = path ? `${path}.${key}` : key;

      // Check if this specific path should be scrubbed, or if the key matches
      // a sensitive field pattern
      if (
        this.pathSet.has(key) ||
        this.pathSet.has(keyPath) ||
        this.isSensitiveField(key)
      ) {
        setOwn(result, key, this.config.replacement);
        state.paths.push(keyPath);
        state.whole.push(keyPath);
        state.count++;
        continue;
      }

      // Recursively scrub value
      setOwn(
        result,
        key,
        this.config.recursive
          ? this.scrubObject(value, keyPath, state, depth + 1)
          : this.scrubValue(value, keyPath, state)
      );
    }

    return result;
  }

  private scrubValue(value: any, path: string, state: ScrubState): any {
    if (typeof value !== 'string') {
      return value;
    }

    const { text, count } = this.applyPatterns(value);
    if (count > 0) {
      state.paths.push(path);
      state.count += count;
    }

    return text;
  }

  /** Run the patterns, in order, over one string. */
  private applyPatterns(
    value: string,
    patterns: readonly (RegExp | TextRule)[] = this.config.patterns
  ): PatternResult {
    let count = 0;
    let growth = 0;
    // A function replacement prevents $& injection (F3). A match that is
    // already scrubbed text, such as a Cookie value scrubbed earlier, is kept
    // and doesn't count, so text scrubbed twice is reported as scrubbed only
    // the first time.
    const replaceWith = (match: string, replacement: string): string => {
      if (this.isScrubbedText(match)) {
        return match;
      }
      count++;
      growth += Math.max(0, replacement.length - match.length);
      return replacement;
    };
    const replace = (match: string): string =>
      replaceWith(match, this.config.replacement);
    let text = value;
    for (const pattern of patterns) {
      if (isRegExp(pattern)) {
        pattern.lastIndex = 0; // F1: prevent lastIndex bypass
        text = text.replace(pattern, replace);
      } else {
        const applied: unknown = pattern.apply(text, replace, replaceWith);
        if (typeof applied !== 'string') {
          throw new TypeError(
            `TextRule ${pattern.name ?? '(unnamed)'} returned ${typeof applied}, not a string`
          );
        }
        text = applied;
      }
    }
    return { text, count, growth };
  }

  /**
   * Whether a match is only scrubbed text: replacements, each optionally the
   * value of a `name=` pair, and the separators between them, as in
   * `sid=[SCRUBBED]; csrf=[SCRUBBED]`.
   */
  private isScrubbedText(match: string): boolean {
    const { replacement } = this.config;
    if (match === replacement) {
      return true;
    }
    if (!match.includes(replacement)) {
      return false;
    }
    this.markers.lastIndex = 0;
    return /^[\s;,]*$/.test(match.replace(this.markers, ''));
  }

  /**
   * Replace each Error in the value with a plain object that keeps its text
   * (the `errors` option), with the username in home-directory paths
   * scrubbed from every string inside it, and each Headers, Request, Response
   * and URL with its summary (the `fetchObjects` option). Objects with
   * neither inside are returned as they are, so the rest of the value is
   * cloned as it would be with the options off. Each string scrubbed here is
   * added to `scrubs`, with its path and how many values were replaced.
   */
  private convertErrors(value: unknown, scrubs: ErrorScrub[]): unknown {
    return new ErrorConverter(
      {
        errors: this.config.errors,
        fetchObjects: this.config.fetchObjects,
        maxDepth: this.config.maxDepth,
        maxErrorDepth: this.config.maxErrorDepth,
        scrubText: (text) => this.applyPatterns(text, HOME_PATH_PATTERNS),
        scrubUrl: (text) => this.applyPatterns(text, URL_PATTERNS),
        replacement: this.config.replacement,
        // scrubObject replaces these whole, so there's nothing to convert.
        // Only the key is checked, not the path, so a value converts the same
        // wherever it appears; scrubObject still applies paths.
        isReplacedKey: (key) =>
          this.pathSet.has(key) || this.isSensitiveField(key),
        isReplacedIndex: (index) => this.pathSet.has(index),
      },
      scrubs
    ).convert(value);
  }

  /**
   * Check if a field name matches any configured sensitive field patterns
   */
  private isSensitiveField(key: string): boolean {
    const cached = this.fieldVerdicts?.get(key);
    if (cached !== undefined) {
      return cached;
    }
    const lower = key.toLowerCase();
    const verdict = this.config.fields.some((field, index) => {
      const lowered = this.loweredFields[index];
      if (lowered !== undefined) {
        return lower.includes(lowered);
      }
      if (typeof field === 'function') {
        return field(key);
      }
      // A RegExp with the g or y flag resumes from lastIndex, so reset it
      // or the next key may be tested from the middle.
      const regexp = field as RegExp;
      regexp.lastIndex = 0;
      return regexp.test(key);
    });
    if (this.fieldVerdicts) {
      if (this.fieldVerdicts.size >= MAX_FIELD_VERDICTS) {
        this.fieldVerdicts.clear();
      }
      this.fieldVerdicts.set(key, verdict);
    }
    return verdict;
  }
}

/**
 * Whether a `patterns` entry is a RegExp, including one from another realm,
 * rather than a TextRule.
 */
function isRegExp(pattern: RegExp | TextRule): pattern is RegExp {
  return (
    pattern instanceof RegExp ||
    Object.prototype.toString.call(pattern) === '[object RegExp]'
  );
}
