import { escapeRegExp } from './escape-regexp.js';
import { ErrorConverter, type ErrorScrub } from './errors.js';
import { HOME_PATH_PATTERNS } from './patterns.js';
import { ownKeys, read, UNREADABLE } from './safe-read.js';
import { SCRUB_MARGIN } from './scrub-margin.js';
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
      count: config.count ?? false,
      plainObjects: config.plainObjects ?? false,
    };

    // Pre-compute path set for O(1) lookups
    this.pathSet = new Set(this.config.paths);
    this.markers = new RegExp(
      `(?:[\\w.-]{1,64}=)?${escapeRegExp(this.config.replacement)}`,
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
    const cloned = this.deepClone(input);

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

    const result: ScrubResult<T> = {
      data: scrubbed,
      scrubbed: allPaths.length > 0,
      scrubbedPaths: allPaths,
    };
    if (this.config.count) {
      result.count = count;
    }
    return result;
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

    const truncate = (scrubbed: string, keep: number): string => {
      const kept = scrubbed.slice(
        0,
        safeEnd(scrubbed, outsideReplacement(scrubbed, keep, replacement))
      );
      return (
        kept +
        (typeof truncatedMarker === 'function'
          ? truncatedMarker(Math.max(0, text.length - kept.length))
          : truncatedMarker)
      );
    };
    const cut = (scrubbed: string, keep: number): string =>
      scrubbed.length <= keep ? scrubbed : truncate(scrubbed, keep);

    // A credential that crosses the end of the scanned text no longer matches
    // its pattern, and would be kept partly in the clear. So more is scanned
    // than is kept, by more than the longest credential the patterns match.
    let end = Math.min(text.length, maxLength + SCRUB_MARGIN);
    let result = this.applyPatterns(text.slice(0, safeEnd(text, end)));
    // Scrubbing shortened the text so much that less than half of maxLength
    // would be kept: scan a longer window. A smaller shortfall is kept short,
    // since scanning again costs twice the first scan.
    if (
      end < text.length &&
      result.text.length - SCRUB_MARGIN - result.growth < maxLength / 2
    ) {
      end = Math.min(text.length, 2 * (maxLength + SCRUB_MARGIN));
      result = this.applyPatterns(text.slice(0, safeEnd(text, end)));
    }

    // All of the text was scanned, so any cut is safe.
    if (end >= text.length) {
      return {
        text: cut(result.text, maxLength),
        scrubbed: result.count > 0,
        count: result.count,
      };
    }

    // Otherwise only a credential cut at the window's end can be left
    // unscrubbed. It starts at most SCRUB_MARGIN before that end, and
    // replacements inside it can make it at most `growth` longer, so it lies
    // within the last SCRUB_MARGIN + growth of the scrubbed text, which is
    // dropped.
    const keep = Math.max(
      0,
      Math.min(maxLength, result.text.length - SCRUB_MARGIN - result.growth)
    );
    return {
      text: truncate(result.text, keep),
      scrubbed: result.count > 0,
      count: result.count,
    };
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
    const result = this.newObject();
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
    const replace = (match: string): string => {
      if (this.isScrubbedText(match)) {
        return match;
      }
      count++;
      growth += Math.max(0, this.config.replacement.length - match.length);
      return this.config.replacement;
    };
    let text = value;
    for (const pattern of patterns) {
      if (isRegExp(pattern)) {
        pattern.lastIndex = 0; // F1: prevent lastIndex bypass
        text = text.replace(pattern, replace);
      } else {
        const applied: unknown = pattern.apply(text, replace);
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

  private newObject(): Record<string, unknown> {
    return this.config.plainObjects ? {} : Object.create(null);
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
    return this.config.fields.some((field) => {
      if (typeof field === 'function') {
        return field(key);
      }
      if (field instanceof RegExp) {
        // A RegExp with the g or y flag resumes from lastIndex, so reset it
        // or the next key may be tested from the middle.
        field.lastIndex = 0;
        return field.test(key);
      }
      return key.toLowerCase().includes(field.toLowerCase());
    });
  }

  /**
   * Check if a value has a toJSON method (F7: prevent code execution)
   */
  private hasToJSON(value: unknown): boolean {
    if (value === null || typeof value !== 'object') {
      return false;
    }
    return (
      'toJSON' in value &&
      typeof (value as Record<string, unknown>).toJSON === 'function'
    );
  }

  /**
   * Whether to copy the value with manualClone instead of JSON: when, within
   * maxDepth, it has a toJSON method (F7), a getter that throws, or a loop, or
   * when it shares its parts so much that writing it out in full would pass
   * MAX_EXPANDED_VALUES. manualClone keeps shared parts shared, and
   * scrubObject then marks each repeat `[Circular Reference]`, as it does a
   * loop. Each object is counted once for each depth it's found at, so this
   * doesn't grow with the sharing.
   */
  private needsManualClone(obj: unknown): boolean {
    const { maxDepth } = this.config;
    // By object, then by depth: scrubObject truncates past maxDepth, so the
    // same object counts for less the deeper it's found.
    const sizes = new Map<object, Map<number, number>>();
    const ancestors = new Set<object>();
    const size = (value: unknown, depth: number): number => {
      if (value === null || typeof value !== 'object' || depth > maxDepth) {
        return 1;
      }
      if (ancestors.has(value) || this.hasToJSON(value)) {
        return Infinity;
      }
      const known = sizes.get(value)?.get(depth);
      if (known !== undefined) {
        return known;
      }
      ancestors.add(value);
      let total = 1;
      for (const item of Object.values(value)) {
        total += size(item, depth + 1);
        if (total > MAX_EXPANDED_VALUES) {
          break;
        }
      }
      ancestors.delete(value);
      let byDepth = sizes.get(value);
      if (!byDepth) {
        byDepth = new Map();
        sizes.set(value, byDepth);
      }
      byDepth.set(depth, total);
      return total;
    };
    try {
      return size(obj, 0) > MAX_EXPANDED_VALUES;
    } catch {
      // A getter threw. The manual clone reads each property safely.
      return true;
    }
  }

  /**
   * Manual clone without JSON.stringify (F7: safe for objects with toJSON)
   */
  private manualClone<T>(obj: T): T {
    const seen = new WeakMap();

    const clone = (value: any): any => {
      if (value === null || typeof value !== 'object') {
        return value;
      }

      if (seen.has(value)) {
        return seen.get(value);
      }

      if (Array.isArray(value)) {
        const arr: any[] = [];
        seen.set(value, arr);
        for (let i = 0; i < value.length; i++) {
          if (i in value) {
            arr[i] = clone(read(value, i));
          }
        }
        return arr;
      }

      // A property whose getter throws is left out.
      const obj = this.newObject(); // F2: prevent prototype pollution
      seen.set(value, obj);
      for (const key of ownKeys(value)) {
        const item = read(value, key, UNREADABLE);
        if (item !== UNREADABLE) {
          setOwn(obj, key, clone(item));
        }
      }
      return obj;
    };

    return clone(obj);
  }

  private deepClone<T>(obj: T): T {
    if (this.needsManualClone(obj)) {
      return this.manualClone(obj);
    }

    try {
      // Fast path for JSON-serializable objects
      return JSON.parse(JSON.stringify(obj));
    } catch {
      // Fallback for objects with circular references
      return this.manualClone(obj);
    }
  }
}

/**
 * Where to cut scrubbed text at `end` without splitting a replacement, which
 * would hide that a value was replaced there: before any replacement that
 * crosses `end`.
 */
function outsideReplacement(
  text: string,
  end: number,
  replacement: string
): number {
  let cut = end;
  let start = text.lastIndexOf(replacement, cut - 1);
  while (cut > 0 && start !== -1 && start + replacement.length > cut) {
    cut = start;
    start = cut > 0 ? text.lastIndexOf(replacement, cut - 1) : -1;
  }
  return cut;
}

/** Where to cut text at `end` without splitting a surrogate pair. */
function safeEnd(text: string, end: number): number {
  if (end <= 0 || end >= text.length) {
    return end;
  }
  const code = text.charCodeAt(end - 1);
  return code >= 0xd800 && code <= 0xdbff ? end - 1 : end;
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

/**
 * Set an own property. Assigning `__proto__` on an ordinary object would set
 * its prototype instead, so that key is defined.
 */
function setOwn(obj: Record<string, unknown>, key: string, value: unknown) {
  if (key === '__proto__') {
    Object.defineProperty(obj, key, {
      configurable: true,
      enumerable: true,
      value,
      writable: true,
    });
  } else {
    obj[key] = value;
  }
}

/**
 * How many values a value can have, written out in full, before it's copied
 * with its shared parts kept shared.
 */
const MAX_EXPANDED_VALUES = 100_000;
