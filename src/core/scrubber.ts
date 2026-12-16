import { HOME_PATH_PATTERNS } from './patterns.js';
import { ScrubConfig, ScrubResult } from './types.js';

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
  private config: Required<ScrubConfig>;
  private circularRefs = new WeakSet();
  private pathSet: Set<string>;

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
    };

    // Pre-compute path set for O(1) lookups
    this.pathSet = new Set(this.config.paths);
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
    const scrubbedPaths: string[] = [];
    // Errors are converted before cloning, because cloning drops their
    // non-enumerable message, stack and cause. Without recursive, the text
    // inside a converted Error wouldn't be scrubbed, so Errors stay as in 1.x.
    const errorPaths: string[] = [];
    const input =
      this.config.errors && this.config.recursive
        ? this.convertErrors(obj, errorPaths)
        : obj;
    const cloned = this.deepClone(input);

    // Reset circular refs tracker for each scrub operation
    this.circularRefs = new WeakSet();

    const scrubbed = this.scrubObject(cloned, '', scrubbedPaths, 0);

    // A string scrubbed for a home path may be scrubbed again by a pattern;
    // list its path once. Leave out a path inside a value that scrubObject
    // replaced whole, since it's no longer in the output.
    const allPaths = errorPaths.length
      ? [
          ...new Set([
            ...errorPaths.filter(
              (errorPath) =>
                !scrubbedPaths.some(
                  (replaced) =>
                    errorPath.startsWith(`${replaced}.`) ||
                    errorPath.startsWith(`${replaced}[`)
                )
            ),
            ...scrubbedPaths,
          ]),
        ]
      : scrubbedPaths;

    return {
      data: scrubbed,
      scrubbed: allPaths.length > 0,
      scrubbedPaths: allPaths,
    };
  }

  private scrubObject(
    obj: any,
    path: string,
    paths: string[],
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
      if (this.circularRefs.has(obj)) {
        return '[Circular Reference]';
      }
      this.circularRefs.add(obj);
    }

    // Handle primitives
    if (obj === null || typeof obj !== 'object') {
      return this.scrubValue(obj, path, paths);
    }

    // Handle arrays
    if (Array.isArray(obj)) {
      return obj.map((item, index) => {
        const indexStr = index.toString();
        const arrayPath = path ? `${path}[${index}]` : indexStr;

        // Check if this specific array index path should be scrubbed
        if (this.pathSet.has(indexStr) || this.pathSet.has(arrayPath)) {
          paths.push(arrayPath);
          return this.config.replacement;
        }

        // Recursively scrub array items
        return this.scrubObject(item, arrayPath, paths, depth + 1);
      });
    }

    // Handle objects - create null-prototype object (F2: prevent prototype pollution)
    const result: Record<string, unknown> = Object.create(null);
    for (const [key, value] of Object.entries(obj)) {
      const keyPath = path ? `${path}.${key}` : key;

      // Check if this specific path should be scrubbed
      if (this.pathSet.has(key) || this.pathSet.has(keyPath)) {
        result[key] = this.config.replacement;
        paths.push(keyPath);
        continue;
      }

      // Check if key matches sensitive field pattern
      if (this.isSensitiveField(key)) {
        result[key] = this.config.replacement;
        paths.push(keyPath);
        continue;
      }

      // Recursively scrub value
      result[key] = this.config.recursive
        ? this.scrubObject(value, keyPath, paths, depth + 1)
        : this.scrubValue(value, keyPath, paths);
    }

    return result;
  }

  private scrubValue(value: any, path: string, paths: string[]): any {
    if (typeof value !== 'string') {
      return value;
    }

    const { replacement } = this.config;
    let scrubbed = value;
    let didScrub = false;

    // Check against patterns (SSN, credit cards, etc.)
    for (const pattern of this.config.patterns) {
      pattern.lastIndex = 0; // F1: prevent lastIndex bypass
      // Use function replacement to prevent $& injection (F3). A match that
      // is already the replacement, such as a Cookie value scrubbed earlier,
      // is kept and doesn't count, so text scrubbed twice is reported as
      // scrubbed only the first time.
      scrubbed = scrubbed.replace(pattern, (match) => {
        if (match === replacement) {
          return match;
        }
        didScrub = true;
        return replacement;
      });
    }

    if (didScrub) {
      paths.push(path);
    }

    return scrubbed;
  }

  /**
   * Replace each Error in the value with a plain object that keeps its text
   * (the `errors` option), with the username in home-directory paths
   * scrubbed from every string inside it. Objects with no Error inside are
   * returned as they are, so the rest of the value is cloned as it would be
   * with the option off. Paths scrubbed here are added to `paths`.
   */
  private convertErrors(value: unknown, paths: string[]): unknown {
    return new ErrorConverter(
      {
        maxDepth: this.config.maxDepth,
        maxErrorDepth: this.config.maxErrorDepth,
        replacement: this.config.replacement,
        // scrubObject replaces these whole, so there's nothing to convert.
        // Only the key is checked, not the path, so a value converts the same
        // wherever it appears; scrubObject still applies paths.
        isReplacedKey: (key) =>
          this.pathSet.has(key) || this.isSensitiveField(key),
        isReplacedIndex: (index) => this.pathSet.has(index),
      },
      paths
    ).convert(value);
  }

  /**
   * Check if a field name matches any configured sensitive field patterns
   */
  private isSensitiveField(key: string): boolean {
    return this.config.fields.some((field) => {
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
      const obj: any = Object.create(null); // F2: prevent prototype pollution
      seen.set(value, obj);
      for (const key of ownKeys(value)) {
        const item = read(value, key, UNREADABLE);
        if (item !== UNREADABLE) {
          obj[key] = clone(item);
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
 * How many values a value can have, written out in full, before it's copied
 * with its shared parts kept shared.
 */
const MAX_EXPANDED_VALUES = 100_000;
/** How many items of an Error's `errors` list are kept. */
const MAX_ERRORS = 100;
/** How many Errors one scrub converts; later ones become a marker. */
const MAX_TOTAL_ERRORS = 1000;
/**
 * How many values one scrub converts inside Errors, or copies around them,
 * before later ones become a marker. This bounds the work and the output for
 * a value that shares its parts many times over.
 */
const MAX_ERROR_VALUES = 100_000;
/** What an Error or a value inside one becomes past these limits. */
const TOO_MANY = '[MAX_ERRORS_EXCEEDED]';

/**
 * Whether a value is an Error, including one from another realm (a VM context
 * or worker), where `instanceof Error` is false.
 */
function isError(value: object): boolean {
  if (value instanceof Error) {
    return true;
  }
  try {
    return Object.prototype.toString.call(value) === '[object Error]';
  } catch {
    // A throwing Symbol.toStringTag getter.
    return false;
  }
}

/** What `read` returns, when asked, for a property whose getter throws. */
const UNREADABLE = Symbol('unreadable');

/**
 * Read a property. A getter that throws gives `fallback`, which by default
 * treats the property as missing.
 */
function read(obj: object, key: string | number, fallback?: unknown): unknown {
  try {
    return (obj as Record<string | number, unknown>)[key];
  } catch {
    return fallback;
  }
}

/** An object's own enumerable keys, or none if a Proxy throws listing them. */
function ownKeys(obj: object): string[] {
  try {
    return Object.keys(obj);
  } catch {
    return [];
  }
}

/** A null-prototype object (F2), so a `__proto__` key stays an own key. */
function toObject(
  entries: readonly (readonly [string, unknown])[]
): Record<string, unknown> {
  const result: Record<string, unknown> = Object.create(null);
  for (const [key, value] of entries) {
    result[key] = value;
  }
  return result;
}

interface ErrorConverterOptions {
  maxDepth: number;
  maxErrorDepth: number;
  replacement: string;
  /** Whether scrubObject replaces the value under this key whole. */
  isReplacedKey: (key: string) => boolean;
  /** Whether scrubObject replaces the array item at this index whole. */
  isReplacedIndex: (index: string) => boolean;
}

/** A converted value, kept so the same object elsewhere isn't walked again. */
interface Converted {
  result: unknown;
  /** What converting it took from the value and Error budgets. */
  values: number;
  errors: number;
  /** The paths it scrubbed, relative to where it was. */
  suffixes: string[];
}

/**
 * Converts the Errors in one value for `Scrubber.convertErrors`. Each object is
 * converted once for each depth it's found at, and the same object found again
 * at that depth reuses the result, so a value that shares its parts doesn't
 * multiply the work. Values converted inside Errors, and copied around them,
 * are counted, and past a limit they become a marker.
 */
class ErrorConverter {
  private readonly ancestors = new Set<object>();
  /** By object, then by where it was found (see `memoKey`). */
  private readonly memo = new Map<object, Map<string, Converted>>();
  /** Objects this converter made, which a reused result copies. */
  private readonly created = new WeakSet<object>();
  private valuesLeft = MAX_ERROR_VALUES;
  private errorsLeft = MAX_TOTAL_ERRORS;

  constructor(
    private readonly options: ErrorConverterOptions,
    private readonly paths: string[]
  ) {}

  convert(value: unknown): unknown {
    return this.visit(value, '', 0, 0, false);
  }

  private visit(
    v: unknown,
    path: string,
    depth: number,
    errorDepth: number,
    inError: boolean
  ): unknown {
    const { maxDepth, maxErrorDepth } = this.options;
    // Past maxDepth, scrubObject truncates the value anyway.
    if (depth > maxDepth) {
      return v;
    }
    if (v === null || typeof v !== 'object') {
      if (!inError) {
        return v;
      }
      if (this.valuesLeft <= 0) {
        return TOO_MANY;
      }
      this.valuesLeft--;
      return typeof v === 'string' ? this.scrubText(v, path) : v;
    }
    if (this.ancestors.has(v)) {
      // Outside an Error, the reference is kept, and the clone keeps the loop.
      return inError ? '[Circular Reference]' : v;
    }
    const error = isError(v);
    if (error) {
      // An Error whose properties would be past maxDepth is left as it is,
      // so it clones to its enumerable properties as in 1.x instead of
      // making scrubObject truncate or throw one level further down.
      if (depth >= maxDepth) {
        return v;
      }
      if (errorDepth > maxErrorDepth) {
        return '[MAX_DEPTH_EXCEEDED]';
      }
    }
    if (this.valuesLeft <= 0 || (error && this.errorsLeft <= 0)) {
      // Outside an Error, the rest is cloned as it would be with the option
      // off.
      return inError || error ? TOO_MANY : v;
    }

    // The root has no path to make the scrubbed paths relative to, and is
    // only found once.
    const key = path ? memoKey(depth, errorDepth, inError) : undefined;
    const found = key === undefined ? undefined : this.memo.get(v)?.get(key);
    if (found && this.canReuse(found)) {
      return this.reuse(found, path);
    }

    const valuesLeft = this.valuesLeft;
    const errorsLeft = this.errorsLeft;
    const pathCount = this.paths.length;
    if (inError || error) {
      this.valuesLeft--;
    }
    if (error) {
      this.errorsLeft--;
    }
    let result: unknown;
    this.ancestors.add(v);
    try {
      if (error) {
        result = this.errorToObject(v, path, depth, errorDepth);
      } else if (Array.isArray(v)) {
        result = this.visitArray(v, path, depth, errorDepth, inError);
      } else {
        result = this.visitObject(v, path, depth, errorDepth, inError);
      }
    } finally {
      this.ancestors.delete(v);
    }

    if (key !== undefined) {
      let byKey = this.memo.get(v);
      if (!byKey) {
        byKey = new Map();
        this.memo.set(v, byKey);
      }
      byKey.set(key, {
        result,
        values: valuesLeft - this.valuesLeft,
        errors: errorsLeft - this.errorsLeft,
        suffixes: this.paths
          .slice(pathCount)
          .map((scrubbed) => scrubbed.slice(path.length)),
      });
    }
    return result;
  }

  private visitArray(
    v: unknown[],
    path: string,
    depth: number,
    errorDepth: number,
    inError: boolean
  ): unknown {
    const original = Array.from({ length: v.length }, (_, i) => read(v, i));
    const items = original.map((item, i) => {
      if (
        !worthVisiting(item, inError) ||
        this.options.isReplacedIndex(String(i))
      ) {
        return item;
      }
      const itemPath = path ? `${path}[${i}]` : String(i);
      return this.visit(item, itemPath, depth + 1, errorDepth, inError);
    });
    return items.some((item, i) => item !== original[i])
      ? this.create(items, inError)
      : v;
  }

  private visitObject(
    v: object,
    path: string,
    depth: number,
    errorDepth: number,
    inError: boolean
  ): unknown {
    let changed = false;
    const entries: (readonly [string, unknown])[] = [];
    for (const key of ownKeys(v)) {
      const item = read(v, key, UNREADABLE);
      if (item === UNREADABLE) {
        // Left out here, or by the clone if nothing else changes.
        continue;
      }
      if (!worthVisiting(item, inError)) {
        entries.push([key, item]);
        continue;
      }
      // The field check is only worth its cost where there's text to scrub:
      // an Error, or a value inside one.
      const skip =
        (inError || isError(item as object)) && this.options.isReplacedKey(key);
      const converted = skip
        ? item
        : this.visit(item, join(path, key), depth + 1, errorDepth, inError);
      changed ||= converted !== item;
      entries.push([key, converted]);
    }
    return changed ? this.create(toObject(entries), inError) : v;
  }

  private errorToObject(
    err: object,
    path: string,
    depth: number,
    errorDepth: number
  ): Record<string, unknown> {
    const entries: (readonly [string, unknown])[] = [];
    const seen = new Set<string>();
    const add = (key: string, item: unknown, nextErrorDepth = errorDepth) => {
      entries.push([
        key,
        this.options.isReplacedKey(key)
          ? item
          : this.visit(item, join(path, key), depth + 1, nextErrorDepth, true),
      ]);
      seen.add(key);
    };
    // An errors list: the items are one Error level down.
    const addList = (list: unknown[]) => {
      const items = list.slice(0, MAX_ERRORS);
      if (list.length > MAX_ERRORS) {
        items.push(TOO_MANY);
      }
      // Made here, so a reused result copies it like the rest.
      this.created.add(items);
      add('errors', items, errorDepth + 1);
    };

    for (const key of ['name', 'message', 'stack']) {
      const text = read(err, key);
      if (typeof text === 'string') {
        add(key, text);
      }
    }
    for (const key of ownKeys(err)) {
      if (seen.has(key) || key === 'cause') {
        continue;
      }
      const item = read(err, key);
      if (key === 'errors' && Array.isArray(item)) {
        addList(item);
      } else if (item !== undefined) {
        add(key, item);
      }
    }
    const cause = read(err, 'cause');
    if (cause !== undefined) {
      add('cause', cause, errorDepth + 1);
    }
    // AggregateError.errors isn't enumerable.
    const errors = seen.has('errors') ? undefined : read(err, 'errors');
    if (Array.isArray(errors)) {
      addList(errors);
    }
    // Its values were counted as they were converted.
    return this.create(toObject(entries), true);
  }

  /**
   * Mark an object as made here. Outside an Error, its values weren't counted
   * as they were converted, so they're counted now.
   */
  private create<T extends object>(made: T, inError: boolean): T {
    this.created.add(made);
    if (!inError) {
      this.valuesLeft -= Array.isArray(made)
        ? made.length
        : Object.keys(made).length;
    }
    return made;
  }

  /** Whether reusing a result stays within the limits. */
  private canReuse(found: Converted): boolean {
    return found.values <= this.valuesLeft && found.errors <= this.errorsLeft;
  }

  /**
   * Reuse a result: count it again, report its paths again, and copy what was
   * made for it, so scrubObject doesn't see the same object twice and mark the
   * second one circular.
   */
  private reuse(found: Converted, path: string): unknown {
    this.valuesLeft -= found.values;
    this.errorsLeft -= found.errors;
    for (const suffix of found.suffixes) {
      this.paths.push(path + suffix);
    }
    return this.copy(found.result);
  }

  /** Copy the objects made here, and keep the original ones as they are. */
  private copy(value: unknown): unknown {
    if (
      value === null ||
      typeof value !== 'object' ||
      !this.created.has(value)
    ) {
      return value;
    }
    const copied = Array.isArray(value)
      ? value.map((item) => this.copy(item))
      : toObject(
          Object.keys(value).map((key) => [
            key,
            this.copy((value as Record<string, unknown>)[key]),
          ])
        );
    this.created.add(copied);
    return copied;
  }

  /** Scrub the username from home-directory paths in text from an Error. */
  private scrubText(text: string, path: string): string {
    let scrubbed = text;
    for (const pattern of HOME_PATH_PATTERNS) {
      pattern.lastIndex = 0;
      scrubbed = scrubbed.replace(pattern, () => this.options.replacement);
    }
    if (scrubbed !== text) {
      this.paths.push(path);
    }
    return scrubbed;
  }
}

/** Where an object was found, which decides how it converts. */
function memoKey(depth: number, errorDepth: number, inError: boolean): string {
  return `${depth}:${errorDepth}:${inError ? 1 : 0}`;
}

/** Outside an Error, only an object can hold one. */
function worthVisiting(item: unknown, inError: boolean): boolean {
  return inError || (item !== null && typeof item === 'object');
}

function join(path: string, key: string): string {
  return path ? `${path}.${key}` : key;
}
