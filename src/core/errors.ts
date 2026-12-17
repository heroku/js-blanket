import {
  CREDENTIAL_HEADERS,
  type FetchKind,
  fetchObjectEntries,
  fetchObjectKind,
} from './fetch-objects.js';
import { ownKeys, read, UNREADABLE } from './safe-read.js';
import type { PatternResult } from './types.js';

/** A string an Error conversion scrubbed, and how many values it replaced. */
export interface ErrorScrub {
  path: string;
  count: number;
}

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

export interface ErrorConverterOptions {
  /** Whether to convert Errors (the `errors` option). */
  errors: boolean;
  /** Whether to summarize fetch objects (the `fetchObjects` option). */
  fetchObjects: boolean;
  maxDepth: number;
  maxErrorDepth: number;
  /** Scrub the username from home-directory paths in text from an Error. */
  scrubText: (text: string) => PatternResult;
  /** Scrub a fetch object's URL with URL_RULE. */
  scrubUrl: (text: string) => PatternResult;
  /** What a credential header's value becomes (the `replacement` option). */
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
  /** The strings it scrubbed, with paths relative to where it was. */
  suffixes: ErrorScrub[];
}

/**
 * Converts the Errors in one value for `Scrubber.convertErrors`. Each object is
 * converted once for each depth it's found at, and the same object found again
 * at that depth reuses the result, so a value that shares its parts doesn't
 * multiply the work. Values converted inside Errors, and copied around them,
 * are counted, and past a limit they become a marker.
 */
export class ErrorConverter {
  private readonly ancestors = new Set<object>();
  /** By object, then by where it was found (see `memoKey`). */
  private readonly memo = new Map<object, Map<string, Converted>>();
  /** Objects this converter made, which a reused result copies. */
  private readonly created = new WeakSet<object>();
  private valuesLeft = MAX_ERROR_VALUES;
  private errorsLeft = MAX_TOTAL_ERRORS;

  constructor(
    private readonly options: ErrorConverterOptions,
    private readonly paths: ErrorScrub[]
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
    const fetchKind = this.options.fetchObjects
      ? fetchObjectKind(v)
      : undefined;
    if (fetchKind) {
      return this.valuesLeft <= 0
        ? TOO_MANY
        : this.summarize(v, fetchKind, path, depth, errorDepth, inError);
    }
    const error = this.isError(v);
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
        suffixes: this.paths.slice(pathCount).map((scrubbed) => ({
          path: scrubbed.path.slice(path.length),
          count: scrubbed.count,
        })),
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
        (inError || this.isError(item as object)) &&
        this.options.isReplacedKey(key);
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

  private isError(value: object): boolean {
    return this.options.errors && isError(value);
  }

  /**
   * Summarize a fetch object (the `fetchObjects` option). A credential
   * header's value is replaced, and a URL is scrubbed with URL_RULE, whatever
   * `fields` and `patterns` say, so the summary shows no more of them than
   * the `{}` the object copies to without the option. Text inside an Error is
   * scrubbed like the rest of the Error's text.
   */
  private summarize(
    v: object,
    kind: FetchKind,
    path: string,
    depth: number,
    errorDepth: number,
    inError: boolean
  ): unknown {
    if (kind === 'URL') {
      const href = read(v, 'href');
      return typeof href === 'string'
        ? this.visit(
            this.scrubWith(this.options.scrubUrl, href, path),
            path,
            depth,
            errorDepth,
            inError
          )
        : TOO_MANY;
    }
    const entries = fetchObjectEntries(v, kind, MAX_ERROR_VALUES);
    for (const entry of entries) {
      const [name, value] = entry;
      if (typeof value !== 'string') {
        continue;
      }
      const entryPath = join(path, name);
      if (kind === 'Headers' && CREDENTIAL_HEADERS.has(name.toLowerCase())) {
        if (value) {
          entry[1] = this.options.replacement;
          this.paths.push({ path: entryPath, count: 1 });
        }
        continue;
      }
      if (kind !== 'Headers' && name === 'url') {
        entry[1] = this.scrubWith(this.options.scrubUrl, value, entryPath);
      }
      if (inError && !this.options.isReplacedKey(name)) {
        entry[1] = this.visit(entry[1], entryPath, depth + 1, errorDepth, true);
      }
    }
    return this.create(toObject(entries), inError);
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
      this.paths.push({ path: path + suffix.path, count: suffix.count });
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
    return this.scrubWith(this.options.scrubText, text, path);
  }

  /** Scrub text, and record where and how many values were replaced. */
  private scrubWith(
    scrub: (text: string) => PatternResult,
    text: string,
    path: string
  ): string {
    const scrubbed = scrub(text);
    if (scrubbed.count > 0) {
      this.paths.push({ path, count: scrubbed.count });
    }
    return scrubbed.text;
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
