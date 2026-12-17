import { ownKeys, read, UNREADABLE } from './safe-read.js';

/** A new, empty object to scrub into (the `plainObjects` option). */
export function newObject(plainObjects: boolean): Record<string, unknown> {
  return plainObjects ? {} : Object.create(null);
}

/**
 * Set an own property. Assigning `__proto__` on an ordinary object would set
 * its prototype instead, so that key is defined.
 */
export function setOwn(
  obj: Record<string, unknown>,
  key: string,
  value: unknown
) {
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

/**
 * Check if a value has a toJSON method (F7: prevent code execution)
 */
function hasToJSON(value: unknown): boolean {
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
function needsManualClone(obj: unknown, maxDepth: number): boolean {
  // By object, then by depth: scrubObject truncates past maxDepth, so the
  // same object counts for less the deeper it's found.
  const sizes = new Map<object, Map<number, number>>();
  const ancestors = new Set<object>();
  const size = (value: unknown, depth: number): number => {
    if (value === null || typeof value !== 'object' || depth > maxDepth) {
      return 1;
    }
    if (ancestors.has(value) || hasToJSON(value)) {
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
function manualClone<T>(obj: T, plainObjects: boolean): T {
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
    const obj = newObject(plainObjects); // F2: prevent prototype pollution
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

export function deepClone<T>(
  obj: T,
  maxDepth: number,
  plainObjects: boolean
): T {
  if (needsManualClone(obj, maxDepth)) {
    return manualClone(obj, plainObjects);
  }

  try {
    // Fast path for JSON-serializable objects
    return JSON.parse(JSON.stringify(obj));
  } catch {
    // Fallback for objects with circular references
    return manualClone(obj, plainObjects);
  }
}
