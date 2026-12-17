/** What `read` returns, when asked, for a property whose getter throws. */
export const UNREADABLE = Symbol('unreadable');

/**
 * Read a property. A getter that throws gives `fallback`, which by default
 * treats the property as missing.
 */
export function read(
  obj: object,
  key: string | number,
  fallback?: unknown
): unknown {
  try {
    return (obj as Record<string | number, unknown>)[key];
  } catch {
    return fallback;
  }
}

/** An object's own enumerable keys, or none if a Proxy throws listing them. */
export function ownKeys(obj: object): string[] {
  try {
    return Object.keys(obj);
  } catch {
    return [];
  }
}
