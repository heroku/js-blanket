import { read } from './safe-read.js';

export type FetchKind = 'Headers' | 'Request' | 'Response' | 'URL';

/** Headers whose values are replaced whatever `fields` says. */
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
]);

/** Which fetch API object a value is, by its `Symbol.toStringTag`. */
export function fetchObjectKind(value: object): FetchKind | undefined {
  let tag: string;
  try {
    tag = Object.prototype.toString.call(value);
  } catch {
    // A throwing Symbol.toStringTag getter.
    return undefined;
  }
  switch (tag) {
    case '[object Headers]':
      return 'Headers';
    case '[object Request]':
      return 'Request';
    case '[object Response]':
      return 'Response';
    case '[object URL]':
      return 'URL';
    default:
      return undefined;
  }
}

/**
 * A Headers object's entries, a repeated name's values joined with `', '` (the
 * global Headers lists each Set-Cookie separately). None if it can't be read.
 */
function headerEntries(headers: object, limit: number): [string, unknown][] {
  const byName = new Map<string, string[]>();
  try {
    const entries = (headers as Iterable<[string, string]>)[Symbol.iterator]();
    let count = 0;
    for (
      let next = entries.next();
      !next.done && count < limit;
      next = entries.next(), count++
    ) {
      const [name, value] = next.value;
      const values = byName.get(name);
      if (values) {
        values.push(value);
      } else {
        byName.set(name, [value]);
      }
    }
  } catch {
    // Keep what was read.
  }
  return [...byName].map(([name, values]) => [name, values.join(', ')]);
}

/**
 * What a Headers, Request or Response is summarized to: a Headers object's
 * entries (at most `limit`), a Request's method and URL, or a Response's
 * status, status text and URL.
 */
export function fetchObjectEntries(
  value: object,
  kind: Exclude<FetchKind, 'URL'>,
  limit: number
): [string, unknown][] {
  if (kind === 'Headers') {
    return headerEntries(value, limit);
  }
  const keys =
    kind === 'Request' ? ['method', 'url'] : ['status', 'statusText', 'url'];
  return keys.map((key) => [key, read(value, key)]);
}
