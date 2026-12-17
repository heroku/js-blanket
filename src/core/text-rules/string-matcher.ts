/**
 * How a case-insensitive RegExp compares a character (the spec's
 * Canonicalize, without the `u` flag), so strings compared by it match
 * as one case-insensitive RegExp of them would.
 */
function canonicalize(ch: string): string {
  const upper = ch.toUpperCase();
  if (upper.length !== 1) {
    return ch;
  }
  return ch.charCodeAt(0) >= 128 && upper.charCodeAt(0) < 128 ? ch : upper;
}

/**
 * A character escaped to stand for itself in a RegExp character class, where
 * `-` between two others would make a range and `^` first would negate it.
 */
function escapeClassChar(ch: string): string {
  return /[\\\]^-]/.test(ch) ? `\\${ch}` : ch;
}

/** The most strings compared one by one at a position (see below). */
const GROUP_SIZE = 16;

/**
 * Strings that share the characters before `depth`: whether one ends there,
 * and the rest either compared one by one (`rest`, longest first), or all
 * sharing the next characters (`shared`, then the group after them), or split
 * by the next character (`next`).
 */
interface Group {
  ends: boolean;
  rest?: string[];
  shared?: { text: string; then: Group };
  next?: Map<string, Group>;
}

/** Finds strings in text (see createMatcher). */
export interface Matcher {
  /** The first string in `text`, as written there. */
  find(text: string): string | undefined;
  /** `text` with each string replaced by what `replace` returns for it. */
  replaceAll(text: string, replace: (secret: string) => string): string;
}

/**
 * Find `strings` in text, leftmost first and, at one position, longest
 * first, as one alternation of them all would. That RegExp could be too
 * large to compile, and V8 before version 13 (Node 20 and 22) takes seconds
 * to compile one of a few hundred strings that start the same, such as
 * `postgres://` URLs, when it runs a second time. So no RegExp holds them:
 * they're split by character, one after another, until at most GROUP_SIZE
 * share a start, and those few are compared one by one.
 */
export function createMatcher(
  strings: Iterable<string>,
  caseInsensitive: boolean
): Matcher {
  const key = caseInsensitive ? canonicalize : (ch: string): string => ch;
  // With caseInsensitive, the strings are compared as `key` writes them.
  const all = [
    ...new Set(
      caseInsensitive
        ? Array.from(strings, (string) => {
            let keyed = '';
            for (let i = 0; i < string.length; i++) {
              keyed += canonicalize(string.charAt(i));
            }
            return keyed;
          })
        : strings
    ),
  ];
  const startsWith = caseInsensitive
    ? (text: string, at: number, string: string, from: number): boolean => {
        if (at + string.length > text.length) {
          return false;
        }
        for (let i = from; i < string.length; i++) {
          if (canonicalize(text.charAt(at + i)) !== string.charAt(i)) {
            return false;
          }
        }
        return true;
      }
    : (text: string, at: number, string: string): boolean =>
        text.startsWith(string, at);

  const root: Group = { ends: false };
  // Built with a list rather than by recursion: strings can share thousands
  // of characters.
  const pending: [Group, string[], number][] = [[root, all, 0]];
  for (let item = pending.pop(); item; item = pending.pop()) {
    const [group, members, depth] = item;
    const longer = members.filter((string) => string.length > depth);
    group.ends = longer.length < members.length;
    if (longer.length <= GROUP_SIZE) {
      if (longer.length > 0) {
        group.rest = longer.sort((a, b) => b.length - a.length);
      }
      continue;
    }
    const first = longer[0] ?? '';
    let common = 0;
    while (
      depth + common < first.length &&
      longer.every(
        (string) =>
          string.charAt(depth + common) === first.charAt(depth + common)
      )
    ) {
      common++;
    }
    if (common > 0) {
      const then: Group = { ends: false };
      group.shared = { text: first.slice(depth, depth + common), then };
      pending.push([then, longer, depth + common]);
      continue;
    }
    const byChar = new Map<string, string[]>();
    for (const string of longer) {
      const ch = string.charAt(depth);
      const same = byChar.get(ch);
      if (same) {
        same.push(string);
      } else {
        byChar.set(ch, [string]);
      }
    }
    group.next = new Map();
    for (const [ch, same] of byChar) {
      const child: Group = { ends: false };
      group.next.set(ch, child);
      pending.push([child, same, depth + 1]);
    }
  }

  /** The length of the longest string at `at` in `text`, or 0. */
  const matchAt = (text: string, at: number): number => {
    let found = 0;
    let depth = 0;
    let group: Group | undefined = root;
    while (group) {
      if (group.ends) {
        found = depth;
      }
      if (group.rest) {
        // Each string here is longer than any that ends above.
        for (const string of group.rest) {
          if (startsWith(text, at, string, depth)) {
            return string.length;
          }
        }
        return found;
      }
      if (group.shared) {
        if (!startsWith(text, at + depth, group.shared.text, 0)) {
          return found;
        }
        depth += group.shared.text.length;
        group = group.shared.then;
      } else {
        group = group.next?.get(key(text.charAt(at + depth)));
        depth++;
      }
    }
    return found;
  };

  const firsts = new Set(all.map((string) => string.charAt(0)));
  const starts = new RegExp(
    `[${[...firsts].map(escapeClassChar).join('')}]`,
    caseInsensitive ? 'gi' : 'g'
  );

  /** The next string at or after `from`: where it starts and its length. */
  const next = (
    text: string,
    from: number
  ): readonly [at: number, length: number] | undefined => {
    starts.lastIndex = from;
    for (let at = starts.exec(text); at; at = starts.exec(text)) {
      const length = matchAt(text, at.index);
      if (length > 0) {
        return [at.index, length];
      }
      starts.lastIndex = at.index + 1;
    }
    return undefined;
  };

  return {
    find(text) {
      const found = next(text, 0);
      return found && text.slice(found[0], found[0] + found[1]);
    },
    replaceAll(text, replace) {
      let out = '';
      let copied = 0;
      for (let found = next(text, 0); found; found = next(text, copied)) {
        const [at, length] = found;
        out += text.slice(copied, at) + replace(text.slice(at, at + length));
        copied = at + length;
      }
      return copied === 0 ? text : out + text.slice(copied);
    },
  };
}
