import type { TextRule } from '../types.js';

/** Options for {@link createLocalPathRule}. */
export interface LocalPathRuleOptions {
  /**
   * This user's home directory, such as `os.homedir()`. It is replaced
   * wherever it appears, not only under a standard home location: as given,
   * with forward slashes (a file URL on Windows), URL-encoded
   * (`jane%20doe`) and with doubled backslashes (an inspected object). Only
   * a whole path segment matches, so `/home/jane` leaves `/home/janet`
   * alone. A root home (`/`, `C:\`) is ignored. Leave it out to replace only
   * the paths under standard home locations.
   */
  homedir?: string;
  /**
   * Match `homedir` in any case. Defaults to true when `homedir` is a Windows
   * path (it starts with a drive letter or holds a backslash), as Windows
   * paths are.
   */
  caseInsensitive?: boolean;
  /** What replaces a home directory. Default `'~'`. */
  replacement?: string;
  /** What replaces a UNC path. Default `'<unc>'`. */
  uncReplacement?: string;
}

// A character of a name in a path: anything but a separator, whitespace, a
// quote, a bracket or `:`.
const NAME_CHAR = '[^\\\\/\\s"\'`()<>[\\]{}:]';
const NAME = `${NAME_CHAR}{1,255}`;
// A name that may hold spaces (`C:\Users\jane doe`). A name with spaces is
// only taken when a separator or closing quote follows, so a bare
// `C:\Users\jane and more text` doesn't swallow the rest of the line.
const SPACED_NAME = `(?:${NAME_CHAR}{1,64}(?: ${NAME_CHAR}{1,64}){1,4}(?=[\\\\/"'\`])|${NAME})`;
// A server or share name in a UNC path. Not `~`, which the home step left
// (`file://~/a.js`).
const UNC_CHAR = '[^\\\\/\\s"\'<>|*:]';
const UNC_SERVER = `(?!~[\\\\/])${UNC_CHAR}{1,255}`;
const UNC_SHARE = `(?!~[\\\\/])(?:${UNC_CHAR}{1,64}(?: ${UNC_CHAR}{1,64}){1,4}(?=[\\\\/])|${UNC_CHAR}{1,255})`;
// A separator in a UNC path: either slash, doubled in inspected objects
// (`'\\\\srv\\share'`).
const UNC_SEP = '[\\\\/]{1,2}';
const UNC_REST = `${UNC_SERVER}${UNC_SEP}${UNC_SHARE}(?:${UNC_SEP}${SPACED_NAME})*`;

type PathKind = 'home' | 'unc';

// Paths that hold a user's name, and what kind of replacement each gets.
const LOCAL_PATH_PATTERNS: ReadonlyArray<readonly [RegExp, PathKind]> = [
  // WSL from Windows: \\wsl$\Ubuntu\home\jane or \\wsl.localhost\Ubuntu\home\jane.
  [
    new RegExp(
      `[\\\\/]{2}wsl(?:\\$|\\.localhost)[\\\\/][^\\\\/\\s]{1,255}[\\\\/]home[\\\\/]${NAME}`,
      'gi'
    ),
    'home',
  ],
  // Other UNC paths, \\server\share\... and \\?\UNC\server\share\..., whole:
  // a user's name can sit at any depth (\\srv\c$\Users\jane,
  // \\srv\dfs\home\jane). Backslashes may be doubled and later separators
  // may be forward slashes. Not \\?\C:\ or \\.\pipe, nor the rest of one
  // (`\\pipe\\x` in `\\\\.\\pipe\\x`), nor a path with doubled backslashes
  // (`C:\\Users`, `src\\lib`).
  [
    new RegExp(
      `(?<![\\w.?:\\\\])(?:\\\\\\\\){1,2}(?:\\?${UNC_SEP}UNC${UNC_SEP})?(?![?.]\\\\)${UNC_REST}`,
      'gi'
    ),
    'unc',
  ],
  // The same starting with forward slashes (//srv/share/...,
  // file://srv/share/..., file:////srv/share/..., smb://srv/share/...). Not
  // after another `:` or word character, so URLs (https://host/path) are left
  // alone, and not `///`, the start of a local file URL.
  [
    new RegExp(
      `(?:(?<=\\bfile:)(?:\\/\\/)?|(?<=\\bsmb:)|(?<![\\w:/]))\\/\\/${UNC_REST}`,
      'gi'
    ),
    'unc',
  ],
  // Windows profiles, with either slash (stack traces use
  // file:///C:/Users/...), including the legacy location and \\?\C:\Users.
  // Before the POSIX pattern, so `C:/Users/jane` is not matched as
  // `/Users/jane`. Separators may be doubled, as in inspected objects.
  [
    new RegExp(
      `\\b[A-Za-z]:(?:\\\\{1,2}|/)(?:Users|Documents and Settings)(?:\\\\{1,2}|/)${SPACED_NAME}`,
      'gi'
    ),
    'home',
  ],
  // A Windows profile from WSL (/mnt/c/Users), Git Bash (/c/Users) or
  // Cygwin (/cygdrive/c/Users).
  [
    new RegExp(
      `(?<![\\w.-])(?:\\/mnt|\\/cygdrive)?\\/[A-Za-z]\\/(?:Users|Documents and Settings)\\/${SPACED_NAME}`,
      'gi'
    ),
    'home',
  ],
  // macOS and Linux homes.
  [new RegExp(`(?<![\\w.-])\\/(?:Users|home)\\/${NAME}`, 'g'), 'home'],
];

function escapeRegExp(text: string): string {
  return text.replace(/[$()*+.?[\\\]^{|}]/g, '\\$&');
}

/**
 * The ways a home directory appears in text, longest first: as it is, with
 * forward slashes, URL-encoded, and with doubled backslashes.
 */
function homeForms(homedir: string): string[] {
  const home = homedir.trim().replace(/[\\/]+$/, '');
  // A root home (`/`, `C:\`) would match every absolute path.
  if (home.length <= 1 || /^[A-Za-z]:$/.test(home)) {
    return [];
  }
  const forward = home.replace(/\\/g, '/');
  let encoded = forward;
  try {
    encoded = encodeURI(forward);
  } catch {
    // A lone surrogate can't be encoded; the other forms still match.
  }
  const forms = new Set([home, forward, encoded, home.replace(/\\/g, '\\\\')]);
  return [...forms].sort((a, b) => b.length - a.length);
}

/**
 * A text rule for local paths, for `patterns`. Stack frames and file errors
 * (`ENOENT`, `EACCES`) carry absolute paths, which usually hold the user's
 * name. In order, it replaces:
 *
 * 1. `homedir`, if given, in any of its forms, with `replacement` (`~`).
 * 2. Paths under a standard home location, with `replacement`, so other
 *    users' homes go too: `/Users/<name>` and `/home/<name>`, Windows
 *    profiles (`C:\Users\<name>`, `C:\Documents and Settings\<name>`, with
 *    either slash, doubled backslashes, or in a `file:///` or `\\?\` path),
 *    WSL (`/mnt/c/Users/<name>`, `\\wsl$\Ubuntu\home\<name>`), Git Bash
 *    (`/c/Users/<name>`) and Cygwin (`/cygdrive/c/Users/<name>`).
 * 3. UNC paths, `\\server\share\...`, `//server/share/...`,
 *    `file://server/share/...` and `smb://server/share/...`, whole, with
 *    `uncReplacement` (`<unc>`): a user's name can sit at any depth.
 *
 * The user's name is replaced along with the home location, so
 * `/Users/jane/proj/index.js:1:2` becomes `~/proj/index.js:1:2`. A name with
 * spaces is replaced up to the next separator or closing quote; with neither
 * after it, only its first word is. URLs (`https://example.com/home/page`),
 * device paths (`\\.\pipe\x`) and paths outside a home (`/opt/home/x`) are
 * left alone.
 *
 * The replacements are counted, and `scrubText` allows for them when it
 * places a cut, like the Scrubber's own. Put the rule after
 * CREDENTIAL_PATTERNS and PII_PATTERNS, so a token or an email address is
 * replaced whole before a name inside it is.
 *
 * @example
 * ```typescript
 * import os from 'node:os';
 *
 * const scrubber = new Scrubber({
 *   patterns: [
 *     ...CREDENTIAL_PATTERNS,
 *     createLocalPathRule({ homedir: os.homedir() }),
 *   ],
 * });
 * scrubber.scrubText('ENOENT: open /Users/jane/.netrc').text;
 * // 'ENOENT: open ~/.netrc'
 * ```
 */
export function createLocalPathRule(
  options: LocalPathRuleOptions = {}
): TextRule {
  if (typeof options !== 'object' || options === null) {
    throw new TypeError('createLocalPathRule options must be an object');
  }
  const { homedir } = options;
  const replacement = options.replacement ?? '~';
  const uncReplacement = options.uncReplacement ?? '<unc>';
  if (homedir !== undefined && typeof homedir !== 'string') {
    throw new TypeError('homedir must be a string');
  }
  if (typeof replacement !== 'string' || typeof uncReplacement !== 'string') {
    throw new TypeError('replacement and uncReplacement must be strings');
  }
  const caseInsensitive =
    options.caseInsensitive ??
    (homedir !== undefined && /^[A-Za-z]:|\\/.test(homedir));
  // Only up to a separator or the end of the name, so a home of /home/jane
  // doesn't turn /home/janet into ~t.
  const homes = homeForms(homedir ?? '').map(
    (form) =>
      new RegExp(
        `${escapeRegExp(form)}(?!${NAME_CHAR})`,
        caseInsensitive ? 'gi' : 'g'
      )
  );
  const replacements: Record<PathKind, string> = {
    home: replacement,
    unc: uncReplacement,
  };

  return Object.freeze({
    name: 'local-paths',
    apply(
      text: string,
      _replace: (secret: string) => string,
      replaceWith: (secret: string, replacement: string) => string
    ): string {
      let result = text;
      for (const home of homes) {
        result = result.replace(home, (match) =>
          replaceWith(match, replacement)
        );
      }
      for (const [pattern, kind] of LOCAL_PATH_PATTERNS) {
        result = result.replace(pattern, (match) =>
          replaceWith(match, replacements[kind])
        );
      }
      return result;
    },
  });
}
