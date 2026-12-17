import { describe, expect, it } from 'vitest';

import {
  CREDENTIAL_PATTERNS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
  createLocalPathRule,
  type LocalPathRuleOptions,
} from '../patterns.js';
import { Scrubber } from '../scrubber.js';

const paths = (text: string, options?: LocalPathRuleOptions): string =>
  new Scrubber({ patterns: [createLocalPathRule(options)] }).scrubText(text)
    .text;

describe('createLocalPathRule', () => {
  describe('homedir', () => {
    it('replaces it', () => {
      expect(
        paths('open /srv/people/jane/x', { homedir: '/srv/people/jane' })
      ).to.equal('open ~/x');
    });

    it('keeps the path in a file URL under it', () => {
      expect(
        paths('at file:///home/jane/proj/x.js:1:2', { homedir: '/home/jane' })
      ).to.equal('at file://~/proj/x.js:1:2');
    });

    it('replaces a Windows home with either slash, URL-encoded, doubled, and in any case', () => {
      const homedir = String.raw`D:\people\jane doe`;
      expect(
        paths(String.raw`open D:\people\jane doe\_netrc`, { homedir })
      ).to.equal(String.raw`open ~\_netrc`);
      expect(paths('at D:/people/jane doe/a.js:1:2', { homedir })).to.equal(
        'at ~/a.js:1:2'
      );
      expect(
        paths('at file:///D:/people/jane%20doe/a.js:1:2', { homedir })
      ).to.equal('at file:///~/a.js:1:2');
      expect(
        paths(String.raw`{ path: 'D:\\people\\jane doe\\x' }`, { homedir })
      ).to.equal(String.raw`{ path: '~\\x' }`);
      expect(
        paths(String.raw`open d:\PEOPLE\Jane Doe\x`, { homedir })
      ).to.equal(String.raw`open ~\x`);
    });

    it('matches a POSIX home in the same case only, unless asked', () => {
      expect(
        paths('/srv/People/jane/x', { homedir: '/srv/people/jane' })
      ).to.equal('/srv/People/jane/x');
      expect(
        paths('/srv/People/jane/x', {
          homedir: '/srv/people/jane',
          caseInsensitive: true,
        })
      ).to.equal('~/x');
      expect(
        paths(String.raw`d:\work\JANE\x`, {
          homedir: String.raw`D:\work\jane`,
          caseInsensitive: false,
        })
      ).to.equal(String.raw`d:\work\JANE\x`);
    });

    it('matches it literally, not as a pattern', () => {
      expect(
        paths(String.raw`open D:\data\dave (work)\x`, {
          homedir: String.raw`D:\data\dave (work)`,
        })
      ).to.equal(String.raw`open ~\x`);
    });

    it('replaces it only up to a separator', () => {
      expect(
        paths('/srv/people/janet/x /srv/people/jane/x /srv/people/jane', {
          homedir: '/srv/people/jane/',
        })
      ).to.equal('/srv/people/janet/x ~/x ~');
    });

    it('ignores a root home', () => {
      expect(paths('/etc/x', { homedir: '/' })).to.equal('/etc/x');
      expect(paths(String.raw`C:\work\x`, { homedir: 'C:\\' })).to.equal(
        String.raw`C:\work\x`
      );
      expect(paths('/etc/x', { homedir: '' })).to.equal('/etc/x');
    });

    it('replaces a home on a file share', () => {
      expect(
        paths(String.raw`open \\fileserver\home\jane\.netrc`, {
          homedir: String.raw`\\fileserver\home\jane`,
        })
      ).to.equal(String.raw`open ~\.netrc`);
    });
  });

  describe('other homes', () => {
    it('replaces macOS and Linux homes, including in file URLs and before a line number', () => {
      expect(paths('/Users/jane/x and /home/sam/y')).to.equal('~/x and ~/y');
      expect(paths('at file:///Users/jane/a.js:1:2')).to.equal(
        'at file://~/a.js:1:2'
      );
      expect(paths('/home/jane:12:3')).to.equal('~:12:3');
    });

    it('replaces Windows profiles with either slash, in any case, and the legacy location', () => {
      expect(paths(String.raw`at C:\Users\jane\AppData\a.js:1:2`)).to.equal(
        String.raw`at ~\AppData\a.js:1:2`
      );
      expect(paths('at file:///C:/Users/jane/a.js:1:2')).to.equal(
        'at file:///~/a.js:1:2'
      );
      expect(paths(String.raw`c:\USERS\jane\x`)).to.equal(String.raw`~\x`);
      expect(paths(String.raw`C:\Documents and Settings\jane\x`)).to.equal(
        String.raw`~\x`
      );
      expect(paths(String.raw`\\?\C:\Users\jane\x`)).to.equal(
        String.raw`\\?\~\x`
      );
    });

    it('replaces a Windows profile name that contains spaces', () => {
      expect(paths(String.raw`C:\Users\jane doe\AppData\x`)).to.equal(
        String.raw`~\AppData\x`
      );
      expect(paths(String.raw`open 'C:\Users\jane q doe'`)).to.equal(
        "open '~'"
      );
      expect(paths(String.raw`{ path: 'C:\\Users\\jane doe\\x' }`)).to.equal(
        String.raw`{ path: '~\\x' }`
      );
    });

    it('stops a profile name at a space when no separator follows', () => {
      expect(
        paths(String.raw`not found under C:\Users\jane and nothing else`)
      ).to.equal('not found under ~ and nothing else');
    });

    it('replaces Windows profiles seen from WSL, Git Bash and Cygwin, names with spaces included', () => {
      expect(paths('/mnt/c/Users/jane/x')).to.equal('~/x');
      expect(paths('/MNT/C/users/jane/x')).to.equal('~/x');
      expect(paths('/c/Users/jane/x')).to.equal('~/x');
      expect(paths('/cygdrive/d/Users/jane/x')).to.equal('~/x');
      expect(paths('open /mnt/c/Users/Jane Doe/x failed')).to.equal(
        'open ~/x failed'
      );
      expect(paths('open /c/Users/Jane Q Doe/x')).to.equal('open ~/x');
    });

    it('replaces WSL homes seen from Windows', () => {
      expect(paths(String.raw`\\wsl$\Ubuntu\home\jane\x`)).to.equal(
        String.raw`~\x`
      );
      expect(
        paths(String.raw`\\wsl.localhost\Ubuntu-22.04\home\jane\x`)
      ).to.equal(String.raw`~\x`);
    });
  });

  describe('UNC paths', () => {
    it('replaces a whole UNC path, in any of its forms', () => {
      expect(
        paths(String.raw`open \\fileserver.corp\home\jane\.netrc failed`)
      ).to.equal('open <unc> failed');
      expect(paths(String.raw`open \\srv\c$\Users\jane\x`)).to.equal(
        'open <unc>'
      );
      expect(paths(String.raw`\\?\UNC\fileserver\users$\jane\x`)).to.equal(
        '<unc>'
      );
      expect(paths(String.raw`\\fileserver\share`)).to.equal('<unc>');
      expect(paths('open //srv/dfs/home/jane/x')).to.equal('open <unc>');
      expect(paths('at file://srv/share/jane/a.js:1:2')).to.equal(
        'at file:<unc>:1:2'
      );
      expect(paths('at file:////srv/share/jane/a.js:1:2')).to.equal(
        'at file:<unc>:1:2'
      );
      expect(paths('smb://srv/share/jane/x')).to.equal('smb:<unc>');
      expect(paths(String.raw`{path: '\\\\srv\\share\\jane\\x'}`)).to.equal(
        "{path: '<unc>'}"
      );
      expect(
        paths(String.raw`\\srv/share/jane/x and //srv\share\jane`)
      ).to.equal('<unc> and <unc>');
    });

    it('replaces folder and share names with spaces when a separator or quote follows', () => {
      expect(
        paths(String.raw`open \\JANE-PC\share\jane doe\x failed`)
      ).to.equal('open <unc> failed');
      expect(paths(String.raw`open \\srv\My Share\jane\x failed`)).to.equal(
        'open <unc> failed'
      );
      expect(paths(String.raw`open '\\srv\share\jane doe'`)).to.equal(
        "open '<unc>'"
      );
      expect(paths(String.raw`open \\srv\share\x and more text`)).to.equal(
        'open <unc> and more text'
      );
    });

    it('leaves the ~ that a home left alone', () => {
      expect(
        paths('at file:///home/jane/a.js', { homedir: '/home/jane' })
      ).to.equal('at file://~/a.js');
    });
  });

  it('leaves URLs, device paths and paths outside a home alone', () => {
    const text = [
      'https://api.heroku.com/apps/x',
      'file:///opt/heroku/a.js',
      String.raw`\\.\pipe\heroku-ipc`,
      String.raw`\\\\.\\pipe\\heroku-ipc`,
      String.raw`'D:\\work\\repo\\x.js' 'src\\lib\\x.js'`,
      String.raw`D:\work\repo\x.js`,
      String.raw`xC:\Users\jane`,
      '/usr/local/lib/node_modules/heroku/a.js /opt/home/x /var/Users/y /opt/c/Users/jane',
      String.raw`%USERPROFILE%\.netrc`,
    ].join(' ');
    expect(paths(text)).to.equal(text);
  });

  it('uses the replacements it is given', () => {
    expect(
      paths(String.raw`/Users/jane/x \\srv\share\x`, {
        replacement: '<home>',
        uncReplacement: '<share>',
      })
    ).to.equal('<home>/x <share>');
  });

  it('counts its replacements and leaves scrubbed text as it is', () => {
    const scrubber = new Scrubber({
      patterns: [
        ...CREDENTIAL_PATTERNS,
        ...PII_PATTERNS,
        createLocalPathRule({ homedir: '/srv/jane' }),
      ],
    });
    expect(
      scrubber.scrubText(
        'open /srv/jane/x for jane@example.com on //srv/share/x'
      )
    ).to.deep.equal({
      count: 3,
      scrubbed: true,
      text: 'open ~/x for [SCRUBBED] on <unc>',
    });
    expect(scrubber.scrubText('open /Users/[SCRUBBED]/x').text).to.equal(
      'open /Users/[SCRUBBED]/x'
    );
  });

  it('allows for a longer replacement when it places a cut', () => {
    const scrubber = new Scrubber({
      patterns: [createLocalPathRule({ uncReplacement: '#'.repeat(40) })],
    });
    const { text } = scrubber.scrubText('//a/b ' + 'x'.repeat(200), {
      maxLength: 100,
    });
    expect(text.length).to.be.at.most(100 + ' [truncated]'.length);
    expect(text.startsWith('#'.repeat(40) + ' x')).to.be.true;
  });

  it('rejects options of the wrong type', () => {
    expect(() =>
      createLocalPathRule(null as unknown as LocalPathRuleOptions)
    ).to.throw(TypeError);
    expect(() =>
      createLocalPathRule({ homedir: 1 as unknown as string })
    ).to.throw(TypeError);
    expect(() =>
      createLocalPathRule({ replacement: 1 as unknown as string })
    ).to.throw(TypeError);
  });

  it('scans long text without a path in linear time', () => {
    const rule = createLocalPathRule({ homedir: '/home/jane' });
    for (const text of [
      String.raw`\\a\b\c d e f g `.repeat(20000),
      'C:\\Users\\a b c d e f '.repeat(20000),
      '/mnt/c/Users/a b c d '.repeat(20000),
    ]) {
      const start = performance.now();
      new Scrubber({ patterns: [rule] }).scrubText(text);
      expect(performance.now() - start).to.be.below(500);
    }
  });
});

describe('HOME_PATH_PATTERNS', () => {
  const names = (text: string): string =>
    new Scrubber({ patterns: HOME_PATH_PATTERNS }).scrubText(text).text;

  it('replaces only the name, in the paths createLocalPathRule covers', () => {
    const cases: [string, string][] = [
      [
        '/Users/jane/x and /home/sam/y',
        '/Users/[SCRUBBED]/x and /home/[SCRUBBED]/y',
      ],
      [
        'at file:///Users/jane/a.js:1:2',
        'at file:///Users/[SCRUBBED]/a.js:1:2',
      ],
      [
        String.raw`C:\Users\jane doe\AppData\x`,
        String.raw`C:\Users\[SCRUBBED]\AppData\x`,
      ],
      [
        'open /mnt/c/Users/Jane Doe/x failed',
        'open /mnt/c/Users/[SCRUBBED]/x failed',
      ],
      ['/c/Users/jane/x', '/c/Users/[SCRUBBED]/x'],
      ['/cygdrive/d/Users/jane/x', '/cygdrive/d/Users/[SCRUBBED]/x'],
      [
        String.raw`\\wsl$\Ubuntu\home\jane\x`,
        String.raw`\\wsl$\Ubuntu\home\[SCRUBBED]\x`,
      ],
      [
        String.raw`open \\JANE-PC\share\jane doe\x failed`,
        'open [SCRUBBED] failed',
      ],
      ['open //srv/dfs/home/jane/x', 'open [SCRUBBED]'],
      ['ssh jane@/home/jane/x', 'ssh jane@/home/[SCRUBBED]/x'],
    ];
    for (const [text, expected] of cases) {
      expect(names(text), text).to.equal(expected);
    }
  });

  it('changes every path createLocalPathRule changes, and leaves alone what it leaves alone', () => {
    const changed = [
      '/Users/jane/x',
      '/home/jane:12:3',
      String.raw`c:\USERS\jane\x`,
      String.raw`C:\Documents and Settings\jane\x`,
      String.raw`\\?\C:\Users\jane\x`,
      String.raw`{ path: 'C:\\Users\\jane doe\\x' }`,
      '/MNT/C/users/jane/x',
      String.raw`\\wsl.localhost\Ubuntu-22.04\home\jane\x`,
      String.raw`\\?\UNC\fileserver\users$\jane\x`,
      String.raw`open \\srv\My Share\jane\x failed`,
      'at file://srv/share/jane/a.js:1:2',
      'smb://srv/share/jane/x',
    ];
    for (const text of changed) {
      expect(paths(text), text).not.to.equal(text);
      expect(names(text), text).not.to.equal(text);
      expect(names(text), text).not.to.include('jane');
    }
    const kept = [
      'https://api.heroku.com/apps/x https://example.com/home/page',
      'file:///opt/heroku/a.js',
      String.raw`\\.\pipe\heroku-ipc`,
      String.raw`D:\work\repo\x.js`,
      String.raw`xC:\Users\jane`,
      '/usr/local/lib/node_modules/heroku/a.js /opt/home/x /var/Users/y /opt/c/Users/jane',
    ].join(' ');
    expect(paths(kept)).to.equal(kept);
    expect(names(kept)).to.equal(kept);
  });

  it('scans long text without a path in linear time', () => {
    for (const text of [
      String.raw`\\a\b\c d e f g `.repeat(20000),
      'C:\\Users\\a b c d e f '.repeat(20000),
      '/mnt/c/Users/a b c d '.repeat(20000),
      'x/home/ '.repeat(50000),
      '//wsl$/'.repeat(50000),
    ]) {
      const start = performance.now();
      names(text);
      expect(performance.now() - start, text.slice(0, 20)).to.be.below(500);
    }
  });
});
