// The opt-in options added for the packages that use js-blanket: count,
// plainObjects, function field matchers, text rules and scrubText.

import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import { CREDENTIAL_PATTERNS, PII_PATTERNS, URL_RULE } from './patterns.js';
import { HEROKU_FIELDS } from './presets.js';
import { SCRUB_MARGIN } from './scrub-text.js';
import { Scrubber } from './scrubber.js';
import { isSensitiveName } from './sensitive-names.js';
import type { TextRule } from './types.js';

const hrkuToken = ['HRKU', 'AAbbCC11-dd22_EE33ffGG44hh55II66jj77KK88'].join(
  '-'
);
const ghToken = ['ghp', 'A'.repeat(36)].join('_');

describe('count', () => {
  it('is reported with no option', () => {
    const result = new Scrubber({ fields: ['password'] }).scrub({
      password: 'x',
    });
    expect(result.count).toBe(1);
  });

  it('counts field, path and pattern replacements', () => {
    const scrubber = new Scrubber({
      fields: ['password'],
      paths: ['user.email', 'items[0]'],
      patterns: CREDENTIAL_PATTERNS,
    });
    const result = scrubber.scrub({
      password: 'x',
      user: { email: 'a@b.co' },
      items: ['first', 'second'],
      message: `Bearer ${hrkuToken} and ${ghToken}`,
    });
    expect(result.count).toBe(5);
    expect(result.scrubbedPaths).toEqual([
      'password',
      'user.email',
      'items[0]',
      'message',
    ]);
  });

  it('counts home paths in Errors, and not inside a replaced value', () => {
    const err = new Error('failed in /Users/jane/a and /home/jane/b');
    err.stack = 'Error: failed';
    const scrubber = new Scrubber({
      errors: true,
      paths: ['b.err'],
    });
    const result = scrubber.scrub({ a: { err }, b: { err } });
    expect(result.count).toBe(3); // two in a.err.message, and b.err
    expect(result.scrubbedPaths).toEqual(['a.err.message', 'b.err']);
  });

  it('counts a string in an Error once when a path replaces it whole', () => {
    const e = Object.assign(new Error('m'), { extra: '/Users/bob/x' });
    e.stack = 'Error: m';
    const result = new Scrubber({
      errors: true,
      paths: ['e.extra'],
    }).scrub({ e });
    expect(result.data.e.extra).toBe('[SCRUBBED]');
    expect(result.count).toBe(1);
    expect(result.scrubbedPaths).toEqual(['e.extra']);
  });

  it('counts a shared Error each time it appears', () => {
    const err = new Error('in /Users/jane/a');
    err.stack = 'Error';
    const result = new Scrubber({ errors: true }).scrub({
      a: err,
      b: err,
    });
    expect(result.count).toBe(2);
  });

  it('does not count text that was already scrubbed', () => {
    const scrubber = new Scrubber({
      patterns: CREDENTIAL_PATTERNS,
    });
    const once = scrubber.scrub('Cookie: sid=abc; csrf=def');
    expect(once.data).toBe('Cookie: [SCRUBBED]');
    expect(once.count).toBe(1);
    for (const text of [
      once.data,
      'Cookie: sid=[SCRUBBED]; csrf=[SCRUBBED]',
      'cookie=sid=[SCRUBBED]; csrf=[SCRUBBED]',
    ]) {
      const twice = scrubber.scrub(text);
      expect(twice.data).toBe(text);
      expect(twice.count).toBe(0);
      expect(twice.scrubbed).toBe(false);
    }
  });

  it('still replaces a value that holds a secret after scrubbed text', () => {
    const scrubber = new Scrubber({
      patterns: CREDENTIAL_PATTERNS,
    });
    const result = scrubber.scrub('Cookie: [SCRUBBED]; sid=s3cr3tvalue');
    expect(result.data).toBe('Cookie: [SCRUBBED]');
    expect(result.count).toBe(1);
  });

  it('treats a custom replacement as scrubbed text', () => {
    const scrubber = new Scrubber({
      patterns: CREDENTIAL_PATTERNS,
      replacement: '***',
    });
    expect(scrubber.scrub('Cookie: sid=***; csrf=***').count).toBe(0);
    expect(scrubber.scrub('Cookie: sid=***; csrf=x').count).toBe(1);
  });
});

describe('plainObjects', () => {
  const input = () => {
    const value: Record<string, unknown> = {
      user: { name: 'jane', password: 'x' },
      list: [{ token: 'y' }],
    };
    Object.defineProperty(value, '__proto__', {
      enumerable: true,
      value: { polluted: true },
    });
    return value;
  };

  it('builds the output from ordinary objects', () => {
    const { data } = new Scrubber({
      fields: HEROKU_FIELDS,
      plainObjects: true,
    }).scrub(input());
    expect(Object.getPrototypeOf(data)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(data.user)).toBe(Object.prototype);
    expect(Object.getPrototypeOf((data.list as object[])[0])).toBe(
      Object.prototype
    );
    expect(inspect(data)).not.toContain('null prototype');
    expect(data.user).toEqual({ name: 'jane', password: '[SCRUBBED]' });
  });

  it('keeps __proto__ as an own key', () => {
    const { data } = new Scrubber({ plainObjects: true }).scrub(input());
    expect(Object.getPrototypeOf(data)).toBe(Object.prototype);
    expect(Object.keys(data)).toContain('__proto__');
    expect((data as { polluted?: boolean }).polluted).toBeUndefined();
  });

  it('applies to values copied by hand: loops and toJSON', () => {
    const loop: Record<string, unknown> = { a: { b: 1 } };
    loop.self = loop;
    const withToJSON = { inner: { x: 1 }, toJSON: () => 'json' };
    for (const value of [loop, withToJSON]) {
      for (const recursive of [true, false]) {
        const { data } = new Scrubber({ plainObjects: true, recursive }).scrub(
          value
        );
        const inner =
          (data as Record<string, unknown>).a ??
          (data as Record<string, unknown>).inner;
        expect(Object.getPrototypeOf(data)).toBe(Object.prototype);
        expect(Object.getPrototypeOf(inner)).toBe(Object.prototype);
      }
    }
  });

  it('applies to converted Errors', () => {
    const { data } = new Scrubber({ plainObjects: true, errors: true }).scrub({
      err: new Error('x', { cause: new Error('y') }),
    });
    const err = data.err as unknown as Record<string, unknown>;
    expect(Object.getPrototypeOf(err)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(err.cause)).toBe(Object.prototype);
  });

  it('is off by default', () => {
    const { data } = new Scrubber({}).scrub({ a: { b: 1 } });
    expect(Object.getPrototypeOf(data)).toBeNull();
    expect(Object.getPrototypeOf(data.a)).toBeNull();
  });
});

describe('function field matchers', () => {
  it('scrubs a key the function accepts', () => {
    const seen: string[] = [];
    const scrubber = new Scrubber({
      fields: [
        'password',
        (key) => {
          seen.push(key);
          return key.endsWith('_pin');
        },
      ],
    });
    const { data } = scrubber.scrub({
      atm_pin: '1234',
      pin_count: 2,
      password: 'x',
    });
    expect(data).toEqual({
      atm_pin: '[SCRUBBED]',
      pin_count: 2,
      password: '[SCRUBBED]',
    });
    expect(seen).toEqual(['atm_pin', 'pin_count']);
  });

  it('calls the function for each key every time, even when a key repeats', () => {
    const seen: string[] = [];
    const scrubber = new Scrubber({
      fields: [
        (key) => {
          seen.push(key);
          return key === 'atm_pin';
        },
      ],
    });
    scrubber.scrub({ atm_pin: '1', note: 'a' });
    scrubber.scrub([{ atm_pin: '2' }, { atm_pin: '3' }]);
    expect(seen).toEqual(['atm_pin', 'note', 'atm_pin', 'atm_pin']);
  });

  it('applies to the keys of Errors with errors on', () => {
    const err = Object.assign(new Error('x'), { atm_pin: '1234' });
    const { data } = new Scrubber({
      errors: true,
      fields: [(key) => key === 'atm_pin'],
    }).scrub(err);
    expect((data as unknown as Record<string, unknown>).atm_pin).toBe(
      '[SCRUBBED]'
    );
  });
});

describe('text rules', () => {
  const pin: TextRule = {
    name: 'pin',
    apply: (text, replace) => text.replace(/(?<=\bPIN )\d{4,8}\b/g, replace),
  };

  it('run in order with RegExps, each on the output of the last', () => {
    const order: string[] = [];
    const first: TextRule = {
      apply: (text) => {
        order.push(`first:${text}`);
        return text;
      },
    };
    const scrubber = new Scrubber({
      patterns: [/secret/g, first, pin],
    });
    const result = scrubber.scrub({ note: 'secret PIN 1234' });
    expect(result.data.note).toBe('[SCRUBBED] PIN [SCRUBBED]');
    expect(result.count).toBe(2);
    expect(result.scrubbedPaths).toEqual(['note']);
    expect(order).toEqual(['first:[SCRUBBED] PIN 1234']);
  });

  it('leave scrubbed text as it is, uncounted', () => {
    const always: TextRule = {
      apply: (text, replace) => replace(text),
    };
    const scrubber = new Scrubber({ patterns: [always] });
    expect(scrubber.scrubText('[SCRUBBED]')).toEqual({
      text: '[SCRUBBED]',
      scrubbed: false,
      count: 0,
    });
    expect(scrubber.scrubText('x').count).toBe(1);
  });

  it('a RegExp from another realm is used as a RegExp', async () => {
    const { runInNewContext } = await import('node:vm');
    const foreign = runInNewContext('/secret/g') as RegExp;
    expect(foreign instanceof RegExp).toBe(false);
    const scrubber = new Scrubber({ patterns: [foreign] });
    expect(scrubber.scrubText('a secret').text).toBe('a [SCRUBBED]');
  });

  it('throw a TypeError naming a rule that returns something other than a string', () => {
    const bad = { name: 'bad', apply: () => 42 } as unknown as TextRule;
    expect(() => new Scrubber({ patterns: [bad] }).scrubText('abc')).toThrow(
      new TypeError('TextRule bad returned number, not a string')
    );
    const unnamed = { apply: () => undefined } as unknown as TextRule;
    expect(() =>
      new Scrubber({ patterns: [unnamed] }).scrubText('abc')
    ).toThrow(
      new TypeError('TextRule (unnamed) returned undefined, not a string')
    );
  });
});

describe('scrubText', () => {
  const scrubber = new Scrubber({
    patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
  });

  it('scrubs text with the patterns, and reports a count', () => {
    expect(
      scrubber.scrubText(`GET /x?token=abc123 for a@b.co: Bearer ${hrkuToken}`)
    ).toEqual({
      text: 'GET /x?token=[SCRUBBED] for [SCRUBBED]: Bearer [SCRUBBED]',
      scrubbed: true,
      count: 3,
    });
    expect(scrubber.scrubText('nothing here')).toEqual({
      text: 'nothing here',
      scrubbed: false,
      count: 0,
    });
  });

  it('ignores fields and paths', () => {
    const fieldsOnly = new Scrubber({ fields: ['password'], paths: ['x'] });
    expect(fieldsOnly.scrubText('password').text).toBe('password');
  });

  it('rejects a non-string, and a bad maxLength', () => {
    expect(() => scrubber.scrubText(1 as unknown as string)).toThrow(TypeError);
    for (const maxLength of [-1, 1.5, NaN]) {
      expect(() => scrubber.scrubText('x', { maxLength })).toThrow(RangeError);
    }
  });

  it('leaves text within maxLength whole', () => {
    expect(scrubber.scrubText('short', { maxLength: 5 }).text).toBe('short');
  });

  it('cuts text past maxLength, with the marker', () => {
    const text = 'a'.repeat(100);
    expect(scrubber.scrubText(text, { maxLength: 10 }).text).toBe(
      `${'a'.repeat(10)} [truncated]`
    );
    expect(
      scrubber.scrubText(text, { maxLength: 10, truncatedMarker: '…' }).text
    ).toBe(`${'a'.repeat(10)}…`);
    expect(scrubber.scrubText(text, { maxLength: 0 }).text).toBe(
      ' [truncated]'
    );
  });

  it('takes a function for the marker, given how much was left out', () => {
    const marker = (omitted: number): string => ` [${omitted} more]`;
    expect(
      scrubber.scrubText('a'.repeat(100), {
        maxLength: 10,
        truncatedMarker: marker,
      }).text
    ).toBe(`${'a'.repeat(10)} [90 more]`);
    // Text past the scanned window is cut too.
    const long = 'b'.repeat(100_000);
    expect(
      scrubber.scrubText(long, { maxLength: 10, truncatedMarker: marker }).text
    ).toBe(`${'b'.repeat(10)} [99990 more]`);
    expect(
      scrubber.scrubText('short', { maxLength: 10, truncatedMarker: marker })
        .text
    ).toBe('short');
  });

  it('keeps the output within maxLength when scrubbing makes text longer', () => {
    // `sig=x` becomes `sig=[SCRUBBED]`.
    const result = scrubber.scrubText('?sig=x', { maxLength: 6 });
    expect(result).toEqual({
      text: '?sig= [truncated]',
      scrubbed: true,
      count: 1,
    });
    // Cut before the replacement, there's no partial value either.
    expect(scrubber.scrubText('?sig=x', { maxLength: 4 })).toEqual({
      text: '?sig [truncated]',
      scrubbed: true,
      count: 1,
    });
  });

  it('keeps a little less than maxLength rather than scan twice', () => {
    // The token shrinks the text by 24 characters and each `a` grows it by 9,
    // so 24 characters fewer than maxLength are kept, from one scan.
    let scanned = 0;
    const counter: TextRule = {
      name: 'counter',
      apply: (text) => {
        scanned += text.length;
        return text;
      },
    };
    const mixed = new Scrubber({
      patterns: [counter, /tok_[A-Z]{30}/g, /a/g],
    });
    const token = `tok_${'Q'.repeat(30)}`;
    const text = `${token}${'a'.repeat(10)}${'b'.repeat(4 * SCRUB_MARGIN)}`;
    const { text: out } = mixed.scrubText(text, { maxLength: 1000 });
    expect(out).toBe(
      `${'[SCRUBBED]'.repeat(11)}${'b'.repeat(1000 - 24 - 110)} [truncated]`
    );
    expect(scanned).toBe(1000 + SCRUB_MARGIN);
  });

  it('scans a longer window when more than an eighth of maxLength would be lost', () => {
    // Nine tokens shrink the text by 216 characters, more than 1000 / 8.
    let scanned = 0;
    const counted = new Scrubber({
      patterns: [
        {
          name: 'counter',
          apply: (text) => {
            scanned += text.length;
            return text;
          },
        },
        /tok_[A-Z]{30}/g,
      ],
    });
    const token = `tok_${'Q'.repeat(30)}`;
    const text = `${token.repeat(9)}${'b'.repeat(4 * SCRUB_MARGIN)}`;
    const { text: out } = counted.scrubText(text, { maxLength: 1000 });
    expect(out).toBe(
      `${'[SCRUBBED]'.repeat(9)}${'b'.repeat(1000 - 90)} [truncated]`
    );
    expect(scanned).toBe(3 * (1000 + SCRUB_MARGIN));
  });

  it('does not cut its own output again', () => {
    const marker = ' [truncated]';
    const inputs = [
      // Cut before a replacement, so shorter than maxLength.
      `${'a@b.co '.repeat(20)}${'z'.repeat(4 * SCRUB_MARGIN)}`,
      // Cut before a surrogate pair.
      `${'a'.repeat(99)}😀${'b'.repeat(100)}`,
      // Cut after a token shortened the text.
      `${'a'.repeat(50)} ${ghToken} ${'b'.repeat(4 * SCRUB_MARGIN)}`,
    ];
    const pii = new Scrubber({
      patterns: [...CREDENTIAL_PATTERNS, ...PII_PATTERNS],
    });
    for (const input of inputs) {
      const once = pii.scrubText(input, { maxLength: 100 });
      expect(once.text.endsWith(marker)).toBe(true);
      const twice = pii.scrubText(once.text, { maxLength: 100 });
      expect(twice.text).toBe(once.text);
      expect(twice.count).toBe(0);
    }
  });

  it('scrubs text that already ends in the marker', () => {
    const { text, count } = scrubber.scrubText(`token ${ghToken} [truncated]`, {
      maxLength: 60,
    });
    expect(text).toBe('token [SCRUBBED] [truncated]');
    expect(count).toBe(1);
  });

  it('scans a long text with a few credentials once', () => {
    let scanned = 0;
    const counted = new Scrubber({
      patterns: [
        {
          name: 'counter',
          apply: (text) => {
            scanned += text.length;
            return text;
          },
        },
        ...CREDENTIAL_PATTERNS,
      ],
    });
    const text = `${ghToken} ${'y'.repeat(10 * SCRUB_MARGIN)}`;
    const { text: out, count } = counted.scrubText(text, {
      maxLength: 2 * SCRUB_MARGIN,
    });
    expect(count).toBe(1);
    expect(out).not.toContain('ghp_');
    expect(scanned).toBe(3 * SCRUB_MARGIN);
  });

  it('cuts before a replacement that crosses the cut', () => {
    // The replacement takes characters 96 to 105, so these cuts land inside
    // it.
    const text = `${'a'.repeat(95)} ${ghToken} ${'b'.repeat(4 * SCRUB_MARGIN)}`;
    for (const maxLength of [97, 100, 105]) {
      const { text: out, count } = scrubber.scrubText(text, { maxLength });
      expect(out).toBe(`${'a'.repeat(95)}  [truncated]`);
      expect(count).toBe(1);
    }
    // All of the text was scanned.
    const short = `${'a'.repeat(95)} ${ghToken} tail`;
    expect(scrubber.scrubText(short, { maxLength: 100 }).text).toBe(
      `${'a'.repeat(95)}  [truncated]`
    );
    // A cut right after the replacement keeps it.
    expect(scrubber.scrubText(short, { maxLength: 106 }).text).toBe(
      `${'a'.repeat(95)} [SCRUBBED] [truncated]`
    );
  });

  it('replaces a JWT that crosses the cut', () => {
    const segment = (json: object): string =>
      Buffer.from(JSON.stringify(json)).toString('base64url');
    const jwt = [
      segment({ alg: 'HS256', typ: 'JWT' }),
      segment({ sub: 'u'.repeat(150), iat: 1_700_000_000, scope: 'global' }),
      'S'.repeat(86),
    ].join('.');
    expect(jwt.length).toBeGreaterThan(300);
    for (const offset of [1, 100, jwt.length - 1]) {
      const text = `${'x'.repeat(SCRUB_MARGIN - offset)} ${jwt} ${'y'.repeat(3 * SCRUB_MARGIN)}`;
      const result = scrubber.scrubText(text, { maxLength: SCRUB_MARGIN });
      expect(result.text).not.toContain('eyJ');
      expect(result.text).not.toContain('SSSS');
      expect(result.count).toBe(1);
    }
  });

  it('replaces a credential that crosses the cut', () => {
    for (const offset of [0, 5, 30, 39]) {
      const before = 'x'.repeat(1000 - offset);
      const text = `${before} ${ghToken} ${'y'.repeat(100_000)}`;
      const { text: out } = scrubber.scrubText(text, { maxLength: 1000 });
      expect(out.length).toBeLessThanOrEqual(1000 + ' [truncated]'.length);
      expect(out).not.toContain('ghp_AAAA');
      expect(out).not.toMatch(/A{4}/);
    }
  });

  it('scans far enough past the cut for a credential at the margin', () => {
    const value = 'Ab1'
      .repeat(Math.ceil(SCRUB_MARGIN / 3))
      .slice(0, SCRUB_MARGIN - 22);
    const long = `Authorization: Bearer ${value}`;
    expect(long.length).toBe(SCRUB_MARGIN);
    const text = `${'x'.repeat(50)}${long} ${'y'.repeat(200_000)}`;
    const { text: out } = scrubber.scrubText(text, { maxLength: 100 });
    expect(out).not.toContain('Ab1');
  });

  it('scans a longer window when scrubbing shortens the text a lot', () => {
    // Each 40-character token becomes 10 characters. The first window,
    // 20,000 + SCRUB_MARGIN characters, scrubs to under SCRUB_MARGIN, which
    // would keep nothing.
    const tokens = Array.from({ length: 2000 }, () => ghToken).join(' ');
    const text = `${tokens} ${'z'.repeat(100_000)}`;
    const { text: out } = scrubber.scrubText(text, { maxLength: 20_000 });
    expect(out).not.toMatch(/A{4}/);
    expect(out.length).toBeGreaterThan(1000);
    expect(out.length).toBeLessThanOrEqual(20_000 + ' [truncated]'.length);
  });

  it('drops more past the cut when replacements make a cut credential longer', () => {
    // The token pattern can't match the cut token, and /a/g then makes each
    // `a` in it ten characters long, so the cut token outgrows the margin.
    const longer = new Scrubber({
      patterns: [/tok_(?:aQ){4000}/g, /z{1,1000}/g, /a/g],
    });
    const windowEnd = 2 * (1000 + SCRUB_MARGIN);
    const text = `${'z'.repeat(windowEnd - 4000)}tok_${'aQ'.repeat(6000)}`;
    const { text: out } = longer.scrubText(text, { maxLength: 1000 });
    expect(out).not.toContain('tok_');
    expect(out).not.toContain('Q');
  });

  it("drops more past the cut when a rule's own replacements make a cut credential longer", () => {
    // As above, with a text rule that puts 30 `#` in place of each `a`
    // through replaceWith: three times as much growth as `[SCRUBBED]` gives.
    const longer = new Scrubber({
      patterns: [
        /tok_(?:aQ){4000}/g,
        /z{1,1000}/g,
        {
          name: 'a',
          apply: (text, _replace, replaceWith) =>
            text.replace(/a/g, (a) => replaceWith(a, '#'.repeat(30))),
        },
      ],
    });
    const windowEnd = 2 * (1000 + SCRUB_MARGIN);
    const text = `${'z'.repeat(windowEnd - 4000)}tok_${'aQ'.repeat(6000)}`;
    const { text: out } = longer.scrubText(text, { maxLength: 1000 });
    expect(out).not.toContain('tok_');
    expect(out).not.toContain('Q');
  });

  it("counts a rule's own replacements and skips scrubbed text", () => {
    const home: TextRule = {
      name: 'home',
      apply: (text, _replace, replaceWith) =>
        text.replace(/\/home\/\w+|\[SCRUBBED\]/g, (match) =>
          replaceWith(match, '~')
        ),
    };
    expect(
      new Scrubber({ patterns: [home] }).scrubText('/home/jane/x [SCRUBBED]')
    ).toEqual({ text: '~/x [SCRUBBED]', scrubbed: true, count: 1 });
  });

  it('keeps the whole scrubbed text when all of it was scanned', () => {
    const text = `${'a'.repeat(50)} ${hrkuToken}`;
    // 96 characters, 61 once scrubbed.
    const { text: out } = scrubber.scrubText(text, { maxLength: 61 });
    expect(out).toBe(`${'a'.repeat(50)} [SCRUBBED]`);
  });

  it('does not split a surrogate pair at the cut', () => {
    const text = `${'a'.repeat(9)}😀${'b'.repeat(100)}`;
    const { text: out } = scrubber.scrubText(text, { maxLength: 10 });
    expect(out).toBe(`${'a'.repeat(9)} [truncated]`);
  });

  it('is linear in the length kept, not the length given', () => {
    const text = `Bearer ${hrkuToken} `.repeat(500_000); // ~30 MB
    const start = performance.now();
    const { text: out } = scrubber.scrubText(text, { maxLength: 1000 });
    // About 5 ms; scanning all 30 MB takes over 700 ms.
    expect(performance.now() - start).toBeLessThan(200);
    expect(out).not.toContain('HRKU-');
  });
});

describe('re-entrancy', () => {
  it('a field matcher can scrub with the same Scrubber', () => {
    let inner: unknown;
    const scrubber: Scrubber = new Scrubber({
      fields: [
        (key) => {
          if (key === 'trigger') {
            inner = scrubber.scrub({ password: 'x', a: { b: 1 } });
          }
          return key === 'password';
        },
      ],
    });
    const shared = { b: 1 };
    const result = scrubber.scrub({ trigger: 1, x: shared, y: shared });
    expect(result.data.x).toEqual({ b: 1 });
    expect(result.count).toBe(0);
    expect((inner as { count: number }).count).toBe(1);
  });
});

describe('fetchObjects', () => {
  const headers = () => {
    const h = new Headers({
      authorization: 'Bearer abc',
      'x-request-id': 'req-1',
    });
    h.append('set-cookie', 'a=1');
    h.append('set-cookie', 'b=2');
    h.append('accept', 'text/html');
    h.append('accept', 'application/json');
    return h;
  };

  it('copies fetch objects to {} when off', () => {
    const { data } = new Scrubber({}).scrub({ headers: headers() });
    expect(data.headers).toEqual({});
  });

  it('turns Headers into an object of entries, scrubbed by field', () => {
    const { data } = new Scrubber({
      fields: HEROKU_FIELDS,
      fetchObjects: true,
    }).scrub({ headers: headers() });
    expect(data.headers).toEqual({
      accept: 'text/html, application/json',
      authorization: '[SCRUBBED]',
      'set-cookie': '[SCRUBBED]',
      'x-request-id': 'req-1',
    });
  });

  it('replaces credential headers and scrubs URLs with no fields or patterns', () => {
    const h = new Headers({
      authorization: 'Bearer abc',
      'proxy-authorization': 'Basic xyz',
      cookie: 'sid=s3cr3t',
      'x-request-id': 'req-1',
    });
    h.append('set-cookie', 'a=1');
    const { data, scrubbedPaths, count } = new Scrubber({
      fetchObjects: true,
    }).scrub({
      h,
      request: new Request('https://api.example.com/x?access_token=s3cr3t'),
    });
    expect(data).toEqual({
      h: {
        authorization: '[SCRUBBED]',
        cookie: '[SCRUBBED]',
        'proxy-authorization': '[SCRUBBED]',
        'set-cookie': '[SCRUBBED]',
        'x-request-id': 'req-1',
      },
      request: {
        method: 'GET',
        url: 'https://api.example.com/x?access_token=[SCRUBBED]',
      },
    });
    expect(count).toBe(5);
    expect(scrubbedPaths).toEqual([
      'h.authorization',
      'h.cookie',
      'h.proxy-authorization',
      'h.set-cookie',
      'request.url',
    ]);
  });

  it('leaves an empty credential header as it is', () => {
    const { data, count } = new Scrubber({
      fetchObjects: true,
    }).scrub({ h: new Headers({ authorization: '' }) });
    expect(data).toEqual({ h: { authorization: '' } });
    expect(count).toBe(0);
  });

  it('counts a credential header or URL value once with fields and URL_RULE too', () => {
    const { data, count } = new Scrubber({
      fields: HEROKU_FIELDS,
      patterns: [URL_RULE, ...CREDENTIAL_PATTERNS],
      fetchObjects: true,
    }).scrub({
      request: new Request('https://api.example.com/x?access_token=s3cr3t', {
        headers: { authorization: 'Bearer abc' },
      }),
      h: new Headers({ authorization: 'Bearer abc', cookie: 'sid=1' }),
    });
    expect(data).toEqual({
      request: {
        method: 'GET',
        url: 'https://api.example.com/x?access_token=[SCRUBBED]',
      },
      h: { authorization: '[SCRUBBED]', cookie: '[SCRUBBED]' },
    });
    expect(count).toBe(3);
  });

  it("scrubs the URL of an Error's request with no patterns", () => {
    const err = Object.assign(new Error('Request failed with status 401'), {
      request: new Request('https://api.example.com/x?token=abc123'),
    });
    const { data } = new Scrubber({ fetchObjects: true, errors: true }).scrub({
      err,
    });
    expect(JSON.stringify(data)).toContain('?token=[SCRUBBED]');
    expect(JSON.stringify(data)).not.toContain('abc123');
  });

  it('summarizes Request, Response and URL', () => {
    const request = new Request('https://api.example.com/apps?page=2', {
      method: 'POST',
      headers: { authorization: 'Bearer abc' },
      body: 'password=hunter2',
    });
    const response = new Response('secret body', {
      status: 401,
      statusText: 'Unauthorized',
    });
    const { data } = new Scrubber({ fetchObjects: true }).scrub({
      request,
      response,
      url: new URL('https://u@example.com/a?b=c'),
    });
    expect(data).toEqual({
      request: { method: 'POST', url: 'https://api.example.com/apps?page=2' },
      response: { status: 401, statusText: 'Unauthorized', url: '' },
      url: 'https://[SCRUBBED]@example.com/a?b=c',
    });
    expect(JSON.stringify(data)).not.toContain('secret body');
    expect(JSON.stringify(data)).not.toContain('hunter2');
  });

  it("summarizes an Error's request and response, as ky's HTTPError has", () => {
    const err = Object.assign(new Error('Request failed with status 401'), {
      request: new Request('https://api.example.com/x?token=abc123'),
      response: new Response(null, { status: 401 }),
      options: { headers: headers() },
    });
    err.stack = 'HTTPError: failed\n    at /Users/jane/app/index.js:1:2';
    for (const errors of [true, false]) {
      const { data } = new Scrubber({
        fields: HEROKU_FIELDS,
        patterns: CREDENTIAL_PATTERNS,
        fetchObjects: true,
        errors,
      }).scrub({ err });
      const out = data.err as unknown as Record<string, unknown>;
      expect(out.request).toEqual({
        method: 'GET',
        url: 'https://api.example.com/x?token=[SCRUBBED]',
      });
      expect(out.response).toEqual({ status: 401, statusText: '', url: '' });
      expect((out.options as Record<string, unknown>).headers).toMatchObject({
        authorization: '[SCRUBBED]',
      });
      expect('stack' in out).toBe(errors);
      if (errors) {
        expect(out.stack).toContain('/Users/[SCRUBBED]/app');
      }
    }
  });

  it('scrubs home paths in URLs inside an Error', () => {
    const err = Object.assign(new Error('x'), {
      url: new URL('file:///Users/jane/app/index.js'),
    });
    const { data } = new Scrubber({ fetchObjects: true, errors: true }).scrub(
      err
    );
    expect((data as unknown as Record<string, unknown>).url).toBe(
      'file:///Users/[SCRUBBED]/app/index.js'
    );
  });

  it('recognizes an object by its toStringTag, and survives one that throws', () => {
    const fake = {
      [Symbol.toStringTag]: 'Request',
      method: 'GET',
      url: '/x',
      headers: { authorization: 'Bearer abc' },
    };
    const throwing = {
      get [Symbol.toStringTag](): string {
        throw new Error('no');
      },
      a: 1,
    };
    const brokenHeaders = {
      [Symbol.toStringTag]: 'Headers',
      [Symbol.iterator]() {
        throw new Error('no');
      },
    };
    const { data } = new Scrubber({ fetchObjects: true }).scrub({
      fake,
      throwing,
      brokenHeaders,
    });
    expect(data.fake).toEqual({ method: 'GET', url: '/x' });
    expect(data.throwing).toEqual({ a: 1 });
    expect(data.brokenHeaders).toEqual({});
  });

  it('reads at most 100,000 entries of a Headers object', () => {
    const endless = {
      [Symbol.toStringTag]: 'Headers',
      *[Symbol.iterator]() {
        for (;;) {
          yield ['x-forever', 'v'];
        }
      },
    };
    const { data } = new Scrubber({ fetchObjects: true }).scrub({ endless });
    const value = (data.endless as Record<string, string>)['x-forever'];
    expect(value?.split(', ')).toHaveLength(100_000);
  });

  it('is off with recursive: false', () => {
    const { data } = new Scrubber({
      fetchObjects: true,
      recursive: false,
    }).scrub({ headers: headers() });
    expect(data.headers).toEqual({});
  });

  it('summarizes a fetch object passed to scrub itself', () => {
    const { data } = new Scrubber({ fetchObjects: true }).scrub(
      new URL('https://example.com/')
    );
    expect(data).toBe('https://example.com/');
  });
});

describe('field verdicts', () => {
  it('gives the same answers for more distinct keys than it keeps', () => {
    const scrubber = new Scrubber({
      fields: [...HEROKU_FIELDS, isSensitiveName],
    });
    const record: Record<string, string> = {};
    for (let i = 0; i < 10_000; i++) {
      record[`field_${i}`] = 'kept';
      record[`secret_${i}`] = 'hidden';
    }
    for (let round = 0; round < 2; round++) {
      const data = scrubber.scrub(record).data as Record<string, string>;
      expect(data.field_9999).toBe('kept');
      expect(data.secret_0).toBe('[SCRUBBED]');
      expect(Object.values(data).filter((v) => v === 'kept')).toHaveLength(
        10_000
      );
    }
  });
});
