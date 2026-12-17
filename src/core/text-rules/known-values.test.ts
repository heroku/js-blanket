import { inspect } from 'node:util';

import { describe, expect, it } from 'vitest';

import {
  CREDENTIAL_PATTERNS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
  createValuesRule,
} from '../patterns.js';
import { Scrubber } from '../scrubber.js';

const scrubWith = (
  values: Iterable<string>,
  options: Parameters<typeof createValuesRule>[1],
  text: string
): { text: string; count: number } => {
  const { text: out, count } = new Scrubber({
    patterns: [createValuesRule(values, options)],
  }).scrubText(text);
  return { text: out, count };
};

describe('createValuesRule', () => {
  it('replaces each value wherever it appears', () => {
    expect(
      scrubWith(
        ['s3cr3t-value', 'other-value'],
        { minLength: 8 },
        'a s3cr3t-value b other-value c s3cr3t-value'
      )
    ).toEqual({
      text: 'a [SCRUBBED] b [SCRUBBED] c [SCRUBBED]',
      count: 3,
    });
  });

  it('replaces a value that contains another whole', () => {
    expect(
      scrubWith(
        ['abcdefgh', 'abcdefgh-ijkl'],
        { minLength: 8 },
        'x abcdefgh-ijkl y'
      )
    ).toEqual({ text: 'x [SCRUBBED] y', count: 1 });
  });

  it('matches values as written, not as patterns', () => {
    expect(
      scrubWith(['a.b*c(d)e'], { minLength: 4 }, 'aXbbc(d)e a.b*c(d)e')
    ).toEqual({ text: 'aXbbc(d)e [SCRUBBED]', count: 1 });
  });

  it.each([
    ['json', 'pa"ss\nword', 'x "pa\\"ss\\nword" y'],
    ['inspect', "it's-secret", "x 'it\\'s-secret' y"],
    ['url', 'p@ss w/rd', 'x ?p=p%40ss%20w%2Frd y'],
    ['newlines', 'line1\nline2', 'x line1\r\nline2 y'],
    ['newlines', 'line1\r\nline2', 'x line1\nline2 y'],
  ])('replaces a value written as %s by default', (_variant, value, text) => {
    const { text: out, count } = scrubWith([value], { minLength: 4 }, text);
    expect(out).toMatch(/^x .*\[SCRUBBED\].* y$/);
    expect(count).toBe(1);
  });

  it.each([
    'a\\b\r\t\b\f\vc',
    "it's-a-value",
    'a\'b"c`d-value',
    'ctl\x01\x1b\x7f\x85-value',
    'lone\ud800-value',
    'pair\ud83d\ude00-value',
  ])('replaces %j as util.inspect prints it', (value) => {
    for (const text of [inspect(value), inspect({ key: value })]) {
      const { text: out, count } = scrubWith([value], { minLength: 4 }, text);
      expect(out).toContain('[SCRUBBED]');
      expect(count).toBe(1);
    }
  });

  it('matches a short value in any case with onShort: drop', () => {
    expect(
      scrubWith(
        ['AbC'],
        { minLength: 8, onShort: 'drop', caseInsensitive: true },
        'x abc y'
      ).text
    ).toBe('[SCRUBBED]');
  });

  it('replaces hex and base64 only when asked', () => {
    const value = 'token-1234';
    const hex = Buffer.from(value).toString('hex');
    const base64 = Buffer.from(value).toString('base64');
    const text = `${hex} ${hex.toUpperCase()} ${base64}`;
    expect(scrubWith([value], { minLength: 4 }, text).count).toBe(0);
    expect(
      scrubWith([value], { minLength: 4, variants: ['hex', 'base64'] }, text)
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED] [SCRUBBED]', count: 3 });
  });

  it.each(['a', 'ab', 'abc', 'é', 'ü€😀'])(
    'writes base64 like Buffer for %j',
    (value) => {
      const base64 = Buffer.from(value).toString('base64');
      expect(
        scrubWith(
          [value],
          { minLength: 1, variants: ['base64'] },
          `<${base64}>`
        ).text
      ).toBe('<[SCRUBBED]>');
    }
  );

  it('matches only as written with variants: []', () => {
    expect(
      scrubWith(
        ['p@ss w/rd'],
        { minLength: 4, variants: [] },
        'p%40ss%20w%2Frd'
      ).count
    ).toBe(0);
  });

  it('matches in any case with caseInsensitive', () => {
    expect(scrubWith(['MySecret'], { minLength: 4 }, 'mysecret').count).toBe(0);
    expect(
      scrubWith(
        ['MySecret'],
        { minLength: 4, caseInsensitive: true },
        'mysecret MYSECRET'
      )
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED]', count: 2 });
  });

  it('skips empty values and, by default, short ones', () => {
    expect(
      scrubWith(['', 'abc', 'abcdefgh'], { minLength: 8 }, 'abc abcdefgh')
    ).toEqual({
      text: 'abc [SCRUBBED]',
      count: 1,
    });
  });

  it('replaces the whole text holding a short value with onShort: drop', () => {
    const options = { minLength: 8, onShort: 'drop' } as const;
    expect(scrubWith(['abc'], options, 'x abc y')).toEqual({
      text: '[SCRUBBED]',
      count: 1,
    });
    expect(scrubWith(['abc'], options, 'x y')).toEqual({
      text: 'x y',
      count: 0,
    });
  });

  it('replaces text that looks scrubbed but holds a short value, with onShort: drop', () => {
    const options = { minLength: 8, onShort: 'drop' } as const;
    for (const text of ['abc=[SCRUBBED]', '[SCRUBBED]; abc=[SCRUBBED]']) {
      expect(scrubWith(['abc'], options, text)).toEqual({
        text: '[SCRUBBED]',
        count: 1,
      });
    }
  });

  it('throws for a short value with onShort: throw', () => {
    expect(() =>
      createValuesRule(['abc'], { minLength: 8, onShort: 'throw' })
    ).toThrow(RangeError);
  });

  it('counts nothing on a second pass', () => {
    const scrubber = new Scrubber({
      patterns: [createValuesRule(['s3cr3t-value'], { minLength: 8 })],
    });
    const once = scrubber.scrubText('x s3cr3t-value y').text;
    expect(scrubber.scrubText(once)).toMatchObject({ text: once, count: 0 });
  });

  it('takes any iterable', () => {
    expect(
      scrubWith(new Set(['s3cr3t-value']), { minLength: 8 }, 's3cr3t-value')
        .count
    ).toBe(1);
    expect(
      scrubWith(
        new Map([['k', 's3cr3t-value']]).values(),
        { minLength: 8 },
        's3cr3t-value'
      ).count
    ).toBe(1);
  });

  it('does nothing with no values', () => {
    expect(scrubWith([], { minLength: 8 }, 'text')).toEqual({
      text: 'text',
      count: 0,
    });
  });

  it('returns a frozen rule named values', () => {
    const rule = createValuesRule(['s3cr3t-value'], { minLength: 8 });
    expect(rule.name).toBe('values');
    expect(Object.isFrozen(rule)).toBe(true);
  });

  it('takes 1,000 values and no more', () => {
    const values = Array.from({ length: 1000 }, (_, i) => `value-${i}-padding`);
    expect(() => createValuesRule(values, { minLength: 8 })).not.toThrow();
    expect(() =>
      createValuesRule([...values, 'one-more-value'], { minLength: 8 })
    ).toThrow(RangeError);
  });

  it.each([
    ['no options', undefined, TypeError],
    ['null options', null, TypeError],
    ['no minLength', {}, RangeError],
    ['minLength 0', { minLength: 0 }, RangeError],
    ['a fractional minLength', { minLength: 1.5 }, RangeError],
    ['an unknown onShort', { minLength: 8, onShort: 'keep' }, RangeError],
    ['an unknown variant', { minLength: 8, variants: ['rot13'] }, RangeError],
  ])('throws for %s', (_label, options, error) => {
    expect(() =>
      createValuesRule(
        ['s3cr3t-value'],
        options as unknown as Parameters<typeof createValuesRule>[1]
      )
    ).toThrow(error);
  });

  it.each([
    ['null', null],
    ['a number', 42],
    ['a plain object', { a: 's3cr3t-value' }],
  ])('throws a TypeError when values is %s', (_label, values) => {
    expect(() =>
      createValuesRule(values as unknown as Iterable<string>, { minLength: 8 })
    ).toThrow(TypeError);
  });

  it('throws a TypeError for a value that is not a string', () => {
    expect(() =>
      createValuesRule(['ok-value', 42] as unknown as string[], {
        minLength: 8,
      })
    ).toThrow(TypeError);
  });

  it('skips a value with a lone surrogate in the url variant', () => {
    expect(
      scrubWith(['abc\uD800def'], { minLength: 4 }, 'x abc\uD800def y').text
    ).toBe('x [SCRUBBED] y');
  });

  it('scans 1 MB for 1,000 values in under 2 seconds', () => {
    // Values with no shared prefix, so the regex can't share work.
    const values = Array.from(
      { length: 1000 },
      (_, i) => `${((i + 1) * 2654435761).toString(36)}-${'x'.repeat(i % 40)}`
    );
    const rule = createValuesRule(values, {
      minLength: 8,
      variants: ['json', 'inspect', 'url', 'newlines', 'hex', 'base64'],
    });
    const line = `2026-12-11T10:00:00Z app[web.1]: GET /items 200 request_id=abc ${values[500] ?? ''}\n`;
    const big = line.repeat(Math.ceil((1024 * 1024) / line.length));
    const scrubber = new Scrubber({ patterns: [rule] });
    const started = Date.now();
    const { text } = scrubber.scrubText(big);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(text).not.toContain(values[500]);
  }, 30_000);
});

describe('the telemetry combination', () => {
  it('replaces credentials, PII and home directory names', () => {
    const { text } = new Scrubber({
      patterns: [
        ...CREDENTIAL_PATTERNS,
        ...PII_PATTERNS,
        ...HOME_PATH_PATTERNS,
      ],
    }).scrubText(
      'failed for ada@example.com with postgres://u:p4ss@h/db at /Users/ada/app/x.js:1:2'
    );
    expect(text).not.toContain('ada@example.com');
    expect(text).not.toContain('p4ss');
    expect(text).toContain('/Users/[SCRUBBED]/app/x.js:1:2');
  });
});
