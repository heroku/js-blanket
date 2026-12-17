import { inspect } from 'node:util';

import { describe, expect, it } from 'vitest';

import {
  CREDENTIAL_PATTERNS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
  createKnownValuesRule,
} from '../patterns.js';
import { Scrubber } from '../scrubber.js';
import type {
  KnownValueVariant,
  KnownValuesRuleOptions,
} from './known-values.js';

const scrubWith = (
  values: Iterable<string>,
  options: KnownValuesRuleOptions,
  text: string
): { text: string; count: number } => {
  const { text: out, count } = new Scrubber({
    patterns: [createKnownValuesRule(values, options)],
  }).scrubText(text);
  return { text: out, count };
};

/** 1,000 values with no shared prefix, so the matcher can't share work. */
const VALUES = Array.from(
  { length: 1000 },
  (_, i) => `${((i + 1) * 2654435761).toString(36)}-${'x'.repeat(i % 40)}`
);

describe('createKnownValuesRule', () => {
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

  it('replaces hex only when asked', () => {
    const value = 'token-1234';
    const hex = Buffer.from(value).toString('hex');
    const text = `${hex} ${hex.toUpperCase()}`;
    expect(scrubWith([value], { minLength: 4 }, text).count).toBe(0);
    expect(
      scrubWith([value], { minLength: 4, variants: ['hex'] }, text)
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED]', count: 2 });
  });

  it.each(['a', 'ab', 'é', 'ü€😀'])(
    'writes hex like Buffer for %j',
    (value) => {
      const hex = Buffer.from(value).toString('hex');
      expect(
        scrubWith([value], { minLength: 1, variants: ['hex'] }, `<${hex}>`).text
      ).toBe('<[SCRUBBED]>');
    }
  );

  it('replaces base64 only when asked, with or without its padding', () => {
    const value = 'token-1234';
    const padded = Buffer.from(value).toString('base64');
    expect(padded).toMatch(/=$/);
    const text = `${padded} ${padded.replace(/=+$/, '')}.`;
    expect(scrubWith([value], { minLength: 4 }, text).count).toBe(0);
    expect(
      scrubWith([value], { minLength: 4, variants: ['base64'] }, text)
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED].', count: 2 });
  });

  it.each(['a', 'ab', 'abc', 'é', 'ü€😀', '\ud800'])(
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

  it('replaces the base64 of a value with its newlines written either way', () => {
    const value = 'line-one\r\nline-two\nline-three';
    const forms = [
      value,
      'line-one\r\nline-two\r\nline-three',
      'line-one\nline-two\nline-three',
    ].map((form) => Buffer.from(form).toString('base64'));
    expect(
      scrubWith(
        [value],
        { minLength: 4, variants: ['base64'] },
        forms.join(' ')
      )
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED] [SCRUBBED]', count: 3 });
  });

  it('leaves a value encoded as part of longer data in base64', () => {
    const text = Buffer.from('jdoe:pass-1234').toString('base64');
    expect(
      scrubWith(['pass-1234'], { minLength: 4, variants: ['base64'] }, text)
        .count
    ).toBe(0);
  });

  it('throws a RangeError for a value whose base64 is longer than 16,384 characters', () => {
    expect(() =>
      createKnownValuesRule(['x'.repeat(12_288)], {
        minLength: 8,
        variants: ['base64'],
      })
    ).not.toThrow();
    expect(() =>
      createKnownValuesRule(['x'.repeat(12_289)], {
        minLength: 8,
        variants: ['base64'],
      })
    ).toThrow(RangeError);
  });

  it('throws a RangeError for an unknown variant', () => {
    expect(() =>
      createKnownValuesRule(['s3cr3t-value'], {
        minLength: 8,
        variants: ['base32' as KnownValueVariant],
      })
    ).toThrow(new RangeError('Unknown value variant: base32'));
  });

  // How other languages percent-encode `S3CR3T!pass(1)*'~ x/y@z`.
  it.each([
    ['encodeURIComponent', "S3CR3T!pass(1)*'~%20x%2Fy%40z"],
    [
      "Python's quote, Go's PathEscape",
      'S3CR3T%21pass%281%29%2A%27~%20x%2Fy%40z',
    ],
    [
      "Python's urlencode, Go's QueryEscape",
      'S3CR3T%21pass%281%29%2A%27~+x%2Fy%40z',
    ],
    ["Java's URLEncoder", 'S3CR3T%21pass%281%29*%27%7E+x%2Fy%40z'],
    [".NET's WebUtility", 'S3CR3T!pass(1)*%27%7E+x%2Fy%40z'],
    [".NET's HttpUtility, in lower case", 'S3CR3T!pass(1)*%27%7e+x%2fy%40z'],
    ["PHP's urlencode", 'S3CR3T%21pass%281%29%2A%27%7E+x%2Fy%40z'],
  ])('replaces a value percent-encoded as %s does', (_encoder, encoded) => {
    expect(
      scrubWith(
        ["S3CR3T!pass(1)*'~ x/y@z"],
        { minLength: 8 },
        `GET /x?p=${encoded}&q=1`
      )
    ).toEqual({ text: 'GET /x?p=[SCRUBBED]&q=1', count: 1 });
  });

  it('takes a value of 16,384 characters as matched, and no longer', () => {
    const fits = 'v'.repeat(16_384);
    expect(scrubWith([fits], { minLength: 8 }, `x ${fits} y`).text).toBe(
      'x [SCRUBBED] y'
    );
    expect(() => createKnownValuesRule([`${fits}v`], { minLength: 8 })).toThrow(
      RangeError
    );
    // Its url form is longer than the value.
    expect(() =>
      createKnownValuesRule([' '.repeat(5462)], { minLength: 8 })
    ).toThrow(
      new RangeError(
        'A value is longer than 16384 characters as matched (16386)'
      )
    );
    expect(() =>
      createKnownValuesRule([' '.repeat(5462)], { minLength: 8, variants: [] })
    ).not.toThrow();
  });

  it('takes options set to undefined as the defaults', () => {
    expect(
      scrubWith(
        ['s3cr3t value'],
        {
          minLength: 8,
          onShort: undefined,
          caseInsensitive: undefined,
          variants: undefined,
        },
        's3cr3t%20value'
      ).count
    ).toBe(1);
  });

  it('matches in any case a value that starts with a letter that folds', () => {
    expect(
      scrubWith(
        ['ßecret-value', 'émile-value', 'Ωmega-value'],
        { minLength: 8, caseInsensitive: true },
        'ßECRET-VALUE ÉMILE-VALUE ωMEGA-VALUE'
      )
    ).toEqual({ text: '[SCRUBBED] [SCRUBBED] [SCRUBBED]', count: 3 });
  });

  it('finds values that start where another one failed to match', () => {
    expect(
      scrubWith(
        ['abcdef-value', 'bcdefg-value'],
        { minLength: 8 },
        'xabcdbcdefg-value abcdef-valuey'
      )
    ).toEqual({ text: 'xabcd[SCRUBBED] [SCRUBBED]y', count: 2 });
  });

  it('finds values that start with a character special in a class', () => {
    // Between two others, an unescaped `-` would make a range (`[a-z]`
    // misses `-`, `[z-a]` throws), and `^` first would negate the class.
    for (const values of [
      ['abcd-value', '-secret-value', 'zzzz-value'],
      ['zzzz-value', '-secret-value', 'aaaa-value'],
      ['^secret-value', 'abcd-value'],
      ['abcd-value', ']secret-value', '\\secret-value'],
    ]) {
      expect(
        scrubWith(values, { minLength: 8 }, `x ${values.join(' ')} y`)
      ).toEqual({
        text: `x ${values.map(() => '[SCRUBBED]').join(' ')} y`,
        count: values.length,
      });
    }
  });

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
      createKnownValuesRule(['abc'], { minLength: 8, onShort: 'throw' })
    ).toThrow(RangeError);
  });

  it('counts nothing on a second pass', () => {
    const scrubber = new Scrubber({
      patterns: [createKnownValuesRule(['s3cr3t-value'], { minLength: 8 })],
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

  it('returns a frozen rule named known-values', () => {
    const rule = createKnownValuesRule(['s3cr3t-value'], { minLength: 8 });
    expect(rule.name).toBe('known-values');
    expect(Object.isFrozen(rule)).toBe(true);
  });

  it('takes 1,000 values and no more', () => {
    const values = Array.from({ length: 1000 }, (_, i) => `value-${i}-padding`);
    expect(() => createKnownValuesRule(values, { minLength: 8 })).not.toThrow();
    expect(() =>
      createKnownValuesRule([...values, 'one-more-value'], { minLength: 8 })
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
      createKnownValuesRule(
        ['s3cr3t-value'],
        options as unknown as Parameters<typeof createKnownValuesRule>[1]
      )
    ).toThrow(error);
  });

  it.each([
    ['null', null],
    ['a number', 42],
    ['a plain object', { a: 's3cr3t-value' }],
  ])('throws a TypeError when values is %s', (_label, values) => {
    expect(() =>
      createKnownValuesRule(values as unknown as Iterable<string>, {
        minLength: 8,
      })
    ).toThrow(TypeError);
  });

  it('throws a TypeError for a value that is not a string', () => {
    expect(() =>
      createKnownValuesRule(['ok-value', 42] as unknown as string[], {
        minLength: 8,
      })
    ).toThrow(TypeError);
  });

  it('skips a value with a lone surrogate in the url variant', () => {
    expect(
      scrubWith(['abc\uD800def'], { minLength: 4 }, 'x abc\uD800def y').text
    ).toBe('x [SCRUBBED] y');
  });

  // One RegExp for all the strings took Node 20 and 22 about 25 seconds to
  // compile, on the first scan.
  it('builds and first runs with 1,000 values and every variant in under 2 seconds', () => {
    const started = Date.now();
    const rule = createKnownValuesRule(VALUES, {
      minLength: 8,
      variants: ['json', 'inspect', 'url', 'newlines', 'hex', 'base64'],
    });
    expect(rule.apply('hello world', (secret) => `<${secret}>`)).toBe(
      'hello world'
    );
    expect(Date.now() - started).toBeLessThan(2_000);
  }, 60_000);

  it('scans 1 MB for 1,000 values in under 2 seconds', () => {
    const rule = createKnownValuesRule(VALUES, {
      minLength: 8,
      variants: ['json', 'inspect', 'url', 'newlines', 'hex', 'base64'],
    });
    const hex = Buffer.from(VALUES[7] ?? '').toString('hex');
    const line = `2026-12-11T10:00:00Z app[web.1]: GET /items 200 request_id=abc ${VALUES[500] ?? ''} ${hex}\n`;
    const big = line.repeat(Math.ceil((1024 * 1024) / line.length));
    const scrubber = new Scrubber({ patterns: [rule] });
    const started = Date.now();
    const { text, count } = scrubber.scrubText(big);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(text).not.toContain(VALUES[500]);
    expect(text).not.toContain(hex);
    expect(count).toBe(2 * Math.ceil((1024 * 1024) / line.length));
  }, 60_000);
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
