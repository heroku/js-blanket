import { describe, expect, it } from 'vitest';

import { CREDENTIAL_PATTERNS, URL_RULE } from '../patterns.js';
import { Scrubber } from '../scrubber.js';

const scrubber = new Scrubber({ patterns: [URL_RULE] });
const urlOnly = (text: string): string => scrubber.scrubText(text).text;

describe('URL_RULE', () => {
  it.each([
    [
      'GET /callback?code=abc123&state=xyz',
      'GET /callback?code=[SCRUBBED]&state=xyz',
    ],
    [
      'https://example.com/#access_token=abc&token_type=bearer&expires_in=3600',
      'https://example.com/#access_token=[SCRUBBED]&token_type=bearer&expires_in=3600',
    ],
    [
      'https://s3.amazonaws.com/b/k?X-Amz-Credential=AKIA%2F2024&X-Amz-Signature=deadbeef&X-Amz-Expires=60',
      'https://s3.amazonaws.com/b/k?X-Amz-Credential=[SCRUBBED]&X-Amz-Signature=[SCRUBBED]&X-Amz-Expires=60',
    ],
    [
      'https://sso.example.com/sso?SAMLResponse=PHNhbWw%2B&RelayState=/apps&nonce=xyz',
      'https://sso.example.com/sso?SAMLResponse=[SCRUBBED]&RelayState=/apps&nonce=[SCRUBBED]',
    ],
    ['password=hunter2&user=u', 'password=[SCRUBBED]&user=u'],
    ['user%5Bpassword%5D=hunter2&x=1', 'user%5Bpassword%5D=[SCRUBBED]&x=1'],
    ['?user[password]=hunter2', '?user[password]=[SCRUBBED]'],
    ['?api+key=abc', '?api+key=[SCRUBBED]'],
    [
      '/token?grant_type=authorization_code&code_verifier=v3r1f13r&code_challenge=c',
      '/token?grant_type=authorization_code&code_verifier=[SCRUBBED]&code_challenge=c',
    ],
    // A value may hold `?`, so it runs on to the next `&`, `#` or `;`.
    ['/login;jsessionid=ABC123?x=1', '/login;jsessionid=[SCRUBBED]'],
    ['https://user@example.com/path', 'https://[SCRUBBED]@example.com/path'],
    [
      'see https://api.heroku.com/apps?page=2&statusCode=500',
      'see https://api.heroku.com/apps?page=2&statusCode=500',
    ],
  ])('%j', (input, expected) => {
    expect(urlOnly(input)).toBe(expected);
  });

  it('leaves a parameter-like pair in prose to other rules', () => {
    expect(urlOnly('set DATABASE_PASSWORD=hunter2 first')).toBe(
      'set DATABASE_PASSWORD=hunter2 first'
    );
  });

  it('keeps the URL as written rather than re-encoding it', () => {
    const url = 'https://example.com/a%20b/c?q=caf%C3%A9&token=x#frag';
    expect(urlOnly(url)).toBe(
      'https://example.com/a%20b/c?q=caf%C3%A9&token=[SCRUBBED]#frag'
    );
  });

  it('leaves a URL with a password to CREDENTIAL_PATTERNS', () => {
    expect(urlOnly('https://user:pass@example.com/')).toBe(
      'https://user:pass@example.com/'
    );
  });

  it('keeps a bad percent-encoding as the name', () => {
    expect(urlOnly('?%E0%A4%A=1&token=x')).toBe('?%E0%A4%A=1&token=[SCRUBBED]');
  });

  it('counts each replacement once, and not again on scrubbed text', () => {
    const first = scrubber.scrubText('?token=a&code=b&page=1');
    expect(first).toEqual({
      text: '?token=[SCRUBBED]&code=[SCRUBBED]&page=1',
      scrubbed: true,
      count: 2,
    });
    expect(scrubber.scrubText(first.text)).toEqual({
      text: first.text,
      scrubbed: false,
      count: 0,
    });
  });

  it('runs inside objects like any pattern', () => {
    const result = new Scrubber({ patterns: [URL_RULE] }).scrub({
      request: { url: 'https://h/x?token=abc' },
    });
    expect(result.data).toEqual({
      request: { url: 'https://h/x?token=[SCRUBBED]' },
    });
    expect(result.scrubbedPaths).toEqual(['request.url']);
  });

  it('is linear on long input', () => {
    const inputs = [
      '?'.repeat(1_000_000),
      `?${'a'.repeat(1_000_000)}`,
      `?token=${'a'.repeat(1_000_000)}`,
      'https://'.repeat(200_000),
      `https://${'a'.repeat(1_000_000)}`,
      '?a=1&'.repeat(200_000),
    ];
    for (const input of inputs) {
      const start = performance.now();
      urlOnly(input);
      // Generous for slow CI runners; quadratic time on 1 MB takes minutes.
      expect(performance.now() - start).toBeLessThan(2000);
    }
  });
});

describe('URL_RULE with CREDENTIAL_PATTERNS', () => {
  const both = new Scrubber({ patterns: [URL_RULE, ...CREDENTIAL_PATTERNS] });
  const withCredentials = (text: string): string => both.scrubText(text).text;

  it.each([
    [
      'https://user:pass@logs.heroku.com/sessions/abc?srv=1&token=s3cret&page=2',
      'https://[SCRUBBED]@logs.heroku.com/sessions/abc?srv=1&token=[SCRUBBED]&page=2',
    ],
    [
      'https://user:pass@example.com/sso?SAMLResponse=abc&nonce=xyz&page=2',
      'https://[SCRUBBED]@example.com/sso?SAMLResponse=[SCRUBBED]&nonce=[SCRUBBED]&page=2',
    ],
    [
      'https://api.heroku.com/apps?page=2',
      'https://api.heroku.com/apps?page=2',
    ],
    ['/apps?token=x', '/apps?token=[SCRUBBED]'],
    [
      'https://api.example.com/v1/HRKU-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/x',
      'https://api.example.com/v1/[SCRUBBED]/x',
    ],
    [
      'postgres://u:p@ec2-1-2-3-4.compute-1.amazonaws.com:5432/d',
      'postgres://[SCRUBBED]@ec2-1-2-3-4.compute-1.amazonaws.com:5432/d',
    ],
  ])('%j', (input, expected) => {
    expect(withCredentials(input)).toBe(expected);
  });

  it('is frozen', () => {
    expect(Object.isFrozen(URL_RULE)).toBe(true);
    expect(URL_RULE.name).toBe('url');
  });
});

describe('URL_RULE with a PEM key', () => {
  const pem = [
    '-----BEGIN RSA ',
    'PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w\nq7BFUvzbody2ndLine==\n',
    '-----END RSA ',
    'PRIVATE KEY-----',
  ].join('');

  it.each([
    ['URL_RULE first', [URL_RULE, ...CREDENTIAL_PATTERNS]],
    ['URL_RULE last', [...CREDENTIAL_PATTERNS, URL_RULE]],
  ])('leaves the key to CREDENTIAL_PATTERNS with %s', (_label, patterns) => {
    const { text, count } = new Scrubber({ patterns }).scrubText(
      `private_key=${pem}\nNEXT=1`
    );
    expect(text).toBe(
      'private_key=-----BEGIN RSA PRIVATE KEY-----[SCRUBBED]\nNEXT=1'
    );
    expect(count).toBe(1);
  });

  it('replaces a value up to a key', () => {
    expect(urlOnly(`?token=abc-----BEGIN RSA PRIVATE KEY-----`)).toBe(
      '?token=[SCRUBBED]-----BEGIN RSA PRIVATE KEY-----'
    );
  });
});
