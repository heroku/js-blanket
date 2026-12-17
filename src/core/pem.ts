/**
 * The BEGIN or END line of a PEM private key: PKCS#1, PKCS#8, encrypted, EC,
 * OpenSSH or PGP.
 */
export function pemLine(kind: 'BEGIN' | 'END'): string {
  return String.raw`-----${kind} (?:[A-Z\d]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----`;
}

/**
 * The BEGIN line of a PEM private key. A value from that line on is left to
 * the PEM pattern in CREDENTIAL_PATTERNS, which replaces the body and END
 * line across newlines; a rule that reads one line, or up to a space, would
 * replace only part of the BEGIN line and let the body through.
 */
const PEM_HEADER = new RegExp(pemLine('BEGIN'), 'y');

/**
 * Where a PEM BEGIN line starts in `text[start, end)`, or -1. Only the value
 * is searched, so the cost stays linear in the length of the text.
 */
export function pemStart(text: string, start: number, end: number): number {
  const window = text.slice(start, end);
  for (
    let at = window.indexOf('-----BEGIN');
    at !== -1;
    at = window.indexOf('-----BEGIN', at + 1)
  ) {
    PEM_HEADER.lastIndex = start + at;
    if (PEM_HEADER.test(text)) {
      return start + at;
    }
  }
  return -1;
}

/**
 * `replace(text[start, end))`, except that a PEM private key in it, from its
 * BEGIN line on, is kept for CREDENTIAL_PATTERNS to replace, with the
 * whitespace and quotes before it. The BEGIN line is looked for in the text,
 * since it can run past the end of an unquoted value.
 */
export function replaceBeforePem(
  text: string,
  start: number,
  end: number,
  replace: (secret: string) => string
): string {
  const pem = pemStart(text, start, end);
  if (pem === -1) {
    return replace(text.slice(start, end));
  }
  const before = text.slice(start, pem);
  const secret = before.replace(/[\s"']+$/, '');
  return (
    (secret ? replace(secret) : '') +
    before.slice(secret.length) +
    text.slice(pem, end)
  );
}
