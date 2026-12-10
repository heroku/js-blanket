// Load every entry point in the package's exports map from the built dist,
// once with require (CJS) and once with import (ESM), and run a scrub through
// the main entry point. Run after `pnpm run build`.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');

for (const subpath of Object.keys(pkg.exports)) {
  if (subpath === './package.json') continue;
  const specifier = pkg.name + subpath.slice(1);
  const cjs = require(specifier);
  const esm = await import(specifier);
  assert.ok(Object.keys(cjs).length > 0, `require('${specifier}') is empty`);
  assert.ok(Object.keys(esm).length > 0, `import('${specifier}') is empty`);
}

for (const [format, mod] of [
  ['cjs', require(pkg.name)],
  ['esm', await import(pkg.name)],
]) {
  const { data } = new mod.Scrubber({ fields: ['password'] }).scrub({
    password: 'hunter2',
  });
  assert.equal(data.password, '[SCRUBBED]', `${format}: password not scrubbed`);
}

console.log('dist loads as CJS and ESM');
