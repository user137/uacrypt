'use strict';

/**
 * The package's TypeScript entry point: `package.json` `types` names a shipped file that re-exports
 * the napi-generated typings (so their `@deprecated` tags and constants reach TypeScript users,
 * T-334) and declares every pure-JS export of js/secretstream.js. Structural checks here;
 * typecheck/consumer.ts is type-checked by `tsc --strict` in `npm run lint` (T-336).
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

test('package.json names a shipped typings file', () => {
  assert.equal(pkg.types, 'js/index.d.ts');
  assert.ok(fs.existsSync(path.join(ROOT, pkg.types)));
  assert.ok(pkg.files.some((entry) => pkg.types.startsWith(entry)), 'types file must be in "files"');
});

test('the typings re-export the native ones and declare every stream class', () => {
  const typings = fs.readFileSync(path.join(ROOT, pkg.types), 'utf8');
  assert.match(typings, /export \* from '\.\.\/native\/index'/);
  for (const name of Object.keys(require('../js/secretstream.js'))) {
    assert.match(typings, new RegExp(`export declare class ${name}\\b`), name);
  }
});
