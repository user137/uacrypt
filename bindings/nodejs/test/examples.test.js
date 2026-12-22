'use strict';

/** Every script in examples/ runs, and the files keys-and-files.js makes work in the real uacrypt (T-349). */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const EXAMPLES = path.resolve(__dirname, '..', 'examples');
const TARGET = path.resolve(__dirname, '..', '..', '..', 'target');
const uacrypt = ['debug', 'release']
  .flatMap((profile) => ['uacrypt.exe', 'uacrypt'].map((name) => path.join(TARGET, profile, name)))
  .find((p) => fs.existsSync(p));

function runExample(name, ...args) {
  return spawnSync(process.execPath, [path.join(EXAMPLES, name), ...args], { encoding: 'utf8' });
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dstu-node-examples-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

for (const name of fs.readdirSync(EXAMPLES).filter((n) => n.endsWith('.js'))) {
  test(`examples/${name} runs`, () => {
    const result = runExample(name);
    assert.strictEqual(result.status, 0, result.stderr);
  });
}

test('uacrypt accepts the files of keys-and-files.js', {
  skip: !uacrypt && !process.env.CI ? 'uacrypt binary not built (cargo build -p uacrypt)' : false,
}, (t) => {
  assert.ok(uacrypt, 'CI must build uacrypt first');
  const cwd = tempDir(t);
  const example = runExample('keys-and-files.js', cwd);
  assert.strictEqual(example.status, 0, example.stderr);

  const run = (line) => execFileSync(uacrypt, line.split(' '), { cwd });
  fs.writeFileSync(path.join(cwd, 'pw.txt'), 'correct horse battery staple\n');
  run('decrypt --key symmetric.key --in report.enc --out report.1');
  run('decrypt --passphrase-file pw.txt --in report.pass --out report.2');
  run('box-open --key box-secret.key --in report.box --out report.3');
  run('verify --key sign-public.key --in report.bin --sig report.sig');

  const report = fs.readFileSync(path.join(cwd, 'report.bin'));
  for (const name of ['report.1', 'report.2', 'report.3', 'report.from-pass', 'report.from-box']) {
    assert.ok(fs.readFileSync(path.join(cwd, name)).equals(report), name);
  }
  assert.deepStrictEqual(fs.readdirSync(cwd).filter((n) => n.endsWith('.part')), []);
  if (process.platform !== 'win32') {
    for (const name of ['symmetric.key', 'report.from-pass']) {
      assert.strictEqual(fs.statSync(path.join(cwd, name)).mode & 0o777, 0o600, name);
    }
  }
});

for (const name of ['symmetric.key', 'report.from-pass.part']) {
  test(`keys-and-files.js never replaces ${name}`, (t) => {
    const file = path.join(tempDir(t), name);
    fs.writeFileSync(file, 'already here');
    assert.notStrictEqual(runExample('keys-and-files.js', path.dirname(file)).status, 0);
    assert.strictEqual(fs.readFileSync(file, 'utf8'), 'already here');
  });
}
