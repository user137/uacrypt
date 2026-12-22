'use strict';

/**
 * T-335/D-276: this binding against the shared API spec (crates/dstu-core/tests/vectors/api/):
 * every operation and constant exists under its spec name, every old name still works but emits
 * a DeprecationWarning, and every behavior case gives the spec's outcome and error category
 * (docs/api-spec.md). Mirrors bindings/python/tests/test_api_spec.py.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const dstu = require('../js/index.js');

const SPEC = path.resolve(__dirname, '..', '..', '..', 'crates', 'dstu-core', 'tests', 'vectors', 'api');
const OPS = JSON.parse(fs.readFileSync(path.join(SPEC, 'operations.json'), 'utf8'));
const CASES = JSON.parse(fs.readFileSync(path.join(SPEC, 'behavior.json'), 'utf8')).cases;
const NAMES = new Map(OPS.operations.map((op) => [op.id, op.names.nodejs]));

// docs/api-spec.md: the `code` each error category carries in Node.js.
const CATEGORY = { argument: 'ERR_DSTU_ARGUMENT', crypto: 'ERR_DSTU_CRYPTO', state: 'ERR_DSTU_STATE' };

function resolve(name) {
  let obj = dstu;
  for (const part of name.split('.')) {
    // An instance method or getter lives on the class prototype; read it without invoking it.
    const own = Object.getOwnPropertyDescriptor(obj, part) ?? Object.getOwnPropertyDescriptor(obj.prototype ?? {}, part);
    assert.notEqual(own, undefined, name);
    obj = own.get ?? own.value;
  }
  return obj;
}

test('every operation exists', () => {
  for (const [id, name] of NAMES) {
    assert.equal(typeof resolve(name), 'function', `${id}: ${name}`);
  }
});

test('every constant has the spec value', () => {
  for (const c of OPS.constants) {
    assert.equal(dstu[c.names.nodejs], c.value, c.id);
  }
});

test('every old name still resolves and warns', (t) => {
  const warn = t.mock.method(process, 'emitWarning', () => {});
  for (const alias of OPS.deprecated_aliases.nodejs) {
    const before = warn.mock.callCount();
    assert.notEqual(dstu[alias.old], undefined, alias.old);
    assert.ok(warn.mock.callCount() > before, `${alias.old} did not warn`);
    const message = String(warn.mock.calls.at(-1).arguments[0]);
    assert.match(message, new RegExp(alias.new.split('.').at(-1)), alias.old);
  }
});

function arg(spec, saved) {
  const [kind, value] = Object.entries(spec)[0];
  switch (kind) {
    case 'hex': return Buffer.from(value, 'hex');
    case 'fill': return Buffer.alloc(value[1], value[0]);
    case 'ref': return saved.get(value);
    case 'flip': {
      const b = Buffer.from(saved.get(value));
      b[spec.at < 0 ? b.length + spec.at : spec.at] ^= 1;
      return b;
    }
    case 'append': return Buffer.concat([saved.get(value), Buffer.from(spec.hex, 'hex')]);
    case 'int': return value;
    case 'utf8': return Buffer.from(value, 'utf8');
    case 'text': return value;
    case 'tag': return dstu[`SECRETSTREAM_TAG_${value.toUpperCase()}`];
    default: throw new Error(`unknown argument kind ${kind}`);
  }
}

for (const c of CASES) {
  test(`behavior: ${c.name}`, () => {
    const saved = new Map();
    for (const step of c.steps) {
      const name = NAMES.get(step.op);
      const target = step.on === undefined ? null : saved.get(step.on);
      const member = name.split('.').at(-1);
      let fn;
      if (target === null) fn = resolve(name);
      else if (typeof target[member] === 'function') fn = target[member].bind(target);
      else fn = () => target[member]; // a getter such as `header`: reading it is the call
      const args = step.args.map((a) => arg(a, saved));
      const call = () => (step.op.endsWith('.new') ? new fn(...args) : fn(...args));
      const [kind, want] = Object.entries(step.expect)[0];
      if (kind === 'error') {
        assert.throws(call, (e) => e.code === CATEGORY[want], `${step.op} should fail with ${want}`);
        continue;
      }
      const got = call();
      if (kind === 'returns') assert.equal(got, want);
      else if (kind === 'equals') assert.deepEqual(Buffer.from(got), arg(want, saved));
      else if (kind === 'not_equals') assert.notDeepEqual(Buffer.from(got), arg(want, saved));
      else if (kind === 'length') assert.equal(got.length, want);
      else assert.equal(kind, 'ok', 'unknown expectation');
      if (step.save) saved.set(step.save, got);
    }
  });
}

test('every old name is typed as @deprecated, every factory is typed', () => {
  const typings = fs.readFileSync(path.join(__dirname, '..', 'js', 'index.d.ts'), 'utf8');
  for (const alias of OPS.deprecated_aliases.nodejs) {
    const decl = new RegExp(`/\\*\\* @deprecated[^\\n]*\\*/\\nexport declare (?:function|const|class) ${alias.old}\\b`);
    assert.match(typings, decl, alias.old);
  }
  for (const name of NAMES.values()) {
    const [cls, method] = name.split('.');
    if (cls.startsWith('SecretStream') && method?.startsWith('for')) {
      assert.match(typings, new RegExp(`static ${method}\\(`), name);
    }
  }
});
