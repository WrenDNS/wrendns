// SPDX-License-Identifier: Apache-2.0
// REQ: API-906 (T31.23, ADR-1121): Zero-dependency JSON Schema Draft 2020-12 validator for
// validating all Contract v1 schemas and live conformance stub payloads.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

function jsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function matchesType(value, expected) {
  const actual = jsonType(value);
  const allowed = Array.isArray(expected) ? expected : [expected];
  return allowed.some((t) => t === actual || (t === 'number' && actual === 'integer'));
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) return a.length === b.length && a.every((v, i) => deepEqual(v, b[i]));
  if (typeof a === 'object') {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && deepEqual(a[k], b[k]));
  }
  return false;
}

function resolveRef(root, ref) {
  if (!ref.startsWith('#/')) throw new Error(`Only local #/ refs are supported: ${ref}`);
  const parts = ref
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = root;
  for (const p of parts) {
    if (!cur || typeof cur !== 'object' || !Object.hasOwn(cur, p)) {
      throw new Error(`Unresolved $ref ${ref}`);
    }
    cur = cur[p];
  }
  return cur;
}

export function validateSchema(schema, value, { root = schema, path = '$' } = {}) {
  const errors = [];
  const fail = (msg) => errors.push(`${path}: ${msg}`);

  if (schema === true) return errors;
  if (schema === false) {
    fail('value disallowed by false schema');
    return errors;
  }

  if (schema.$ref) {
    const target = resolveRef(root, schema.$ref);
    errors.push(...validateSchema(target, value, { root, path }));
  }

  if (schema.type !== undefined && !matchesType(value, schema.type)) {
    fail(`expected type ${JSON.stringify(schema.type)}, got ${jsonType(value)}`);
    return errors;
  }

  if (Object.hasOwn(schema, 'const') && !deepEqual(value, schema.const)) {
    fail(`expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }

  if (schema.enum !== undefined && !schema.enum.some((v) => deepEqual(v, value))) {
    fail(`value ${JSON.stringify(value)} not in enum`);
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      fail(`string length ${value.length} < minLength ${schema.minLength}`);
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      fail(`string length ${value.length} > maxLength ${schema.maxLength}`);
    }
    if (schema.pattern !== undefined) {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) fail(`string ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      fail(`number ${value} < minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      fail(`number ${value} > maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      fail(`array length ${value.length} < minItems ${schema.minItems}`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      fail(`array length ${value.length} > maxItems ${schema.maxItems}`);
    }
    if (schema.items !== undefined) {
      for (let i = 0; i < value.length; i++) {
        errors.push(...validateSchema(schema.items, value[i], { root, path: `${path}[${i}]` }));
      }
    }
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const keys = Object.keys(value);
    if (schema.minProperties !== undefined && keys.length < schema.minProperties) {
      fail(`object has ${keys.length} properties < minProperties ${schema.minProperties}`);
    }
    if (schema.maxProperties !== undefined && keys.length > schema.maxProperties) {
      fail(`object has ${keys.length} properties > maxProperties ${schema.maxProperties}`);
    }
    if (schema.required) {
      for (const req of schema.required) {
        if (!Object.hasOwn(value, req)) fail(`missing required property "${req}"`);
      }
    }
    const props = schema.properties || {};
    for (const k of keys) {
      if (Object.hasOwn(props, k)) {
        errors.push(...validateSchema(props[k], value[k], { root, path: `${path}.${k}` }));
      } else if (schema.additionalProperties === false) {
        fail(`unexpected property "${k}"`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        errors.push(...validateSchema(schema.additionalProperties, value[k], { root, path: `${path}.${k}` }));
      }
    }
  }

  if (schema.allOf) {
    for (const sub of schema.allOf) {
      errors.push(...validateSchema(sub, value, { root, path }));
    }
  }

  if (schema.anyOf) {
    const matched = schema.anyOf.some((sub) => validateSchema(sub, value, { root, path }).length === 0);
    if (!matched) fail('value failed all branches of anyOf');
  }

  if (schema.oneOf) {
    const matches = schema.oneOf.filter((sub) => validateSchema(sub, value, { root, path }).length === 0);
    if (matches.length !== 1) fail(`expected exactly 1 oneOf match, got ${matches.length}`);
  }

  if (schema.not) {
    if (validateSchema(schema.not, value, { root, path }).length === 0) {
      fail('value matched disallowed "not" schema');
    }
  }

  if (schema.if) {
    const condOk = validateSchema(schema.if, value, { root, path }).length === 0;
    if (condOk && schema.then) {
      errors.push(...validateSchema(schema.then, value, { root, path }));
    } else if (!condOk && schema.else) {
      errors.push(...validateSchema(schema.else, value, { root, path }));
    }
  }

  return errors;
}

export function loadSchemas(schemaDir) {
  const names = [
    'manifest',
    'health',
    'revoke',
    'messages',
    'ticket-claims',
    'assertion-claims',
    'pairing-bundle',
    'self',
    'keys',
    'ended-sessions',
    'endpoints',
    'node-facts',
    'edge-facts',
  ];
  const map = {};
  for (const name of names) {
    map[name] = JSON.parse(readFileSync(join(schemaDir, `${name}.schema.json`), 'utf8'));
  }
  return map;
}

export function assertValid(schema, value, label = 'value', root = schema) {
  const errs = validateSchema(schema, value, { root });
  if (errs.length > 0) {
    throw new Error(`Schema validation failed for ${label}:\n  - ${errs.join('\n  - ')}`);
  }
}
