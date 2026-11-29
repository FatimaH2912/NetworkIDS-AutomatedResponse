// The dashboard's demo mode runs the same business logic as this API. The two copies
// (src/services here, member5-dashboard/shared there) must stay identical, or the demo and
// the real system behave differently. If this fails, copy the changed file across.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const dash = here('../../member5-dashboard/shared/');
// seed.js differs only in its import path (it lives in mock-data/ here).
const normalise = (s) => s.replace("'../src/services/constants.js'", "'./constants.js'");
const FILES = {
  'constants.js': '../src/services/constants.js',
  'rbac.js': '../src/services/rbac.js',
  'validate.js': '../src/services/validate.js',
  'net.js': '../src/services/net.js',
  'services.js': '../src/services/services.js',
  'memoryStore.js': '../mock-data/memoryStore.js',
  'seed.js': '../mock-data/seed.js',
};

test('shared business logic matches member5-dashboard/shared', { skip: !existsSync(dash) && 'dashboard folder not present' }, () => {
  for (const [name, mine] of Object.entries(FILES)) {
    assert.equal(normalise(readFileSync(here(mine), 'utf8')), readFileSync(`${dash}${name}`, 'utf8'), `${name} differs from member5-dashboard/shared/${name}`);
  }
});
