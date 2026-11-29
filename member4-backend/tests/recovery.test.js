import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isRecoveryToken } from '../src/services/auth/supabaseAuth.js';

const NOW = 1_800_000_000;
const jwt = (payload) => `x.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
const amr = (method, iat = NOW - 60) => jwt({ amr: [{ method, timestamp: iat }], iat });

test('email-link sessions may set a password: recovery, and invite/signup confirmations', () => {
  for (const m of ['recovery', 'otp', 'invite', 'email/signup', 'magiclink']) assert.equal(isRecoveryToken(amr(m), NOW), true, m);
});

test('ordinary sign-ins, stale links and garbage may not', () => {
  assert.equal(isRecoveryToken(amr('password'), NOW), false);
  assert.equal(isRecoveryToken(amr('oauth'), NOW), false);
  assert.equal(isRecoveryToken(amr('recovery', NOW - 2 * 3600), NOW), false);
  assert.equal(isRecoveryToken(jwt({ iat: NOW }), NOW), false);
  assert.equal(isRecoveryToken('not-a-jwt', NOW), false);
});
