import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  decryptVaultPayload,
  deriveKey,
  encryptVaultPayload,
  redactSecretText,
  validateMasterPassword,
  withTempKeyFile,
  zeroBuffer,
} from '../lib/crypto.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

test('encrypt/decrypt roundtrip and tamper detection (ciphertext, tag, AAD)', async () => {
  const salt = crypto.randomBytes(32);
  const key = await deriveKey('SuperSecret#1234', salt, FAST_KDF);
  const wrongKey = await deriveKey('WrongPassword#99', salt, FAST_KDF);

  const payload = { schemaVersion: 1, sshHosts: [{ id: '1', password: 'p1' }], accounts: [] };
  const env = encryptVaultPayload(payload, key, { saltBuf: salt, kdf: FAST_KDF });

  const out = decryptVaultPayload(env, key);
  assert.deepEqual(out, payload);

  // Wrong key rejected
  assert.throws(() => decryptVaultPayload(env, wrongKey), (err) => err.code === 'AUTH_INVALID_PASSWORD');

  // Tampered ciphertext rejected
  const badCt = { ...env, ciphertext: Buffer.from('tampered').toString('base64') };
  assert.throws(() => decryptVaultPayload(badCt, key), (err) => err.code === 'AUTH_INVALID_PASSWORD');

  // Tampered AAD (salt changed) rejected
  const badSalt = { ...env, salt: crypto.randomBytes(32).toString('base64') };
  assert.throws(() => decryptVaultPayload(badSalt, key), (err) => err.code === 'AUTH_INVALID_PASSWORD');

  zeroBuffer(key);
  assert.equal(key.every((b) => b === 0), true);
});

test('validateMasterPassword rejects weak or invalid inputs', () => {
  assert.throws(() => validateMasterPassword('short'), (err) => err.code === 'AUTH_WEAK_MASTER_PASSWORD');
  assert.throws(() => validateMasterPassword('abc\0defgh'), (err) => err.code === 'AUTH_INVALID_MASTER_PASSWORD');
  assert.equal(validateMasterPassword('ValidPass123!'), 'ValidPass123!');
});

test('withTempKeyFile writes 0600 file and cleans up even on error', async () => {
  let capturedPath = '';
  await withTempKeyFile('-----BEGIN TEST KEY-----\nabc\n-----END TEST KEY-----', async (p) => {
    capturedPath = p;
    assert.equal(fs.existsSync(p), true);
    assert.match(fs.readFileSync(p, 'utf8'), /BEGIN TEST KEY/);
    if (process.platform !== 'win32') {
      const mode = fs.statSync(p).mode & 0o777;
      assert.equal(mode, 0o600);
    }
  });
  assert.equal(fs.existsSync(capturedPath), false);
  assert.equal(fs.existsSync(path.dirname(capturedPath)), false);

  let errPath = '';
  await assert.rejects(
    withTempKeyFile('secret-key-body', async (p) => {
      errPath = p;
      throw new Error('boom');
    }),
    /boom/,
  );
  assert.equal(fs.existsSync(errPath), false);
});

test('redactSecretText removes all sensitive substrings', () => {
  const out = redactSecretText('auth failed for pass=MySecret99 and tok=Tok_ABC', ['MySecret99', 'Tok_ABC']);
  assert.equal(out.includes('MySecret99'), false);
  assert.equal(out.includes('Tok_ABC'), false);
  assert.equal(out, 'auth failed for pass=[REDACTED] and tok=[REDACTED]');
});
