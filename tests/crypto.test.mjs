import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  DEFAULT_KDF_PARAMS,
  decryptVaultPayload,
  deriveKey,
  encryptVaultPayload,
  generateStrongPassphrase,
  maskSecretPreview,
  redactSecretText,
  sealLocalSecretPayload,
  unsealLocalSecretPayload,
  validateMasterPassword,
  validateVaultPassphrase,
  VAULT_ENVELOPE_VERSION,
  VAULT_FORMAT,
  withTempKeyFile,
  zeroBuffer,
} from '../lib/crypto.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

test('v2 encrypt/decrypt roundtrip with HKDF-SHA256 + AES-256-GCM and tamper detection', async () => {
  const salt = crypto.randomBytes(32);
  const key = await deriveKey('SuperSecret#1234', salt, FAST_KDF);
  const wrongKey = await deriveKey('WrongPassword#99', salt, FAST_KDF);

  const payload = { schemaVersion: 2, revision: 3, sshHosts: [{ id: '1', password: 'SecretPassValue#99' }], accounts: [] };
  const env = encryptVaultPayload(payload, key, {
    saltBuf: salt,
    kdf: FAST_KDF,
    aadMeta: { schemaVersion: 2, revision: 3, accountTag: 'acct-abc' },
  });

  assert.equal(env.format, VAULT_FORMAT);
  assert.equal(env.version, VAULT_ENVELOPE_VERSION);
  assert.equal(env.keyWrap.alg, 'hkdf-sha256');
  assert.equal(JSON.stringify(env).includes('SecretPassValue#99'), false);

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

  // Tampered aadMeta (revision modified) rejected
  const badMeta = { ...env, aadMeta: { ...env.aadMeta, revision: 99 } };
  assert.throws(() => decryptVaultPayload(badMeta, key), (err) => err.code === 'AUTH_INVALID_PASSWORD');

  zeroBuffer(key);
  assert.equal(key.every((b) => b === 0), true);
});

test('decryptVaultPayload stays backward-compatible with legacy v1 envelopes for migration', async () => {
  const salt = crypto.randomBytes(32);
  const key = await deriveKey('LegacyMaster#2025', salt, FAST_KDF);
  const iv = crypto.randomBytes(12);
  const saltB64 = salt.toString('base64');
  const aad = Buffer.from(JSON.stringify({
    version: 1,
    cipher: 'aes-256-gcm',
    kdf: FAST_KDF,
    salt: saltB64,
  }), 'utf8');
  const payload = { schemaVersion: 1, sshHosts: [{ id: 'old1', host: '1.2.3.4', password: 'oldpw' }], accounts: [] };
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')), cipher.final()]);
  const legacyEnv = {
    version: 1,
    cipher: 'aes-256-gcm',
    kdf: FAST_KDF,
    salt: saltB64,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ct.toString('base64'),
  };

  const decrypted = decryptVaultPayload(legacyEnv, key);
  assert.deepEqual(decrypted, payload);
});

test('DSH-account-bound local seal/unseal isolates secrets across DSH accounts', () => {
  const rootKey = crypto.randomBytes(32);
  const secretObj = { githubToken: 'github_pat_11ABCDEF1234567890', vaultPassphrase: 'VaultPhrase#888' };

  const sealed = sealLocalSecretPayload(secretObj, rootKey, 'dsh:https://platform.deepseek.com:user_A');
  assert.equal(JSON.stringify(sealed).includes('github_pat_11ABCDEF'), false);
  assert.equal(JSON.stringify(sealed).includes('VaultPhrase#888'), false);

  const opened = unsealLocalSecretPayload(sealed, rootKey, 'dsh:https://platform.deepseek.com:user_A');
  assert.deepEqual(opened, secretObj);

  // Different DSH account CANNOT unseal Account A's local secrets
  assert.throws(
    () => unsealLocalSecretPayload(sealed, rootKey, 'dsh:https://platform.deepseek.com:user_B'),
    (err) => err.code === 'AUTH_SEAL_DECRYPT_FAILED',
  );
});

test('validateVaultPassphrase, generateStrongPassphrase, and maskSecretPreview', () => {
  assert.throws(() => validateVaultPassphrase('short'), (err) => err.code === 'AUTH_WEAK_PASSPHRASE');
  assert.throws(() => validateMasterPassword('short'), (err) => err.code === 'AUTH_WEAK_MASTER_PASSWORD');
  assert.throws(() => validateMasterPassword('abc\0defgh'), (err) => err.code === 'AUTH_INVALID_MASTER_PASSWORD');
  assert.equal(validateMasterPassword('ValidPass123!'), 'ValidPass123!');

  const p1 = generateStrongPassphrase();
  const p2 = generateStrongPassphrase();
  assert.match(p1, /^[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{6}$/);
  assert.notEqual(p1, p2);

  assert.equal(maskSecretPreview('github_pat_11ABCDEFGH9999XYZ1'), 'github_pat_••••XYZ1');
  assert.equal(maskSecretPreview('ghp_1234567890abcdefWXYZ'), 'ghp_••••WXYZ');
  assert.equal(maskSecretPreview('short'), '••••••••');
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

test('production DEFAULT_KDF_PARAMS (scrypt N=65536) derives and roundtrips v2 envelope cleanly', async () => {
  const salt = crypto.randomBytes(32);
  const key = await deriveKey('ProductionStrongPass#2026', salt, DEFAULT_KDF_PARAMS);
  try {
    const payload = { schemaVersion: 2, revision: 1, sshHosts: [], accounts: [] };
    const env = encryptVaultPayload(payload, key, { saltBuf: salt, kdf: DEFAULT_KDF_PARAMS });
    assert.equal(env.kdf.N, 65536);
    assert.deepEqual(decryptVaultPayload(env, key), payload);
  } finally {
    zeroBuffer(key);
  }
});
