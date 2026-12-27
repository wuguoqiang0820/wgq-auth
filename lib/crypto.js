import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const VAULT_FORMAT = 'wgq-dsh-auth-vault';
export const VAULT_ENVELOPE_VERSION = 2;
export const VAULT_LEGACY_VERSION = 1;
export const HKDF_VAULT_INFO = 'wgq-dsh-auth:vault-v2:enc';
export const HKDF_SEAL_INFO_PREFIX = 'wgq-dsh-auth:local-seal-v2:';

/**
 * Strong memory-hard KDF parameters (scrypt N=65536, r=8, p=1 => 64 MiB work factor).
 */
export const DEFAULT_KDF_PARAMS = Object.freeze({
  name: 'scrypt',
  N: 65536,
  r: 8,
  p: 1,
  keyLen: 32,
  maxmem: 128 * 1024 * 1024,
});

const PASSPHRASE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

export function createAuthError(code, message, statusCode = 400, details = undefined) {
  const err = new Error(message);
  err.code = code;
  err.statusCode = statusCode;
  if (details !== undefined) err.details = details;
  return err;
}

export function validateVaultPassphrase(passphrase) {
  if (typeof passphrase !== 'string') {
    throw createAuthError('AUTH_INVALID_PASSPHRASE', '加密口令必须为字符串');
  }
  if (passphrase.includes('\0')) {
    throw createAuthError('AUTH_INVALID_PASSPHRASE', '加密口令不能包含空字节');
  }
  if (passphrase.length < 8) {
    throw createAuthError('AUTH_WEAK_PASSPHRASE', '加密口令长度至少为 8 位');
  }
  if (passphrase.length > 256) {
    throw createAuthError('AUTH_INVALID_PASSPHRASE', '加密口令长度不能超过 256 位');
  }
  return passphrase;
}

/**
 * Backward-compatible alias for validateVaultPassphrase.
 */
export function validateMasterPassword(password) {
  try {
    return validateVaultPassphrase(password);
  } catch (err) {
    if (err.code === 'AUTH_WEAK_PASSPHRASE') {
      throw createAuthError('AUTH_WEAK_MASTER_PASSWORD', '加密口令长度至少为 8 位');
    }
    throw createAuthError('AUTH_INVALID_MASTER_PASSWORD', err.message);
  }
}

/**
 * Generate a CSPRNG high-entropy human-copyable passphrase (~140 bits entropy).
 * Format: XXXXXX-XXXXXX-XXXXXX-XXXXXX
 */
export function generateStrongPassphrase() {
  const groups = [];
  const alphabetLen = PASSPHRASE_ALPHABET.length;
  for (let g = 0; g < 4; g += 1) {
    let part = '';
    while (part.length < 6) {
      const byte = crypto.randomBytes(1)[0];
      const limit = Math.floor(256 / alphabetLen) * alphabetLen;
      if (byte >= limit) continue;
      part += PASSPHRASE_ALPHABET[byte % alphabetLen];
    }
    groups.push(part);
  }
  return groups.join('-');
}

export function hashTokenFingerprint(token) {
  return crypto.createHash('sha256').update(String(token || ''), 'utf8').digest('hex');
}

/**
 * Safe non-secret masked preview for display in UI (never returns raw tokens).
 */
export function maskSecretPreview(secret) {
  const s = String(secret || '').trim();
  if (!s) return '';
  if (s.length < 12) return '••••••••';
  const prefixMatch = s.match(/^(github_pat_|gh[pousr]_)/);
  if (prefixMatch && s.length >= prefixMatch[1].length + 8) {
    return `${prefixMatch[1]}••••${s.slice(-4)}`;
  }
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

export function normalizeKdfParams(input = {}) {
  const N = Number(input.N) || DEFAULT_KDF_PARAMS.N;
  const r = Number(input.r) || DEFAULT_KDF_PARAMS.r;
  const p = Number(input.p) || DEFAULT_KDF_PARAMS.p;
  const keyLen = Number(input.keyLen) || DEFAULT_KDF_PARAMS.keyLen;
  if (N < 1024 || (N & (N - 1)) !== 0) {
    throw createAuthError('AUTH_CORRUPT_VAULT', '无效的 scrypt N 参数', 500);
  }
  if (r < 1 || r > 64 || p < 1 || p > 16 || keyLen !== 32) {
    throw createAuthError('AUTH_CORRUPT_VAULT', '无效的 scrypt 参数', 500);
  }
  const minMem = Math.max(DEFAULT_KDF_PARAMS.maxmem, 128 * N * r * 2);
  return { name: 'scrypt', N, r, p, keyLen, maxmem: minMem };
}

export function deriveKey(password, saltBuf, kdfInput = DEFAULT_KDF_PARAMS) {
  const kdf = normalizeKdfParams(kdfInput);
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      saltBuf,
      kdf.keyLen,
      { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: kdf.maxmem },
      (err, derived) => {
        if (err) reject(err);
        else resolve(derived);
      },
    );
  });
}

function deriveV2Subkey(masterKeyBuf, saltBuf) {
  const raw = crypto.hkdfSync('sha256', masterKeyBuf, saltBuf, Buffer.from(HKDF_VAULT_INFO, 'utf8'), 32);
  return Buffer.from(raw);
}

function normalizeAadMeta(input = {}) {
  const rev = Number(input?.revision);
  return {
    schemaVersion: Number(input?.schemaVersion) || 2,
    revision: Number.isInteger(rev) && rev >= 0 ? rev : 0,
    accountTag: typeof input?.accountTag === 'string' ? input.accountTag.slice(0, 64) : '',
  };
}

function buildV1EnvelopeAad(version, kdf, saltB64) {
  return Buffer.from(
    JSON.stringify({
      version,
      cipher: 'aes-256-gcm',
      kdf: {
        name: kdf.name,
        N: kdf.N,
        r: kdf.r,
        p: kdf.p,
        keyLen: kdf.keyLen,
      },
      salt: saltB64,
    }),
    'utf8',
  );
}

function buildV2EnvelopeAad(kdf, saltB64, aadMeta) {
  return Buffer.from(
    JSON.stringify({
      format: VAULT_FORMAT,
      version: VAULT_ENVELOPE_VERSION,
      cipher: 'aes-256-gcm',
      kdf: {
        name: kdf.name,
        N: kdf.N,
        r: kdf.r,
        p: kdf.p,
        keyLen: kdf.keyLen,
      },
      keyWrap: {
        alg: 'hkdf-sha256',
        info: HKDF_VAULT_INFO,
      },
      salt: saltB64,
      aadMeta,
    }),
    'utf8',
  );
}

/**
 * Encrypt vault payload into a strongly authenticated v2 envelope:
 * scrypt(passphrase, salt) -> HKDF-SHA256 subkey -> AES-256-GCM with full header AAD.
 */
export function encryptVaultPayload(payloadObj, keyBuf, { saltBuf, kdf = DEFAULT_KDF_PARAMS, aadMeta = {} } = {}) {
  if (!Buffer.isBuffer(keyBuf) || keyBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的加密密钥长度', 500);
  }
  const normKdf = normalizeKdfParams(kdf);
  const salt = Buffer.isBuffer(saltBuf) ? saltBuf : crypto.randomBytes(32);
  const saltB64 = salt.toString('base64');
  const iv = crypto.randomBytes(12);
  const cleanMeta = normalizeAadMeta({
    schemaVersion: payloadObj?.schemaVersion || 2,
    revision: payloadObj?.revision ?? aadMeta.revision ?? 0,
    accountTag: aadMeta.accountTag || '',
  });
  const aad = buildV2EnvelopeAad(normKdf, saltB64, cleanMeta);
  const encKey = deriveV2Subkey(keyBuf, salt);

  const plaintextBuf = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  let encrypted;
  let tag;
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
    cipher.setAAD(aad);
    encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    tag = cipher.getAuthTag();
  } finally {
    plaintextBuf.fill(0);
    encKey.fill(0);
  }

  return {
    format: VAULT_FORMAT,
    version: VAULT_ENVELOPE_VERSION,
    cipher: 'aes-256-gcm',
    kdf: {
      name: normKdf.name,
      N: normKdf.N,
      r: normKdf.r,
      p: normKdf.p,
      keyLen: normKdf.keyLen,
    },
    keyWrap: {
      alg: 'hkdf-sha256',
      info: HKDF_VAULT_INFO,
    },
    salt: saltB64,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    aadMeta: cleanMeta,
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Decrypt both v2 (HKDF-SHA256 + AES-256-GCM) and legacy v1 vault envelopes.
 */
export function decryptVaultPayload(envelope, keyBuf) {
  if (!envelope || typeof envelope !== 'object') {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库文件格式无效', 500);
  }
  const version = envelope.version;
  if ((version !== VAULT_ENVELOPE_VERSION && version !== VAULT_LEGACY_VERSION) || envelope.cipher !== 'aes-256-gcm') {
    throw createAuthError('AUTH_CORRUPT_VAULT', '不支持的凭据库版本或加密算法', 500);
  }
  if (!Buffer.isBuffer(keyBuf) || keyBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的解密密钥长度', 500);
  }

  const normKdf = normalizeKdfParams(envelope.kdf);
  const saltB64 = String(envelope.salt || '');
  const saltBuf = Buffer.from(saltB64, 'base64');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const tag = Buffer.from(String(envelope.tag || ''), 'base64');
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  if (iv.length !== 12 || tag.length !== 16 || !saltB64 || saltBuf.length < 16) {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库加密信封字段不完整', 500);
  }

  let aad;
  let decKey = keyBuf;
  let shouldZeroDecKey = false;

  if (version === VAULT_ENVELOPE_VERSION) {
    if (envelope.format !== VAULT_FORMAT || envelope.keyWrap?.alg !== 'hkdf-sha256') {
      throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库 v2 头部校验失败', 500);
    }
    const cleanMeta = normalizeAadMeta(envelope.aadMeta);
    aad = buildV2EnvelopeAad(normKdf, saltB64, cleanMeta);
    decKey = deriveV2Subkey(keyBuf, saltBuf);
    shouldZeroDecKey = true;
  } else {
    aad = buildV1EnvelopeAad(version, normKdf, saltB64);
  }

  let plaintextBuf;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', decKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw createAuthError('AUTH_INVALID_PASSWORD', '加密口令错误或凭据库已被篡改', 401);
  } finally {
    if (shouldZeroDecKey) decKey.fill(0);
  }

  try {
    return JSON.parse(plaintextBuf.toString('utf8'));
  } catch {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库明文内容损坏', 500);
  } finally {
    plaintextBuf.fill(0);
  }
}

/**
 * Seal local account secrets (GitHub PAT, vault passphrase) bound strictly to `accountKey`
 * so switching DSH accounts or tampering cannot unseal another account's local credentials.
 */
export function sealLocalSecretPayload(payloadObj, sealRootBuf, accountKey) {
  if (!Buffer.isBuffer(sealRootBuf) || sealRootBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的本地封装根密钥', 500);
  }
  const cleanAccount = String(accountKey || '').trim();
  if (!cleanAccount) {
    throw createAuthError('AUTH_DSH_ACCOUNT_REQUIRED', '缺少 DSH 账号身份标识', 401);
  }
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const info = Buffer.from(`${HKDF_SEAL_INFO_PREFIX}${cleanAccount}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sealRootBuf, salt, info, 32));
  const aad = Buffer.from(
    JSON.stringify({
      purpose: 'wgq-dsh-auth-local-seal',
      version: 2,
      accountKey: cleanAccount,
      salt: salt.toString('base64'),
    }),
    'utf8',
  );
  const plaintextBuf = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  let encrypted;
  let tag;
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    tag = cipher.getAuthTag();
  } finally {
    plaintextBuf.fill(0);
    key.fill(0);
  }

  return {
    purpose: 'wgq-dsh-auth-local-seal',
    version: 2,
    cipher: 'aes-256-gcm',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

export function unsealLocalSecretPayload(envelope, sealRootBuf, accountKey) {
  if (!envelope || typeof envelope !== 'object' || envelope.purpose !== 'wgq-dsh-auth-local-seal' || envelope.version !== 2) {
    throw createAuthError('AUTH_SEAL_CORRUPT', '本地加密凭据格式无效', 500);
  }
  if (!Buffer.isBuffer(sealRootBuf) || sealRootBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的本地封装根密钥', 500);
  }
  const cleanAccount = String(accountKey || '').trim();
  if (!cleanAccount) {
    throw createAuthError('AUTH_DSH_ACCOUNT_REQUIRED', '缺少 DSH 账号身份标识', 401);
  }
  const salt = Buffer.from(String(envelope.salt || ''), 'base64');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const tag = Buffer.from(String(envelope.tag || ''), 'base64');
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) {
    throw createAuthError('AUTH_SEAL_CORRUPT', '本地加密凭据字段不完整', 500);
  }

  const info = Buffer.from(`${HKDF_SEAL_INFO_PREFIX}${cleanAccount}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sealRootBuf, salt, info, 32));
  const aad = Buffer.from(
    JSON.stringify({
      purpose: 'wgq-dsh-auth-local-seal',
      version: 2,
      accountKey: cleanAccount,
      salt: envelope.salt,
    }),
    'utf8',
  );

  let plaintextBuf;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw createAuthError('AUTH_SEAL_DECRYPT_FAILED', '当前 DSH 账号无法解封该本地凭据', 401);
  } finally {
    key.fill(0);
  }

  try {
    return JSON.parse(plaintextBuf.toString('utf8'));
  } catch {
    throw createAuthError('AUTH_SEAL_CORRUPT', '本地加密凭据内容损坏', 500);
  } finally {
    plaintextBuf.fill(0);
  }
}

export function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

/**
 * Write a private key PEM to a 0600 temp file inside a 0700 temp directory,
 * invoke `fn(keyPath)`, and guarantee overwrite-and-delete cleanup in finally.
 */
export async function withTempKeyFile(privateKeyPem, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-key-'));
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // Windows chmod is best-effort
  }
  const keyFile = path.join(dir, 'id_key');
  const normalized = `${String(privateKeyPem || '').replace(/\r\n/g, '\n').trimEnd()}\n`;
  const keyBuf = Buffer.from(normalized, 'utf8');
  try {
    fs.writeFileSync(keyFile, keyBuf, { mode: 0o600 });
    return await fn(keyFile);
  } finally {
    keyBuf.fill(0);
    try {
      const stat = fs.statSync(keyFile);
      if (stat.size > 0) {
        fs.writeFileSync(keyFile, Buffer.alloc(stat.size, 0), { mode: 0o600 });
      }
      fs.unlinkSync(keyFile);
    } catch {
      // ignore cleanup errors
    }
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  }
}

export function redactSecretText(text, secrets = []) {
  let out = String(text ?? '');
  if (!out) return '';
  for (const raw of secrets) {
    const s = String(raw || '');
    if (s.length >= 3) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out;
}
