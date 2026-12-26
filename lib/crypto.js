import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const VAULT_ENVELOPE_VERSION = 1;
export const DEFAULT_KDF_PARAMS = Object.freeze({
  name: 'scrypt',
  N: 32768,
  r: 8,
  p: 1,
  keyLen: 32,
  maxmem: 64 * 1024 * 1024,
});

export function createAuthError(code, message, statusCode = 400) {
  const err = new Error(message);
  err.code = code;
  err.statusCode = statusCode;
  return err;
}

export function validateMasterPassword(password) {
  if (typeof password !== 'string') {
    throw createAuthError('AUTH_INVALID_MASTER_PASSWORD', '主密码必须为字符串');
  }
  if (password.includes('\0')) {
    throw createAuthError('AUTH_INVALID_MASTER_PASSWORD', '主密码不能包含空字节');
  }
  if (password.length < 8) {
    throw createAuthError('AUTH_WEAK_MASTER_PASSWORD', '主密码长度至少为 8 位');
  }
  if (password.length > 256) {
    throw createAuthError('AUTH_INVALID_MASTER_PASSWORD', '主密码长度不能超过 256 位');
  }
  return password;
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

function buildEnvelopeAad(version, kdf, saltB64) {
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

export function encryptVaultPayload(payloadObj, keyBuf, { saltBuf, kdf = DEFAULT_KDF_PARAMS } = {}) {
  if (!Buffer.isBuffer(keyBuf) || keyBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的加密密钥长度', 500);
  }
  const normKdf = normalizeKdfParams(kdf);
  const salt = Buffer.isBuffer(saltBuf) ? saltBuf : crypto.randomBytes(32);
  const saltB64 = salt.toString('base64');
  const iv = crypto.randomBytes(12);
  const aad = buildEnvelopeAad(VAULT_ENVELOPE_VERSION, normKdf, saltB64);

  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aad);
  const plaintextBuf = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  let encrypted;
  try {
    encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  } finally {
    plaintextBuf.fill(0);
  }
  const tag = cipher.getAuthTag();

  return {
    version: VAULT_ENVELOPE_VERSION,
    cipher: 'aes-256-gcm',
    kdf: {
      name: normKdf.name,
      N: normKdf.N,
      r: normKdf.r,
      p: normKdf.p,
      keyLen: normKdf.keyLen,
    },
    salt: saltB64,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

export function decryptVaultPayload(envelope, keyBuf) {
  if (!envelope || typeof envelope !== 'object') {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库文件格式无效', 500);
  }
  if (envelope.version !== VAULT_ENVELOPE_VERSION || envelope.cipher !== 'aes-256-gcm') {
    throw createAuthError('AUTH_CORRUPT_VAULT', '不支持的凭据库版本或加密算法', 500);
  }
  if (!Buffer.isBuffer(keyBuf) || keyBuf.length !== 32) {
    throw createAuthError('AUTH_INTERNAL', '无效的解密密钥长度', 500);
  }

  const normKdf = normalizeKdfParams(envelope.kdf);
  const saltB64 = String(envelope.salt || '');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const tag = Buffer.from(String(envelope.tag || ''), 'base64');
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  if (iv.length !== 12 || tag.length !== 16 || !saltB64) {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库加密信封字段不完整', 500);
  }

  const aad = buildEnvelopeAad(envelope.version, normKdf, saltB64);
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  let plaintextBuf;
  try {
    plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw createAuthError('AUTH_INVALID_PASSWORD', '主密码错误或凭据库已被篡改', 401);
  }

  try {
    return JSON.parse(plaintextBuf.toString('utf8'));
  } catch {
    throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库明文内容损坏', 500);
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
