import crypto from 'node:crypto';
import { appendAuditEntry } from './audit-log.js';
import {
  createAuthError,
  DEFAULT_KDF_PARAMS,
  decryptVaultPayload,
  deriveKey,
  encryptVaultPayload,
  validateMasterPassword,
  zeroBuffer,
} from './crypto.js';
import {
  buildAccountRecord,
  buildSshHostRecord,
  defaultVaultData,
  normalizeVaultData,
  readPolicy,
  readVaultEnvelope,
  vaultFileExists,
  writePolicy,
  writeVaultEnvelope,
} from './vault-store.js';

const MAX_FAILED_ATTEMPTS = 5;
const BASE_BACKOFF_MS = 30 * 1000;
const MAX_BACKOFF_MS = 5 * 60 * 1000;

export class VaultSessionManager {
  constructor(options = {}) {
    this.storeOpts = {
      dataDir: options.dataDir,
      env: options.env,
      homeDir: options.homeDir,
    };
    this.kdfParams = options.kdfParams || DEFAULT_KDF_PARAMS;
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : () => {};
    this.onInventoryChange = typeof options.onInventoryChange === 'function' ? options.onInventoryChange : () => {};

    // Closure-like private fields kept off external prototypes
    this._keyBuf = null;
    this._saltBuf = null;
    this._kdf = null;
    this._data = null;
    this._expiresAt = null;
    this._lockTimer = null;
    this._failedAttempts = 0;
    this._backoffUntil = 0;
  }

  _clearTimer() {
    if (this._lockTimer) {
      clearTimeout(this._lockTimer);
      this._lockTimer = null;
    }
  }

  _scheduleAutoLock() {
    this._clearTimer();
    if (!this._keyBuf) return;
    const policy = readPolicy(this.storeOpts);
    const ttlMs = policy.autoLockMinutes * 60 * 1000;
    this._expiresAt = this.now() + ttlMs;
    this._lockTimer = setTimeout(() => {
      this.lock('timeout');
    }, ttlMs);
    if (typeof this._lockTimer.unref === 'function') {
      this._lockTimer.unref();
    }
  }

  _checkExpiry() {
    if (this._keyBuf && this._expiresAt !== null && this.now() >= this._expiresAt) {
      this.lock('timeout');
    }
  }

  _emitState() {
    try {
      this.onStateChange(this.getStatus());
    } catch {
      // isolate listener errors
    }
  }

  _emitInventory(kind) {
    try {
      this.onInventoryChange({ kind });
    } catch {
      // isolate listener errors
    }
  }

  getPolicy() {
    return readPolicy(this.storeOpts);
  }

  updatePolicy(patch) {
    const next = writePolicy(patch, this.storeOpts);
    this._checkExpiry();
    if (this._keyBuf) {
      this._scheduleAutoLock();
      this._emitState();
    }
    appendAuditEntry({
      action: 'policy.update',
      purpose: 'update-policy',
      ok: true,
    }, this.storeOpts);
    return next;
  }

  getStatus() {
    this._checkExpiry();
    const initialized = vaultFileExists(this.storeOpts);
    const unlocked = Boolean(this._keyBuf && this._data);
    const state = !initialized ? 'uninitialized' : (unlocked ? 'unlocked' : 'locked');
    const nowMs = this.now();
    const backoffRemainingMs = this._backoffUntil > nowMs ? this._backoffUntil - nowMs : 0;

    return {
      version: 1,
      state,
      unlocked,
      expiresAt: unlocked ? this._expiresAt : null,
      backoffRemainingMs,
      counts: unlocked
        ? {
            ssh: this._data.sshHosts.length,
            account: this._data.accounts.length,
          }
        : null,
      policy: readPolicy(this.storeOpts),
    };
  }

  touch() {
    this._checkExpiry();
    if (!this._keyBuf) return;
    const policy = readPolicy(this.storeOpts);
    if (policy.lockOnIdle) {
      this._scheduleAutoLock();
    }
  }

  requireUnlocked() {
    this._checkExpiry();
    if (!vaultFileExists(this.storeOpts)) {
      throw createAuthError('AUTH_UNINITIALIZED', '凭据中心尚未初始化主密码', 409);
    }
    if (!this._keyBuf || !this._data) {
      throw createAuthError('AUTH_LOCKED', '凭据中心已锁定，请先登录解锁', 423);
    }
  }

  async initVault(masterPassword) {
    if (vaultFileExists(this.storeOpts)) {
      throw createAuthError('AUTH_ALREADY_INITIALIZED', '凭据中心已初始化，请直接输入主密码解锁', 409);
    }
    validateMasterPassword(masterPassword);
    const saltBuf = crypto.randomBytes(32);
    const keyBuf = await deriveKey(masterPassword, saltBuf, this.kdfParams);
    const initialData = defaultVaultData();
    const envelope = encryptVaultPayload(initialData, keyBuf, {
      saltBuf,
      kdf: this.kdfParams,
    });
    writeVaultEnvelope(envelope, this.storeOpts);

    this.lock('reinit', { silent: true });
    this._keyBuf = keyBuf;
    this._saltBuf = saltBuf;
    this._kdf = envelope.kdf;
    this._data = initialData;
    this._failedAttempts = 0;
    this._backoffUntil = 0;
    this._scheduleAutoLock();

    appendAuditEntry({ action: 'vault.init', purpose: 'initialize', ok: true }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  async unlock(masterPassword) {
    if (!vaultFileExists(this.storeOpts)) {
      throw createAuthError('AUTH_UNINITIALIZED', '凭据中心尚未初始化，请先设置主密码', 409);
    }
    const nowMs = this.now();
    if (this._backoffUntil > nowMs) {
      const waitSec = Math.ceil((this._backoffUntil - nowMs) / 1000);
      appendAuditEntry({
        action: 'vault.unlock',
        purpose: 'unlock',
        ok: false,
        errorCode: 'AUTH_RATE_LIMITED',
      }, this.storeOpts);
      throw createAuthError('AUTH_RATE_LIMITED', `密码错误次数过多，请在 ${waitSec} 秒后重试`, 429);
    }
    if (typeof masterPassword !== 'string' || !masterPassword) {
      throw createAuthError('AUTH_INVALID_PASSWORD', '请输入主密码', 400);
    }

    const envelope = readVaultEnvelope(this.storeOpts);
    const saltBuf = Buffer.from(String(envelope?.salt || ''), 'base64');
    if (saltBuf.length < 16) {
      throw createAuthError('AUTH_CORRUPT_VAULT', '凭据库 salt 无效', 500);
    }

    const derived = await deriveKey(masterPassword, saltBuf, envelope.kdf);
    let decrypted;
    try {
      decrypted = decryptVaultPayload(envelope, derived);
    } catch (err) {
      zeroBuffer(derived);
      this._failedAttempts += 1;
      if (this._failedAttempts >= MAX_FAILED_ATTEMPTS) {
        const exp = this._failedAttempts - MAX_FAILED_ATTEMPTS;
        const delay = Math.min(BASE_BACKOFF_MS * (2 ** exp), MAX_BACKOFF_MS);
        this._backoffUntil = this.now() + delay;
      }
      appendAuditEntry({
        action: 'vault.unlock',
        purpose: 'unlock',
        ok: false,
        errorCode: err.code || 'AUTH_INVALID_PASSWORD',
      }, this.storeOpts);
      throw err;
    }

    // Swap into memory cleanly
    this.lock('replace', { silent: true });
    this._keyBuf = derived;
    this._saltBuf = saltBuf;
    this._kdf = envelope.kdf;
    this._data = normalizeVaultData(decrypted);
    this._failedAttempts = 0;
    this._backoffUntil = 0;
    this._scheduleAutoLock();

    appendAuditEntry({ action: 'vault.unlock', purpose: 'unlock', ok: true }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  lock(reason = 'manual', { silent = false } = {}) {
    const wasUnlocked = Boolean(this._keyBuf || this._data);
    this._clearTimer();
    zeroBuffer(this._keyBuf);
    zeroBuffer(this._saltBuf);
    this._keyBuf = null;
    this._saltBuf = null;
    this._kdf = null;
    this._data = null;
    this._expiresAt = null;

    if (wasUnlocked && !silent) {
      appendAuditEntry({ action: 'vault.lock', purpose: reason, ok: true }, this.storeOpts);
      this._emitState();
    }
    return this.getStatus();
  }

  async changeMasterPassword(currentPassword, newPassword) {
    this.requireUnlocked();
    validateMasterPassword(newPassword);

    // Re-verify current password against stored envelope
    const envelope = readVaultEnvelope(this.storeOpts);
    const oldSalt = Buffer.from(String(envelope.salt || ''), 'base64');
    const verifyKey = await deriveKey(String(currentPassword || ''), oldSalt, envelope.kdf);
    try {
      decryptVaultPayload(envelope, verifyKey);
    } finally {
      zeroBuffer(verifyKey);
    }

    const nextSalt = crypto.randomBytes(32);
    const nextKey = await deriveKey(newPassword, nextSalt, this.kdfParams);
    const nextEnvelope = encryptVaultPayload(this._data, nextKey, {
      saltBuf: nextSalt,
      kdf: this.kdfParams,
    });
    writeVaultEnvelope(nextEnvelope, this.storeOpts);

    zeroBuffer(this._keyBuf);
    zeroBuffer(this._saltBuf);
    this._keyBuf = nextKey;
    this._saltBuf = nextSalt;
    this._kdf = nextEnvelope.kdf;
    this._scheduleAutoLock();

    appendAuditEntry({ action: 'vault.change-password', purpose: 'rotate-master-key', ok: true }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  getVaultDataSnapshot() {
    this.requireUnlocked();
    this.touch();
    return this._data;
  }

  _persist(nextData) {
    const envelope = encryptVaultPayload(nextData, this._keyBuf, {
      saltBuf: this._saltBuf,
      kdf: this._kdf || this.kdfParams,
    });
    writeVaultEnvelope(envelope, this.storeOpts);
    this._data = nextData;
    this.touch();
  }

  upsertSshHost(input, id = null) {
    this.requireUnlocked();
    const list = this._data.sshHosts.map((item) => ({ ...item }));
    const idx = id ? list.findIndex((x) => x.id === id) : -1;
    if (id && idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    const record = buildSshHostRecord(input, idx >= 0 ? list[idx] : null);
    if (record.isDefault) {
      for (const item of list) {
        if (item.id !== record.id) item.isDefault = false;
      }
    }
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    this._persist({ ...this._data, sshHosts: list });
    appendAuditEntry({
      action: idx >= 0 ? 'ssh.update' : 'ssh.create',
      profileKind: 'ssh',
      profileId: record.id,
      profileName: record.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('ssh');
    return record;
  }

  recordSshTestResult(id, probeResult) {
    this.requireUnlocked();
    const list = this._data.sshHosts.map((item) => ({ ...item }));
    const idx = list.findIndex((x) => x.id === id);
    if (idx < 0) return null;
    const prev = list[idx];
    const summaryParts = [];
    if (probeResult.remoteOs) summaryParts.push(probeResult.remoteOs);
    if (probeResult.remoteHostname) summaryParts.push(probeResult.remoteHostname);
    if (typeof probeResult.latencyMs === 'number') summaryParts.push(`${probeResult.latencyMs}ms`);
    const summaryText = probeResult.ok
      ? (summaryParts.join(' · ') || '连接成功')
      : String(probeResult.error || '连接失败').slice(0, 180);

    list[idx] = {
      ...prev,
      lastTestedAt: new Date().toISOString(),
      lastTestOk: Boolean(probeResult.ok),
      lastTestSummary: summaryText,
      knownHostFingerprint: prev.knownHostFingerprint || String(probeResult.fingerprint || ''),
      updatedAt: new Date().toISOString(),
    };
    this._persist({ ...this._data, sshHosts: list });
    this._emitInventory('ssh');
    return list[idx];
  }

  deleteSshHost(id) {
    this.requireUnlocked();
    const idx = this._data.sshHosts.findIndex((x) => x.id === id);
    if (idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    const removed = this._data.sshHosts[idx];
    const nextList = this._data.sshHosts.filter((x) => x.id !== id);
    this._persist({ ...this._data, sshHosts: nextList });
    appendAuditEntry({
      action: 'ssh.delete',
      profileKind: 'ssh',
      profileId: removed.id,
      profileName: removed.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('ssh');
    return removed;
  }

  upsertAccount(input, id = null) {
    this.requireUnlocked();
    const list = this._data.accounts.map((item) => ({ ...item }));
    const idx = id ? list.findIndex((x) => x.id === id) : -1;
    if (id && idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到通用账号: ${id}`, 404);
    }
    const record = buildAccountRecord(input, idx >= 0 ? list[idx] : null);
    if (record.isDefault) {
      for (const item of list) {
        if (item.id !== record.id && item.service === record.service) {
          item.isDefault = false;
        }
      }
    }
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    this._persist({ ...this._data, accounts: list });
    appendAuditEntry({
      action: idx >= 0 ? 'account.update' : 'account.create',
      profileKind: 'account',
      profileId: record.id,
      profileName: record.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('account');
    return record;
  }

  deleteAccount(id) {
    this.requireUnlocked();
    const idx = this._data.accounts.findIndex((x) => x.id === id);
    if (idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到通用账号: ${id}`, 404);
    }
    const removed = this._data.accounts[idx];
    const nextList = this._data.accounts.filter((x) => x.id !== id);
    this._persist({ ...this._data, accounts: nextList });
    appendAuditEntry({
      action: 'account.delete',
      profileKind: 'account',
      profileId: removed.id,
      profileName: removed.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('account');
    return removed;
  }

  dispose() {
    this.lock('dispose', { silent: true });
  }
}
