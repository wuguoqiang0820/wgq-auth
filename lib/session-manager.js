/**
 * Login-free Vault Session Manager backed by Magpie-style
 * strongly encrypted GitHub Private Repository sync & one-click DSH restore.
 *
 * Security invariants:
 * - Zero login wall inside the plugin: once mounted, simply configure your GitHub Private Repo,
 *   PAT Token, and strong encryption passphrase to unlock cloud sync, injection & restore.
 * - Credentials & environment snapshots stored in GitHub are ALWAYS strongly encrypted
 *   (scrypt N=65536 + HKDF-SHA256 + AES-256-GCM + AAD) and enforced to reside in a PRIVATE repo.
 * - Local cached GitHub PAT & vault passphrase are sealed with AES-256-GCM on disk (`0600`).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { appendAuditEntry } from './audit-log.js';
import {
  discoverLocalSshKeys,
  inspectPrivateKeyMetadata,
  readLocalSshKeyFile,
  restoreSshKeyToLocal,
  validateKeyFilename,
} from './ssh-keys.js';
import {
  applySshConfigSync,
  generateSshKeyPair,
  planSshConfigSync,
} from './ssh-ops.js';
import {
  authorizePublicKeyOnHost,
  probeSshConnection,
  validateOpenSshPublicKey,
} from './ssh-probe.js';
import {
  createAuthError,
  DEFAULT_KDF_PARAMS,
  decryptVaultPayload,
  deriveKey,
  encryptVaultPayload,
  generateStrongPassphrase,
  maskSecretPreview,
  validateVaultPassphrase,
  zeroBuffer,
} from './crypto.js';
import {
  BOOTSTRAP_INSTALL_CMD,
  buildRestorePlan,
  captureDshEnvironment,
  CONFIG_SNAPSHOT_FILE,
  executeDshRestore,
  listDshBackups,
  PLUGINS_SNAPSHOT_FILE,
  rollbackDshBackup,
} from './dsh-environment.js';
import {
  createPrivateRepo,
  DEFAULT_GITHUB_API_BASE,
  DEFAULT_VAULT_BRANCH,
  DEFAULT_VAULT_FILE_PATH,
  inspectGitHubTarget,
  mergeVaultData,
  parseGitHubRepoInput,
  pullEncryptedVault,
  pushEncryptedVault,
  validateApiBaseUrl,
  validateBranchName,
  validateProxyUrl,
  validateVaultFilePath,
} from './github-sync.js';
import {
  accountHashOf,
  deriveSiblingVaultPath,
  resolveAccountEnvStatePath,
  resolveDataDir,
} from './paths.js';
import {
  accountVaultFileExists,
  buildAccountRecord,
  buildSshHostRecord,
  buildSshKeyRecord,
  defaultVaultData,
  findDuplicateSshHost,
  findLinkedSshKey,
  legacyVaultFileExists,
  LOCAL_WORKSPACE_KEY,
  migratePreviousDshAccountToLocalDefault,
  normalizeVaultData,
  readAccountSecretsSealed,
  readAccountSyncConfig,
  readAccountVaultEnvelope,
  readPolicy,
  readVaultEnvelope,
  resolveEffectiveSshHost,
  resolveSealRootKey,
  writeAccountSecretsSealed,
  writeAccountSyncConfig,
  writeAccountVaultEnvelope,
  writePolicy,
} from './vault-store.js';

const PLUGIN_SHARD_FORMAT = 'wgq-dsh-auth-plugin-shard';
const RESERVED_SHARD_NAMESPACES = new Set(['vault', 'plugins', 'config']);
const SHARD_NAMESPACE_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const MAX_PLUGIN_SHARD_BYTES = 4 * 1024 * 1024;

function normalizeShardNamespace(raw) {
  const ns = String(raw || '').trim().toLowerCase();
  if (!SHARD_NAMESPACE_RE.test(ns)) {
    throw createAuthError('AUTH_INVALID_SHARD', '插件分片命名空间必须为 2-32 位小写字母、数字或连字符', 400);
  }
  if (RESERVED_SHARD_NAMESPACES.has(ns)) {
    throw createAuthError('AUTH_FORBIDDEN_SHARD', `保留分片命名空间不可被插件覆盖: ${ns}`, 403);
  }
  return ns;
}

export class VaultSessionManager {
  constructor(options = {}) {
    this.ctx = options.ctx || {};
    this.storeOpts = {
      dataDir: options.dataDir,
      dshHome: options.dshHome,
      env: options.env,
      homeDir: options.homeDir,
    };
    this.kdfParams = options.kdfParams || DEFAULT_KDF_PARAMS;
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : () => {};
    this.onInventoryChange = typeof options.onInventoryChange === 'function' ? options.onInventoryChange : () => {};
    this.envDeps = options.envDeps || {};
    this.githubDeps = {
      inspectGitHubTarget: options.githubDeps?.inspectGitHubTarget || inspectGitHubTarget,
      createPrivateRepo: options.githubDeps?.createPrivateRepo || createPrivateRepo,
      pullEncryptedVault: options.githubDeps?.pullEncryptedVault || pullEncryptedVault,
      pushEncryptedVault: options.githubDeps?.pushEncryptedVault || pushEncryptedVault,
    };

    // Single login-free local workspace key
    this._workspaceKey = LOCAL_WORKSPACE_KEY;

    // In-memory cryptographic session state (zeroed on lock / dispose)
    this._keyBuf = null;
    this._saltBuf = null;
    this._kdf = null;
    this._data = null;
    this._githubToken = '';
    this._vaultPassphrase = '';
    this._passphraseMode = 'auto';
    this._sealRootBuf = null;
    this._manuallyPaused = false;
    this._expiresAt = null;
    this._lockTimer = null;
    this._syncQueue = Promise.resolve();
    this._initPromise = null;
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
    if (!policy.autoLockMinutes || policy.autoLockMinutes <= 0) {
      this._expiresAt = null;
      return;
    }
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

  async _getSealRootKey() {
    if (Buffer.isBuffer(this._sealRootBuf) && this._sealRootBuf.length === 32) {
      return this._sealRootBuf;
    }
    const key = await resolveSealRootKey(this.ctx, this.storeOpts);
    this._sealRootBuf = key;
    return key;
  }

  _workspaceTag() {
    return accountHashOf(this._workspaceKey);
  }

  getGitHubSyncSummary() {
    const cfg = readAccountSyncConfig(this._workspaceKey, this.storeOpts);
    const configured = Boolean(cfg.owner && cfg.repo && cfg.hasToken && cfg.hasPassphrase);
    return {
      configured,
      ready: configured && Boolean(cfg.repoPrivateVerified),
      repoUrl: cfg.repoUrl || '',
      owner: cfg.owner || '',
      repo: cfg.repo || '',
      branch: cfg.branch || DEFAULT_VAULT_BRANCH,
      filePath: cfg.filePath || DEFAULT_VAULT_FILE_PATH,
      apiBaseUrl: cfg.apiBaseUrl || DEFAULT_GITHUB_API_BASE,
      proxy: cfg.proxy || '',
      autoSyncOnWrite: Boolean(cfg.autoSyncOnWrite),
      autoPullOnOpen: Boolean(cfg.autoPullOnOpen),
      githubLogin: cfg.githubLogin || '',
      tokenType: cfg.tokenType || '',
      tokenPreview: cfg.tokenPreview || '',
      hasToken: Boolean(cfg.hasToken),
      hasPassphrase: Boolean(cfg.hasPassphrase),
      passphraseMode: cfg.passphraseMode || 'auto',
      repoPrivateVerified: Boolean(cfg.repoPrivateVerified),
      remoteSha: cfg.remoteSha || '',
      remoteRevision: Number(cfg.remoteRevision || 0) || 0,
      localRevision: this._data ? Number(this._data.revision || 0) : 0,
      lastSyncAt: cfg.lastSyncAt || null,
      lastSyncDirection: cfg.lastSyncDirection || '',
      lastSyncOk: cfg.lastSyncOk ?? null,
      lastSyncError: cfg.lastSyncError || '',
      lastCommitSha: cfg.lastCommitSha || '',
      cipherInfo: 'scrypt (N=65536) + HKDF-SHA256 + AES-256-GCM + AAD',
    };
  }

  getLegacyVaultInfo() {
    const exists = legacyVaultFileExists(this.storeOpts);
    if (!exists) return { available: false, version: null, updatedAt: null };
    try {
      const env = readVaultEnvelope(this.storeOpts);
      return {
        available: Boolean(env && env.ciphertext),
        version: env?.version || 1,
        updatedAt: env?.updatedAt || null,
      };
    } catch {
      return { available: false, version: null, updatedAt: null };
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
    const unlocked = Boolean(this._keyBuf && this._data);
    const state = unlocked ? 'unlocked' : 'locked';
    const githubSync = this.getGitHubSyncSummary();

    return {
      version: 1,
      authMode: 'github-direct',
      state,
      unlocked,
      manuallyPaused: Boolean(this._manuallyPaused),
      expiresAt: unlocked ? this._expiresAt : null,
      counts: unlocked
        ? {
            ssh: this._data.sshHosts.length,
            account: this._data.accounts.length,
            sshKey: (this._data.sshKeys || []).length,
          }
        : null,
      githubSync: {
        configured: githubSync.configured,
        ready: githubSync.ready,
        repoUrl: githubSync.repoUrl,
        repoPrivateVerified: githubSync.repoPrivateVerified,
        lastSyncAt: githubSync.lastSyncAt,
        lastSyncOk: githubSync.lastSyncOk,
      },
      policy: readPolicy(this.storeOpts),
    };
  }

  touch() {
    this._checkExpiry();
    if (!this._keyBuf) return;
    const policy = readPolicy(this.storeOpts);
    if (policy.lockOnIdle && policy.autoLockMinutes > 0) {
      this._scheduleAutoLock();
    }
  }

  requireUnlocked() {
    this._checkExpiry();
    if (!this._keyBuf || !this._data) {
      throw createAuthError('AUTH_LOCKED', '凭据注入已暂停，请点击「恢复服务」以继续', 423);
    }
  }

  /**
   * Ensure local encrypted workspace is initialized and unlocked (zero login required!).
   * Respects explicit manual pause unless `force: true` is passed.
   */
  async ensureReady({ force = false } = {}) {
    this._checkExpiry();
    if (this._keyBuf && this._data) return this.getStatus();
    if (this._manuallyPaused && !force) return this.getStatus();
    if (this._initPromise) return this._initPromise;

    this._initPromise = this._loadWorkspace({ force })
      .finally(() => {
        this._initPromise = null;
      });
    return this._initPromise;
  }

  /**
   * Alias for explicitly activating/resuming the vault workspace (zero login required).
   */
  async authorize() {
    return this.ensureReady({ force: true });
  }

  async _loadWorkspace({ force = false } = {}) {
    if (force) this._manuallyPaused = false;
    const accountKey = this._workspaceKey;
    const sealRoot = await this._getSealRootKey();

    // Seamlessly carry over any previously configured DSH-account workspace on first upgrade
    try {
      migratePreviousDshAccountToLocalDefault(sealRoot, this.storeOpts);
    } catch {
      // non-fatal migration best-effort
    }

    let secrets = null;
    try {
      secrets = readAccountSecretsSealed(accountKey, sealRoot, this.storeOpts);
    } catch {
      secrets = null;
    }

    let vaultPassphrase = secrets?.vaultPassphrase || '';
    let githubToken = secrets?.githubToken || '';
    let passphraseMode = secrets?.passphraseMode || 'auto';

    if (!vaultPassphrase) {
      vaultPassphrase = generateStrongPassphrase();
      passphraseMode = 'auto';
      writeAccountSecretsSealed(accountKey, {
        githubToken,
        vaultPassphrase,
        passphraseMode,
      }, sealRoot, this.storeOpts);
      writeAccountSyncConfig(accountKey, {
        hasPassphrase: true,
        passphraseMode,
      }, this.storeOpts);
    }

    let keyBuf;
    let saltBuf;
    let kdf;
    let data;

    if (accountVaultFileExists(accountKey, this.storeOpts)) {
      const envelope = readAccountVaultEnvelope(accountKey, this.storeOpts);
      saltBuf = Buffer.from(String(envelope?.salt || ''), 'base64');
      if (saltBuf.length < 16) {
        throw createAuthError('AUTH_CORRUPT_VAULT', '本地加密凭据库 salt 无效', 500);
      }
      keyBuf = await deriveKey(vaultPassphrase, saltBuf, envelope.kdf || this.kdfParams);
      try {
        data = normalizeVaultData(decryptVaultPayload(envelope, keyBuf));
      } catch (err) {
        zeroBuffer(keyBuf);
        throw err;
      }
      kdf = envelope.kdf || this.kdfParams;
    } else {
      saltBuf = crypto.randomBytes(32);
      keyBuf = await deriveKey(vaultPassphrase, saltBuf, this.kdfParams);
      data = defaultVaultData();
      const envelope = encryptVaultPayload(data, keyBuf, {
        saltBuf,
        kdf: this.kdfParams,
        aadMeta: {
          schemaVersion: data.schemaVersion,
          revision: data.revision,
          accountTag: this._workspaceTag(),
        },
      });
      writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);
      kdf = envelope.kdf;
    }

    this._clearSecretsOnly();
    this._keyBuf = keyBuf;
    this._saltBuf = saltBuf;
    this._kdf = kdf;
    this._data = data;
    this._githubToken = githubToken;
    this._vaultPassphrase = vaultPassphrase;
    this._passphraseMode = passphraseMode;
    this._scheduleAutoLock();

    appendAuditEntry({
      action: 'vault.ready',
      purpose: force ? 'manual-resume' : 'auto-ready',
      ok: true,
    }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  _clearSecretsOnly() {
    this._clearTimer();
    zeroBuffer(this._keyBuf);
    zeroBuffer(this._saltBuf);
    this._keyBuf = null;
    this._saltBuf = null;
    this._kdf = null;
    this._data = null;
    this._githubToken = '';
    this._vaultPassphrase = '';
    this._expiresAt = null;
  }

  lock(reason = 'manual', { silent = false } = {}) {
    const wasUnlocked = Boolean(this._keyBuf || this._data);
    if (reason === 'manual' || reason === 'timeout') {
      this._manuallyPaused = true;
    }
    this._clearSecretsOnly();

    if (wasUnlocked && !silent) {
      appendAuditEntry({ action: 'vault.lock', purpose: reason, ok: true }, this.storeOpts);
      this._emitState();
    }
    return this.getStatus();
  }

  getVaultDataSnapshot() {
    this.requireUnlocked();
    this.touch();
    return this._data;
  }

  _persistLocal(nextData, { bumpRevision = true } = {}) {
    const accountKey = this._workspaceKey;
    const stamped = {
      ...nextData,
      schemaVersion: 2,
      revision: bumpRevision ? (Number(nextData.revision || 0) + 1) : Number(nextData.revision || 0),
      updatedAt: new Date().toISOString(),
    };
    const envelope = encryptVaultPayload(stamped, this._keyBuf, {
      saltBuf: this._saltBuf,
      kdf: this._kdf || this.kdfParams,
      aadMeta: {
        schemaVersion: stamped.schemaVersion,
        revision: stamped.revision,
        accountTag: this._workspaceTag(),
      },
    });
    writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);
    this._data = stamped;
    this.touch();
    return { data: stamped, envelope };
  }

  _enqueueSync(taskFn) {
    const next = this._syncQueue.then(taskFn, taskFn);
    this._syncQueue = next.catch(() => {});
    return next;
  }

  async _maybeAutoSyncAfterWrite() {
    const cfg = readAccountSyncConfig(this._workspaceKey, this.storeOpts);
    if (!cfg.autoSyncOnWrite || !cfg.owner || !cfg.repo || !cfg.repoPrivateVerified || !this._githubToken) {
      return { attempted: false };
    }
    try {
      const res = await this.syncWithGitHub({ mode: 'push' });
      return { attempted: true, ok: true, ...res };
    } catch (err) {
      return {
        attempted: true,
        ok: false,
        conflict: err?.code === 'AUTH_GITHUB_CONFLICT',
        code: err?.code || 'AUTH_GITHUB_ERROR',
        error: err?.message || String(err),
      };
    }
  }

  async testGitHubConnection(input = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const savedCfg = readAccountSyncConfig(this._workspaceKey, this.storeOpts);

    const repoUrl = input.repoUrl !== undefined && String(input.repoUrl).trim() !== ''
      ? String(input.repoUrl).trim()
      : savedCfg.repoUrl;
    const token = input.token !== undefined && String(input.token).trim() !== ''
      ? String(input.token).trim()
      : this._githubToken;
    const branch = input.branch !== undefined && String(input.branch).trim() !== ''
      ? String(input.branch).trim()
      : savedCfg.branch;
    const filePath = input.filePath !== undefined && String(input.filePath).trim() !== ''
      ? String(input.filePath).trim()
      : savedCfg.filePath;
    const apiBaseUrl = input.apiBaseUrl !== undefined && String(input.apiBaseUrl).trim() !== ''
      ? String(input.apiBaseUrl).trim()
      : savedCfg.apiBaseUrl;
    const proxy = input.proxy !== undefined ? String(input.proxy).trim() : savedCfg.proxy;

    const result = await this.githubDeps.inspectGitHubTarget({
      repoUrl,
      token,
      branch,
      filePath,
      apiBaseUrl,
      proxy,
    });

    appendAuditEntry({
      action: 'github.test',
      purpose: result.repoUrl || repoUrl,
      profileName: result.githubLogin ? `@${result.githubLogin}` : '',
      ok: Boolean(result.ok),
      errorCode: result.errorCode || '',
    }, this.storeOpts);

    return result;
  }

  async createGitHubPrivateRepo(input = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const savedCfg = readAccountSyncConfig(this._workspaceKey, this.storeOpts);

    const repoUrl = input.repoUrl !== undefined && String(input.repoUrl).trim() !== ''
      ? String(input.repoUrl).trim()
      : savedCfg.repoUrl;
    const token = input.token !== undefined && String(input.token).trim() !== ''
      ? String(input.token).trim()
      : this._githubToken;
    const apiBaseUrl = input.apiBaseUrl !== undefined && String(input.apiBaseUrl).trim() !== ''
      ? String(input.apiBaseUrl).trim()
      : savedCfg.apiBaseUrl;
    const proxy = input.proxy !== undefined ? String(input.proxy).trim() : savedCfg.proxy;

    const created = await this.githubDeps.createPrivateRepo({
      repoUrl,
      token,
      apiBaseUrl,
      proxy,
    });

    appendAuditEntry({
      action: 'github.create-repo',
      purpose: created.repoUrl,
      profileName: `@${created.githubLogin}`,
      ok: true,
    }, this.storeOpts);

    return created;
  }

  async configureGitHub(input = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const accountKey = this._workspaceKey;
    const savedCfg = readAccountSyncConfig(accountKey, this.storeOpts);

    const repoUrlRaw = input.repoUrl !== undefined ? String(input.repoUrl).trim() : savedCfg.repoUrl;
    let parsedRepo = null;
    if (repoUrlRaw) {
      parsedRepo = parseGitHubRepoInput(repoUrlRaw);
    }

    const nextApiBase = validateApiBaseUrl(
      input.apiBaseUrl !== undefined && String(input.apiBaseUrl).trim() !== ''
        ? input.apiBaseUrl
        : (parsedRepo?.inferredApiBase || savedCfg.apiBaseUrl || DEFAULT_GITHUB_API_BASE),
    );
    const nextBranch = validateBranchName(
      input.branch !== undefined && String(input.branch).trim() !== ''
        ? input.branch
        : (savedCfg.branch || DEFAULT_VAULT_BRANCH),
    );
    const nextFilePath = validateVaultFilePath(
      input.filePath !== undefined && String(input.filePath).trim() !== ''
        ? input.filePath
        : (parsedRepo?.inlineFilePath || savedCfg.filePath || DEFAULT_VAULT_FILE_PATH),
    );
    const nextProxy = input.proxy !== undefined ? validateProxyUrl(input.proxy) : savedCfg.proxy;

    let nextToken = this._githubToken;
    if (input.clearToken === true) {
      nextToken = '';
    } else if (typeof input.token === 'string' && input.token.trim() !== '') {
      nextToken = input.token.trim();
    }

    let nextPassphrase = this._vaultPassphrase;
    let nextPassphraseMode = this._passphraseMode;
    let passphraseChanged = false;
    if (typeof input.passphrase === 'string' && input.passphrase !== '') {
      validateVaultPassphrase(input.passphrase);
      if (input.passphrase !== this._vaultPassphrase || this._passphraseMode !== 'user') {
        nextPassphrase = input.passphrase;
        nextPassphraseMode = 'user';
        passphraseChanged = true;
      }
    }

    if (parsedRepo && nextToken && nextPassphraseMode !== 'user' && !input.deferPassphraseToPull) {
      throw createAuthError(
        'AUTH_PASSPHRASE_REQUIRED',
        '绑定 GitHub 私有仓库前，请先设置强加密口令（或点击「随机生成强口令」并复制备份），以便在多设备间解密同步',
        400,
      );
    }

    const repoChanged = Boolean(
      parsedRepo
      && (parsedRepo.owner !== savedCfg.owner || parsedRepo.repo !== savedCfg.repo || nextBranch !== savedCfg.branch || nextFilePath !== savedCfg.filePath),
    );

    let verification = null;
    let repoPrivateVerified = repoChanged ? false : Boolean(savedCfg.repoPrivateVerified);
    let githubLogin = savedCfg.githubLogin;
    let tokenType = savedCfg.tokenType;
    let remoteSha = repoChanged ? '' : savedCfg.remoteSha;

    if (parsedRepo && nextToken && input.verify !== false) {
      verification = await this.githubDeps.inspectGitHubTarget({
        repoUrl: parsedRepo.repoUrl,
        token: nextToken,
        branch: nextBranch,
        filePath: nextFilePath,
        apiBaseUrl: nextApiBase,
        proxy: nextProxy,
      });
      if (verification.repoExists && verification.isPrivate === false) {
        throw createAuthError(
          'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
          verification.error || '安全拦截：不允许绑定公开 GitHub 仓库，请使用私有仓库',
          403,
        );
      }
      if (!verification.repoExists) {
        throw createAuthError(
          'AUTH_GITHUB_REPO_NOT_FOUND',
          `私有仓库 ${parsedRepo.fullName} 尚不存在，请先点击「一键创建私有仓库」或在 GitHub 上新建私库`,
          404,
        );
      }
      if (!verification.canPush) {
        throw createAuthError(
          'AUTH_GITHUB_NO_WRITE_PERMISSION',
          verification.error || '当前 GitHub Token 缺少写入权限（需要 Contents: Read and write）',
          403,
        );
      }
      repoPrivateVerified = true;
      githubLogin = verification.githubLogin || githubLogin;
      tokenType = verification.tokenType || tokenType;
      if (verification.remoteSha && !remoteSha) {
        remoteSha = verification.remoteSha;
      }
    }

    if (passphraseChanged && !input.skipLocalReencrypt) {
      const nextSalt = crypto.randomBytes(32);
      const nextKey = await deriveKey(nextPassphrase, nextSalt, this.kdfParams);
      const nextData = {
        ...this._data,
        revision: Number(this._data.revision || 0) + 1,
        updatedAt: new Date().toISOString(),
      };
      const envelope = encryptVaultPayload(nextData, nextKey, {
        saltBuf: nextSalt,
        kdf: this.kdfParams,
        aadMeta: {
          schemaVersion: nextData.schemaVersion,
          revision: nextData.revision,
          accountTag: this._workspaceTag(),
        },
      });
      writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);
      zeroBuffer(this._keyBuf);
      zeroBuffer(this._saltBuf);
      this._keyBuf = nextKey;
      this._saltBuf = nextSalt;
      this._kdf = envelope.kdf;
      this._data = nextData;
    }

    const sealRoot = await this._getSealRootKey();
    writeAccountSecretsSealed(accountKey, {
      githubToken: nextToken,
      vaultPassphrase: nextPassphrase,
      passphraseMode: nextPassphraseMode,
    }, sealRoot, this.storeOpts);

    this._githubToken = nextToken;
    this._vaultPassphrase = nextPassphrase;
    this._passphraseMode = nextPassphraseMode;

    writeAccountSyncConfig(accountKey, {
      repoUrl: parsedRepo ? parsedRepo.repoUrl : '',
      owner: parsedRepo ? parsedRepo.owner : '',
      repo: parsedRepo ? parsedRepo.repo : '',
      branch: nextBranch,
      filePath: nextFilePath,
      apiBaseUrl: nextApiBase,
      proxy: nextProxy,
      autoSyncOnWrite: typeof input.autoSyncOnWrite === 'boolean' ? input.autoSyncOnWrite : savedCfg.autoSyncOnWrite,
      autoPullOnOpen: typeof input.autoPullOnOpen === 'boolean' ? input.autoPullOnOpen : savedCfg.autoPullOnOpen,
      githubLogin: nextToken ? githubLogin : '',
      tokenType: nextToken ? tokenType : '',
      tokenPreview: nextToken ? maskSecretPreview(nextToken) : '',
      hasToken: Boolean(nextToken),
      hasPassphrase: Boolean(nextPassphrase),
      passphraseMode: nextPassphraseMode,
      repoPrivateVerified: Boolean(parsedRepo && nextToken && repoPrivateVerified),
      remoteSha: parsedRepo ? remoteSha : '',
      lastSyncError: '',
    }, this.storeOpts);

    appendAuditEntry({
      action: 'github.configure',
      purpose: parsedRepo ? parsedRepo.repoUrl : 'cleared',
      profileName: githubLogin ? `@${githubLogin}` : '',
      ok: true,
    }, this.storeOpts);

    this._emitState();
    return {
      githubSync: this.getGitHubSyncSummary(),
      verification,
    };
  }

  async rotateVaultPassphrase(newPassphrase) {
    await this.ensureReady();
    this.requireUnlocked();
    validateVaultPassphrase(newPassphrase);
    const accountKey = this._workspaceKey;

    const nextSalt = crypto.randomBytes(32);
    const nextKey = await deriveKey(newPassphrase, nextSalt, this.kdfParams);
    const nextData = {
      ...this._data,
      revision: Number(this._data.revision || 0) + 1,
      updatedAt: new Date().toISOString(),
    };
    const envelope = encryptVaultPayload(nextData, nextKey, {
      saltBuf: nextSalt,
      kdf: this.kdfParams,
      aadMeta: {
        schemaVersion: nextData.schemaVersion,
        revision: nextData.revision,
        accountTag: this._workspaceTag(),
      },
    });
    writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);

    const sealRoot = await this._getSealRootKey();
    writeAccountSecretsSealed(accountKey, {
      githubToken: this._githubToken,
      vaultPassphrase: newPassphrase,
      passphraseMode: 'user',
    }, sealRoot, this.storeOpts);

    zeroBuffer(this._keyBuf);
    zeroBuffer(this._saltBuf);
    this._keyBuf = nextKey;
    this._saltBuf = nextSalt;
    this._kdf = envelope.kdf;
    this._data = nextData;
    this._vaultPassphrase = newPassphrase;
    this._passphraseMode = 'user';

    writeAccountSyncConfig(accountKey, {
      hasPassphrase: true,
      passphraseMode: 'user',
    }, this.storeOpts);

    appendAuditEntry({
      action: 'vault.rotate-passphrase',
      purpose: 'reencrypt-v2',
      ok: true,
    }, this.storeOpts);

    const sync = await this._maybeAutoSyncAfterWrite();
    this._emitState();
    return {
      status: this.getStatus(),
      githubSync: this.getGitHubSyncSummary(),
      sync,
    };
  }

  async syncWithGitHub({ mode = 'sync', passphraseOverride = '' } = {}) {
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();
      const accountKey = this._workspaceKey;
      const cfg = readAccountSyncConfig(accountKey, this.storeOpts);

      if (!cfg.owner || !cfg.repo || !cfg.repoUrl) {
        throw createAuthError('AUTH_GITHUB_NOT_CONFIGURED', '请先配置 GitHub 私有仓库地址', 400);
      }
      if (!this._githubToken) {
        throw createAuthError('AUTH_GITHUB_TOKEN_REQUIRED', '请先配置 GitHub Token 授权', 400);
      }
      const effectivePassphrase = passphraseOverride ? validateVaultPassphrase(passphraseOverride) : this._vaultPassphrase;
      if (!effectivePassphrase) {
        throw createAuthError('AUTH_PASSPHRASE_REQUIRED', '请先设置仓库强加密口令', 400);
      }

      const ghArgs = {
        repoUrl: cfg.repoUrl,
        token: this._githubToken,
        branch: cfg.branch,
        filePath: cfg.filePath,
        apiBaseUrl: cfg.apiBaseUrl,
        proxy: cfg.proxy,
      };

      const recordSyncFail = (err) => {
        writeAccountSyncConfig(accountKey, {
          lastSyncOk: false,
          lastSyncError: String(err?.message || err).slice(0, 300),
        }, this.storeOpts);
        appendAuditEntry({
          action: `github.${mode}`,
          purpose: cfg.repoUrl,
          ok: false,
          errorCode: err?.code || 'AUTH_GITHUB_ERROR',
        }, this.storeOpts);
      };

      try {
        const applyDecryptedRemote = async (remoteEnv, remoteSha, mergedData = null) => {
          const remoteSalt = Buffer.from(String(remoteEnv.salt || ''), 'base64');
          const remoteKey = await deriveKey(effectivePassphrase, remoteSalt, remoteEnv.kdf || this.kdfParams);
          let decrypted;
          try {
            decrypted = normalizeVaultData(decryptVaultPayload(remoteEnv, remoteKey));
          } catch {
            zeroBuffer(remoteKey);
            throw createAuthError(
              'AUTH_INVALID_PASSWORD',
              '仓库加密口令无法解密远端 GitHub 密文（请确认与写入该私库时使用的加密口令一致）',
              401,
            );
          }

          if (mergedData) {
            zeroBuffer(remoteKey);
            const merged = mergeVaultData(mergedData, decrypted);
            const { data: saved, envelope } = this._persistLocal(merged, { bumpRevision: false });
            const pushed = await this.githubDeps.pushEncryptedVault({
              ...ghArgs,
              envelope,
              expectedSha: remoteSha,
              revision: saved.revision,
            });
            writeAccountSyncConfig(accountKey, {
              repoPrivateVerified: true,
              remoteSha: pushed.sha,
              remoteRevision: saved.revision,
              lastCommitSha: pushed.commitSha,
              lastSyncAt: new Date().toISOString(),
              lastSyncDirection: 'merge',
              lastSyncOk: true,
              lastSyncError: '',
            }, this.storeOpts);
            this._emitInventory('sync');
            return { direction: 'merge', sha: pushed.sha, commitSha: pushed.commitSha, revision: saved.revision };
          }

          writeAccountVaultEnvelope(accountKey, remoteEnv, this.storeOpts);
          zeroBuffer(this._keyBuf);
          zeroBuffer(this._saltBuf);
          this._keyBuf = remoteKey;
          this._saltBuf = remoteSalt;
          this._kdf = remoteEnv.kdf || this.kdfParams;
          this._data = decrypted;

          if (passphraseOverride && passphraseOverride !== this._vaultPassphrase) {
            const sealRoot = await this._getSealRootKey();
            writeAccountSecretsSealed(accountKey, {
              githubToken: this._githubToken,
              vaultPassphrase: effectivePassphrase,
              passphraseMode: 'user',
            }, sealRoot, this.storeOpts);
            this._vaultPassphrase = effectivePassphrase;
            this._passphraseMode = 'user';
          }

          writeAccountSyncConfig(accountKey, {
            repoPrivateVerified: true,
            hasPassphrase: true,
            passphraseMode: passphraseOverride ? 'user' : cfg.passphraseMode,
            remoteSha,
            remoteRevision: decrypted.revision,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'pull',
            lastSyncOk: true,
            lastSyncError: '',
          }, this.storeOpts);
          this._emitInventory('sync');
          return { direction: 'pull', sha: remoteSha, revision: decrypted.revision };
        };

        let result;

        if (mode === 'push') {
          const envelope = encryptVaultPayload(this._data, this._keyBuf, {
            saltBuf: this._saltBuf,
            kdf: this._kdf || this.kdfParams,
            aadMeta: {
              schemaVersion: this._data.schemaVersion,
              revision: this._data.revision,
              accountTag: this._workspaceTag(),
            },
          });
          writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);
          const pushed = await this.githubDeps.pushEncryptedVault({
            ...ghArgs,
            envelope,
            expectedSha: cfg.remoteSha || '',
            revision: this._data.revision,
          });
          writeAccountSyncConfig(accountKey, {
            repoPrivateVerified: true,
            remoteSha: pushed.sha,
            remoteRevision: this._data.revision,
            lastCommitSha: pushed.commitSha,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'push',
            lastSyncOk: true,
            lastSyncError: '',
          }, this.storeOpts);
          result = { direction: 'push', sha: pushed.sha, commitSha: pushed.commitSha, revision: this._data.revision };
        } else if (mode === 'force-push') {
          const remote = await this.githubDeps.pullEncryptedVault(ghArgs);
          const { data: saved, envelope } = this._persistLocal(this._data, { bumpRevision: true });
          const pushed = await this.githubDeps.pushEncryptedVault({
            ...ghArgs,
            envelope,
            expectedSha: remote.exists ? remote.sha : '',
            revision: saved.revision,
          });
          writeAccountSyncConfig(accountKey, {
            repoPrivateVerified: true,
            remoteSha: pushed.sha,
            remoteRevision: saved.revision,
            lastCommitSha: pushed.commitSha,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'push',
            lastSyncOk: true,
            lastSyncError: '',
          }, this.storeOpts);
          result = { direction: 'force-push', sha: pushed.sha, commitSha: pushed.commitSha, revision: saved.revision };
        } else if (mode === 'pull' || mode === 'force-pull') {
          const remote = await this.githubDeps.pullEncryptedVault(ghArgs);
          if (!remote.exists || !remote.envelope) {
            throw createAuthError('AUTH_GITHUB_REMOTE_EMPTY', `远端私有仓库中尚未存在 ${cfg.filePath}，可先点击「立即加密推送」初始化`, 404);
          }
          result = await applyDecryptedRemote(remote.envelope, remote.sha, null);
        } else if (mode === 'pull-if-newer') {
          const remote = await this.githubDeps.pullEncryptedVault(ghArgs);
          if (!remote.exists || !remote.envelope) {
            result = { direction: 'noop', sha: '', revision: this._data.revision };
          } else if (cfg.remoteSha && remote.sha === cfg.remoteSha) {
            writeAccountSyncConfig(accountKey, {
              repoPrivateVerified: true,
              lastSyncAt: new Date().toISOString(),
              lastSyncOk: true,
              lastSyncError: '',
            }, this.storeOpts);
            result = { direction: 'up-to-date', sha: remote.sha, revision: this._data.revision };
          } else {
            const localIsEmpty = this._data.sshHosts.length === 0 && this._data.accounts.length === 0 && this._data.revision === 0;
            result = await applyDecryptedRemote(remote.envelope, remote.sha, localIsEmpty ? null : this._data);
          }
        } else {
          const remote = await this.githubDeps.pullEncryptedVault(ghArgs);
          if (!remote.exists || !remote.envelope) {
            const { data: saved, envelope } = this._persistLocal(this._data, { bumpRevision: this._data.revision === 0 });
            const pushed = await this.githubDeps.pushEncryptedVault({
              ...ghArgs,
              envelope,
              expectedSha: '',
              revision: saved.revision,
            });
            writeAccountSyncConfig(accountKey, {
              repoPrivateVerified: true,
              remoteSha: pushed.sha,
              remoteRevision: saved.revision,
              lastCommitSha: pushed.commitSha,
              lastSyncAt: new Date().toISOString(),
              lastSyncDirection: 'push',
              lastSyncOk: true,
              lastSyncError: '',
            }, this.storeOpts);
            result = { direction: 'push', sha: pushed.sha, commitSha: pushed.commitSha, revision: saved.revision };
          } else if (cfg.remoteSha && remote.sha === cfg.remoteSha) {
            if (Number(this._data.revision || 0) > Number(cfg.remoteRevision || 0)) {
              const envelope = encryptVaultPayload(this._data, this._keyBuf, {
                saltBuf: this._saltBuf,
                kdf: this._kdf || this.kdfParams,
                aadMeta: {
                  schemaVersion: this._data.schemaVersion,
                  revision: this._data.revision,
                  accountTag: this._workspaceTag(),
                },
              });
              const pushed = await this.githubDeps.pushEncryptedVault({
                ...ghArgs,
                envelope,
                expectedSha: remote.sha,
                revision: this._data.revision,
              });
              writeAccountSyncConfig(accountKey, {
                repoPrivateVerified: true,
                remoteSha: pushed.sha,
                remoteRevision: this._data.revision,
                lastCommitSha: pushed.commitSha,
                lastSyncAt: new Date().toISOString(),
                lastSyncDirection: 'push',
                lastSyncOk: true,
                lastSyncError: '',
              }, this.storeOpts);
              result = { direction: 'push', sha: pushed.sha, commitSha: pushed.commitSha, revision: this._data.revision };
            } else {
              writeAccountSyncConfig(accountKey, {
                repoPrivateVerified: true,
                lastSyncAt: new Date().toISOString(),
                lastSyncDirection: 'up-to-date',
                lastSyncOk: true,
                lastSyncError: '',
              }, this.storeOpts);
              result = { direction: 'up-to-date', sha: remote.sha, revision: this._data.revision };
            }
          } else {
            const localIsEmpty = this._data.sshHosts.length === 0 && this._data.accounts.length === 0 && this._data.revision === 0;
            result = await applyDecryptedRemote(remote.envelope, remote.sha, localIsEmpty ? null : this._data);
          }
        }

        appendAuditEntry({
          action: `github.${result.direction}`,
          purpose: cfg.repoUrl,
          profileName: `rev ${result.revision ?? 0}`,
          ok: true,
        }, this.storeOpts);
        this._emitState();
        return {
          ...result,
          githubSync: this.getGitHubSyncSummary(),
        };
      } catch (err) {
        recordSyncFail(err);
        throw err;
      }
    });
  }

  async importLegacyV1Vault(masterPassword) {
    await this.ensureReady();
    this.requireUnlocked();
    if (!legacyVaultFileExists(this.storeOpts)) {
      throw createAuthError('AUTH_NOT_FOUND', '未发现旧版主密码凭据库文件', 404);
    }
    const legacyEnv = readVaultEnvelope(this.storeOpts);
    const saltBuf = Buffer.from(String(legacyEnv?.salt || ''), 'base64');
    if (saltBuf.length < 16) {
      throw createAuthError('AUTH_CORRUPT_VAULT', '旧版凭据库 salt 无效', 500);
    }
    const key = await deriveKey(String(masterPassword || ''), saltBuf, legacyEnv.kdf);
    let legacyData;
    try {
      legacyData = normalizeVaultData(decryptVaultPayload(legacyEnv, key));
    } finally {
      zeroBuffer(key);
    }

    const merged = mergeVaultData(this._data, legacyData);
    this._persistLocal(merged, { bumpRevision: false });

    appendAuditEntry({
      action: 'vault.import-legacy',
      purpose: `ssh:${legacyData.sshHosts.length},acc:${legacyData.accounts.length}`,
      ok: true,
    }, this.storeOpts);

    this._emitInventory('import-legacy');
    const sync = await this._maybeAutoSyncAfterWrite();
    this._emitState();

    return {
      importedSsh: legacyData.sshHosts.length,
      importedAccounts: legacyData.accounts.length,
      sync,
    };
  }

  _readEnvSyncState() {
    const base = {
      pluginsSha: '',
      configSha: '',
      pluginsRevision: 0,
      configRevision: 0,
      lastPushAt: null,
      lastRestoreAt: null,
      lastBackupId: '',
    };
    try {
      const dataDir = resolveDataDir(this.storeOpts.dataDir, this.storeOpts.env, this.storeOpts.homeDir);
      const file = resolveAccountEnvStatePath(dataDir, this._workspaceKey);
      if (!fs.existsSync(file)) return base;
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      return parsed && typeof parsed === 'object' ? { ...base, ...parsed } : base;
    } catch {
      return base;
    }
  }

  _writeEnvSyncState(patch = {}) {
    const next = { ...this._readEnvSyncState(), ...patch };
    const dataDir = resolveDataDir(this.storeOpts.dataDir, this.storeOpts.env, this.storeOpts.homeDir);
    const file = resolveAccountEnvStatePath(dataDir, this._workspaceKey);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, file);
    return next;
  }

  _requireGitHubReady() {
    const cfg = readAccountSyncConfig(this._workspaceKey, this.storeOpts);
    if (!cfg.owner || !cfg.repo || !cfg.repoUrl) {
      throw createAuthError('AUTH_GITHUB_NOT_CONFIGURED', '请先在「GitHub 私库配置」中配置 GitHub 私有仓库', 400);
    }
    if (!this._githubToken) {
      throw createAuthError('AUTH_GITHUB_TOKEN_REQUIRED', '请先配置 GitHub Token 授权', 400);
    }
    if (!this._vaultPassphrase) {
      throw createAuthError('AUTH_PASSPHRASE_REQUIRED', '请先设置仓库强加密口令', 400);
    }
    return cfg;
  }

  async _pullAndDecryptEnvShard(cfg, shardFileName) {
    const filePath = deriveSiblingVaultPath(cfg.filePath, shardFileName);
    const remote = await this.githubDeps.pullEncryptedVault({
      repoUrl: cfg.repoUrl,
      token: this._githubToken,
      branch: cfg.branch,
      filePath,
      apiBaseUrl: cfg.apiBaseUrl,
      proxy: cfg.proxy,
    });
    if (!remote.exists || !remote.envelope) {
      return { exists: false, sha: '', payload: null, filePath };
    }
    const saltBuf = Buffer.from(String(remote.envelope.salt || ''), 'base64');
    if (saltBuf.length < 16) {
      throw createAuthError('AUTH_CORRUPT_VAULT', `远端快照 ${filePath} salt 无效`, 500);
    }
    const key = await deriveKey(this._vaultPassphrase, saltBuf, remote.envelope.kdf || this.kdfParams);
    try {
      const payload = decryptVaultPayload(remote.envelope, key);
      return { exists: true, sha: remote.sha, payload, filePath };
    } catch {
      throw createAuthError(
        'AUTH_INVALID_PASSWORD',
        `仓库加密口令无法解密远端环境快照 (${filePath})，请确认加密口令一致`,
        401,
      );
    } finally {
      zeroBuffer(key);
    }
  }

  async _encryptAndPushEnvShard(cfg, shardFileName, payloadObj, revision) {
    const filePath = deriveSiblingVaultPath(cfg.filePath, shardFileName);
    const remote = await this.githubDeps.pullEncryptedVault({
      repoUrl: cfg.repoUrl,
      token: this._githubToken,
      branch: cfg.branch,
      filePath,
      apiBaseUrl: cfg.apiBaseUrl,
      proxy: cfg.proxy,
    });
    const envelope = encryptVaultPayload(payloadObj, this._keyBuf, {
      saltBuf: this._saltBuf,
      kdf: this._kdf || this.kdfParams,
      aadMeta: {
        schemaVersion: 1,
        revision,
        accountTag: this._workspaceTag(),
      },
    });
    const pushed = await this.githubDeps.pushEncryptedVault({
      repoUrl: cfg.repoUrl,
      token: this._githubToken,
      branch: cfg.branch,
      filePath,
      apiBaseUrl: cfg.apiBaseUrl,
      proxy: cfg.proxy,
      envelope,
      expectedSha: remote.exists ? remote.sha : '',
      revision,
    });
    return { ...pushed, filePath };
  }

  async inspectDshEnvironment() {
    await this.ensureReady();
    this.requireUnlocked();
    const captured = await captureDshEnvironment(this.storeOpts);
    const envSyncState = this._readEnvSyncState();
    const backups = listDshBackups(this.storeOpts);
    return {
      local: captured.summary,
      envSyncState,
      backups,
      bootstrapCommand: BOOTSTRAP_INSTALL_CMD,
    };
  }

  async pushDshEnvironment(options = {}) {
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();
      const cfg = this._requireGitHubReady();
      const envState = this._readEnvSyncState();

      const includePlugins = options.includePlugins !== false;
      const includeConfigs = options.includeConfigs !== false;
      const includeCredentialRefs = options.includeCredentialRefs !== false;
      const selectedProfiles = Array.isArray(options.selectedProfiles) && options.selectedProfiles.length > 0
        ? new Set(options.selectedProfiles)
        : null;
      const selectedRefKeys = Array.isArray(options.selectedRefKeys)
        ? new Set(options.selectedRefKeys)
        : null;

      const sourceOverrides = options.sourceOverrides && typeof options.sourceOverrides === 'object'
        ? options.sourceOverrides
        : undefined;
      const captured = await captureDshEnvironment({ ...this.storeOpts, sourceOverrides });
      const result = { plugins: null, config: null };
      const statePatch = { lastPushAt: new Date().toISOString() };

      if (includePlugins) {
        const filteredProfiles = {};
        for (const [name, prof] of Object.entries(captured.pluginsPayload.profiles || {})) {
          if (selectedProfiles && !selectedProfiles.has(name)) continue;
          filteredProfiles[name] = prof;
        }
        const pluginsRev = (Number(envState.pluginsRevision) || 0) + 1;
        const payload = {
          ...captured.pluginsPayload,
          revision: pluginsRev,
          profiles: filteredProfiles,
        };
        result.plugins = await this._encryptAndPushEnvShard(cfg, PLUGINS_SNAPSHOT_FILE, payload, pluginsRev);
        statePatch.pluginsSha = result.plugins.sha;
        statePatch.pluginsRevision = pluginsRev;
      }

      if (includeConfigs || includeCredentialRefs) {
        const filteredPatches = {};
        if (includeConfigs) {
          for (const [name, text] of Object.entries(captured.configPayload.profilePatches || {})) {
            if (selectedProfiles && !selectedProfiles.has(name)) continue;
            filteredPatches[name] = text;
          }
        }
        const filteredRefs = {};
        if (includeCredentialRefs) {
          for (const [k, v] of Object.entries(captured.configPayload.credentialRefs || {})) {
            if (selectedRefKeys && !selectedRefKeys.has(k)) continue;
            filteredRefs[k] = v;
          }
        }
        const configRev = (Number(envState.configRevision) || 0) + 1;
        const payload = {
          ...captured.configPayload,
          revision: configRev,
          profilePatches: filteredPatches,
          settingsYaml: includeConfigs ? captured.configPayload.settingsYaml : '',
          credentialRefs: filteredRefs,
        };
        result.config = await this._encryptAndPushEnvShard(cfg, CONFIG_SNAPSHOT_FILE, payload, configRev);
        statePatch.configSha = result.config.sha;
        statePatch.configRevision = configRev;
      }

      const nextEnvState = this._writeEnvSyncState(statePatch);
      appendAuditEntry({
        action: 'env.push',
        purpose: cfg.repoUrl,
        profileName: [includePlugins ? 'plugins' : '', includeConfigs ? 'configs' : '', includeCredentialRefs ? 'api-refs' : ''].filter(Boolean).join('+'),
        ok: true,
      }, this.storeOpts);

      return {
        ok: true,
        pushed: result,
        local: captured.summary,
        envSyncState: nextEnvState,
        backups: listDshBackups(this.storeOpts),
      };
    });
  }

  async previewDshEnvironmentRestore() {
    await this.ensureReady();
    this.requireUnlocked();
    const cfg = this._requireGitHubReady();
    const [pluginsShard, configShard, localCaptured] = await Promise.all([
      this._pullAndDecryptEnvShard(cfg, PLUGINS_SNAPSHOT_FILE),
      this._pullAndDecryptEnvShard(cfg, CONFIG_SNAPSHOT_FILE),
      captureDshEnvironment(this.storeOpts),
    ]);

    if (!pluginsShard.exists && !configShard.exists) {
      throw createAuthError(
        'AUTH_ENV_SNAPSHOT_NOT_FOUND',
        `私有仓库 ${cfg.repoUrl} 中尚未找到 DSH 环境快照（${pluginsShard.filePath} / ${configShard.filePath}），请先在源电脑上点击「加密推送本机环境」`,
        404,
      );
    }

    const plan = buildRestorePlan({
      remotePlugins: pluginsShard.payload,
      remoteConfig: configShard.payload,
      localCaptured,
    });

    appendAuditEntry({
      action: 'env.preview-restore',
      purpose: cfg.repoUrl,
      profileName: plan.sourceHost || 'remote',
      ok: true,
    }, this.storeOpts);

    return {
      ok: true,
      plan,
      local: localCaptured.summary,
      envSyncState: this._readEnvSyncState(),
      backups: listDshBackups(this.storeOpts),
    };
  }

  async applyDshEnvironmentRestore(options = {}) {
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();
      const cfg = this._requireGitHubReady();

      const [pluginsShard, configShard] = await Promise.all([
        this._pullAndDecryptEnvShard(cfg, PLUGINS_SNAPSHOT_FILE),
        this._pullAndDecryptEnvShard(cfg, CONFIG_SNAPSHOT_FILE),
      ]);

      if (!pluginsShard.exists && !configShard.exists) {
        throw createAuthError(
          'AUTH_ENV_SNAPSHOT_NOT_FOUND',
          `私有仓库 ${cfg.repoUrl} 中尚未找到 DSH 环境快照，无法恢复`,
          404,
        );
      }

      const restoreResult = await executeDshRestore({
        remotePlugins: pluginsShard.payload,
        remoteConfig: configShard.payload,
        options,
        ctx: this.ctx,
        storeOpts: this.storeOpts,
        proxy: cfg.proxy,
        githubToken: this._githubToken,
        deps: this.envDeps,
      });

      const nextEnvState = this._writeEnvSyncState({
        pluginsSha: pluginsShard.sha || undefined,
        configSha: configShard.sha || undefined,
        lastRestoreAt: new Date().toISOString(),
        lastBackupId: restoreResult.backupId,
      });

      appendAuditEntry({
        action: 'env.restore',
        purpose: cfg.repoUrl,
        profileName: `plugins:${restoreResult.counts.pluginsInstalled},cfg:${restoreResult.counts.configsRestored},refs:${restoreResult.counts.refsRestored}`,
        ok: restoreResult.ok,
        errorCode: restoreResult.ok ? '' : 'AUTH_ENV_PARTIAL_RESTORE',
      }, this.storeOpts);

      const refreshedLocal = await captureDshEnvironment(this.storeOpts);
      return {
        ok: true,
        result: restoreResult,
        local: refreshedLocal.summary,
        envSyncState: nextEnvState,
        backups: listDshBackups(this.storeOpts),
      };
    });
  }

  async rollbackDshEnvironment(backupId) {
    await this.ensureReady();
    this.requireUnlocked();
    const rollback = rollbackDshBackup(backupId, this.storeOpts);
    appendAuditEntry({
      action: 'env.rollback',
      purpose: backupId,
      profileName: `${rollback.restored.length} files`,
      ok: true,
    }, this.storeOpts);
    const refreshedLocal = await captureDshEnvironment(this.storeOpts);
    return {
      ok: true,
      rollback,
      local: refreshedLocal.summary,
      backups: listDshBackups(this.storeOpts),
    };
  }

  async syncAfterBatchWrite() {
    return this._maybeAutoSyncAfterWrite();
  }

  async upsertSshHost(input, id = null, { skipAutoSync = false } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const list = this._data.sshHosts.map((item) => ({ ...item }));
    const idx = id ? list.findIndex((x) => x.id === id) : -1;
    if (id && idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    const existing = idx >= 0 ? list[idx] : null;
    let effectiveInput = input;
    if (input?.captureKeyFromPath === true) {
      const targetKeyPath = input.keyPath !== undefined ? String(input.keyPath || '').trim() : (existing?.keyPath || '');
      if (!targetKeyPath) {
        throw createAuthError('AUTH_INVALID_INPUT', '请先填写本地私钥路径 (keyPath) 再读取入库', 400);
      }
      const loaded = await readLocalSshKeyFile(targetKeyPath, { homeDir: this.storeOpts.homeDir });
      effectiveInput = { ...input, privateKey: loaded.privateKey };
    }
    const record = buildSshHostRecord(effectiveInput, existing);
    if (record.sshKeyId) {
      const existsKey = (this._data.sshKeys || []).some((k) => k.id === record.sshKeyId);
      if (!existsKey) {
        throw createAuthError('AUTH_NOT_FOUND', `关联的 SSH 私钥不存在: ${record.sshKeyId}`, 404);
      }
    }
    const duplicate = findDuplicateSshHost(list, record, {
      excludeId: existing?.id || '',
      homeDir: this.storeOpts.homeDir,
      sshKeys: this._data.sshKeys || [],
    });
    if (duplicate) {
      throw createAuthError(
        'AUTH_SSH_DUPLICATE',
        `已存在相同的 SSH 配置「${duplicate.name}」(${duplicate.user}@${duplicate.host}:${duplicate.port})，请勿重复添加或导入`,
        409,
      );
    }
    if (record.isDefault) {
      for (const item of list) {
        if (item.id !== record.id) item.isDefault = false;
      }
    }
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    delete nextDeleted.ssh[record.id];

    this._persistLocal({ ...this._data, sshHosts: list, deletedIds: nextDeleted });
    appendAuditEntry({
      action: idx >= 0 ? 'ssh.update' : 'ssh.create',
      profileKind: 'ssh',
      profileId: record.id,
      profileName: record.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('ssh');
    const sync = skipAutoSync ? { attempted: false } : await this._maybeAutoSyncAfterWrite();
    return { record, sync };
  }

  async captureSshHostLocalKey(id) {
    await this.ensureReady();
    this.requireUnlocked();
    const existing = this._data.sshHosts.find((x) => x.id === id);
    if (!existing) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    if (!existing.keyPath) {
      throw createAuthError('AUTH_INVALID_INPUT', '该主机未配置本地私钥路径 (keyPath)', 400);
    }
    return this.upsertSshHost({ captureKeyFromPath: true }, id);
  }

  async restoreSshHostKey(id, options = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const existing = this._data.sshHosts.find((x) => x.id === id);
    if (!existing) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    const effective = resolveEffectiveSshHost(existing, this._data.sshKeys || []);
    if (!effective?.privateKey) {
      throw createAuthError('AUTH_INVALID_INPUT', '该 SSH 主机未托管加密私钥内容（也未关联私钥库），无法恢复到本机', 400);
    }
    const linked = findLinkedSshKey(existing, this._data.sshKeys || []);
    const inferredName = options.filename
      || linked?.filename
      || (existing.keyPath ? path.basename(existing.keyPath) : '')
      || `id_${existing.name.replace(/[^A-Za-z0-9._-]/g, '_')}`;
    const result = await restoreSshKeyToLocal({
      filename: inferredName,
      privateKey: effective.privateKey,
      publicKey: linked?.publicKey || '',
      mode: options.mode === 'backup-overwrite' ? 'backup-overwrite' : 'safe',
      writePublicKey: options.writePublicKey !== false,
      homeDir: this.storeOpts.homeDir,
    });
    appendAuditEntry({
      action: 'ssh.restore-key',
      profileKind: 'ssh',
      profileId: existing.id,
      profileName: `${existing.name} -> ${result.filename}`,
      ok: true,
    }, this.storeOpts);
    return result;
  }

  async recordSshTestResult(id, probeResult, { skipAutoSync = false } = {}) {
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
      knownHostFingerprint: prev.knownHostFingerprint || (probeResult.ok ? String(probeResult.fingerprint || '') : ''),
      updatedAt: new Date().toISOString(),
    };
    this._persistLocal({ ...this._data, sshHosts: list });
    this._emitInventory('ssh');
    if (!skipAutoSync) {
      await this._maybeAutoSyncAfterWrite();
    }
    return list[idx];
  }

  async pinSshHostFingerprint(id, fingerprint = '', { clear = false } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const existing = this._data.sshHosts.find((x) => x.id === id);
    if (!existing) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    if (clear) {
      return this.upsertSshHost({ clearKnownHostFingerprint: true }, id);
    }
    const cleanFp = String(fingerprint || '').trim();
    if (!cleanFp || !/^SHA256:[A-Za-z0-9+/=]{16,}$/.test(cleanFp)) {
      throw createAuthError('AUTH_INVALID_INPUT', '请提供有效的 SHA256 主机指纹（格式如 SHA256:...）', 400);
    }
    return this.upsertSshHost({
      knownHostFingerprint: cleanFp,
      insecureIgnoreHostKey: false,
    }, id);
  }

  async testBatchSshHosts(ids = null, { probeImpl = probeSshConnection, concurrency = 4 } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const allHosts = this._data.sshHosts || [];
    const sshKeys = this._data.sshKeys || [];
    const selectedSet = Array.isArray(ids) && ids.length > 0 ? new Set(ids.map((x) => String(x))) : null;
    const targets = allHosts.filter((h) => !selectedSet || selectedSet.has(h.id));
    if (targets.length === 0) {
      return { results: [], okCount: 0, failCount: 0, sync: { attempted: false } };
    }

    const limit = Math.max(1, Math.min(8, Number(concurrency) || 4));
    const results = new Array(targets.length);
    let cursor = 0;

    const worker = async () => {
      while (cursor < targets.length) {
        const myIdx = cursor;
        cursor += 1;
        const rec = targets[myIdx];
        const effective = resolveEffectiveSshHost(rec, sshKeys);
        let probe;
        try {
          probe = await probeImpl(effective, { homeDir: this.storeOpts.homeDir });
        } catch (err) {
          probe = { ok: false, stage: 'error', latencyMs: 0, error: err?.message || String(err) };
        }
        try {
          await this.recordSshTestResult(rec.id, probe, { skipAutoSync: true });
        } catch {
          // ignore if vault paused mid-flight
        }
        results[myIdx] = {
          id: rec.id,
          name: rec.name,
          alias: rec.alias || '',
          host: rec.host,
          port: rec.port,
          user: rec.user,
          result: probe,
        };
      }
    };

    await Promise.all(Array.from({ length: Math.min(limit, targets.length) }, () => worker()));
    const okCount = results.filter((r) => r?.result?.ok).length;
    const failCount = results.length - okCount;

    appendAuditEntry({
      action: 'ssh.test-batch',
      profileKind: 'ssh',
      profileName: `${targets.length} 台 (通过 ${okCount} / 失败 ${failCount})`,
      ok: failCount === 0,
    }, this.storeOpts);

    const sync = await this._maybeAutoSyncAfterWrite();
    return { results, okCount, failCount, sync };
  }

  async pushPublicKeyToSshHost(hostId, options = {}, deps = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const hostRec = (this._data.sshHosts || []).find((x) => x.id === hostId);
    if (!hostRec) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${hostId}`, 404);
    }
    const sshKeys = this._data.sshKeys || [];
    const authorizeImpl = deps.authorizePublicKeyOnHost || authorizePublicKeyOnHost;
    const probeImpl = deps.probeSshConnection || probeSshConnection;

    let selectedKey = null;
    let publicKey = String(options.publicKey || '').trim();
    if (options.sshKeyId) {
      selectedKey = sshKeys.find((k) => k.id === String(options.sshKeyId).trim());
      if (!selectedKey) {
        throw createAuthError('AUTH_NOT_FOUND', `未找到指定的 SSH 私钥: ${options.sshKeyId}`, 404);
      }
      publicKey = String(selectedKey.publicKey || '').trim();
      if (!publicKey && selectedKey.privateKey) {
        const meta = await inspectPrivateKeyMetadata(selectedKey.privateKey);
        publicKey = meta.publicKey || '';
      }
    }

    const validPub = validateOpenSshPublicKey(publicKey);
    if (!validPub) {
      throw createAuthError('AUTH_INVALID_INPUT', '所选密钥缺少有效的 OpenSSH 公钥内容（如带口令私钥请先补充 .pub 公钥）', 400);
    }

    const effectiveHost = resolveEffectiveSshHost(hostRec, sshKeys);
    const pushRes = await authorizeImpl(effectiveHost, validPub, {
      homeDir: this.storeOpts.homeDir,
      timeoutMs: options.timeoutMs,
    });

    if (!pushRes.ok) {
      appendAuditEntry({
        action: 'ssh.push-key',
        profileKind: 'ssh',
        profileId: hostRec.id,
        profileName: `${hostRec.name} <- ${selectedKey ? selectedKey.filename : 'custom.pub'}`,
        ok: false,
        errorCode: 'AUTH_SSH_PUSH_FAILED',
      }, this.storeOpts);
      return {
        ...pushRes,
        verifiedPublicKeyLogin: false,
        boundSshKeyId: '',
        sync: { attempted: false },
      };
    }

    let verifiedPublicKeyLogin = null;
    let verifyError = '';
    if (selectedKey && options.verifyAfterPush !== false) {
      const verifyProbe = await probeImpl({
        ...hostRec,
        privateKey: selectedKey.privateKey,
        passphrase: selectedKey.passphrase || '',
        password: '',
        keyPath: '',
        useAgent: false,
      }, { homeDir: this.storeOpts.homeDir });
      verifiedPublicKeyLogin = Boolean(verifyProbe.ok);
      if (!verifyProbe.ok) verifyError = verifyProbe.error || '';
    }

    let updatedRecord = hostRec;
    let sync = { attempted: false };
    let boundSshKeyId = '';
    if (selectedKey && options.bindKeyAfterPush !== false && verifiedPublicKeyLogin !== false) {
      const up = await this.upsertSshHost({ sshKeyId: selectedKey.id }, hostRec.id);
      updatedRecord = up.record;
      sync = up.sync;
      boundSshKeyId = selectedKey.id;
    }

    appendAuditEntry({
      action: 'ssh.push-key',
      profileKind: 'ssh',
      profileId: hostRec.id,
      profileName: `${hostRec.name} <- ${selectedKey ? selectedKey.filename : 'custom.pub'} (${pushRes.status})`,
      ok: true,
    }, this.storeOpts);

    return {
      ...pushRes,
      verifiedPublicKeyLogin,
      verifyError,
      boundSshKeyId,
      record: updatedRecord,
      sync,
    };
  }

  async previewSshConfigSync(options = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    return planSshConfigSync({
      sshHosts: this._data.sshHosts || [],
      sshKeys: this._data.sshKeys || [],
      selectedIds: options.selectedIds,
      fileName: options.fileName,
      homeDir: this.storeOpts.homeDir,
    });
  }

  async applySshConfigSync(options = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const res = applySshConfigSync({
      sshHosts: this._data.sshHosts || [],
      sshKeys: this._data.sshKeys || [],
      selectedIds: options.selectedIds,
      fileName: options.fileName,
      homeDir: this.storeOpts.homeDir,
    });
    appendAuditEntry({
      action: 'ssh.sync-config',
      profileKind: 'ssh',
      profileName: `${res.fileName} (${res.entries.length} 台主机)`,
      ok: true,
    }, this.storeOpts);
    return res;
  }

  async generateSshKey(options = {}, deps = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const genImpl = deps.generateSshKeyPair || generateSshKeyPair;
    const type = String(options.type || 'ed25519').trim().toLowerCase();
    const defaultFilename = type === 'rsa' ? 'id_rsa_wgq' : 'id_ed25519_wgq';
    const filename = validateKeyFilename(options.filename || defaultFilename);
    const hostname = os.hostname();
    const comment = options.comment !== undefined
      ? String(options.comment)
      : `wgq-auth@${hostname}`;

    const generated = await genImpl({
      type,
      bits: options.bits,
      comment,
      passphrase: options.passphrase || '',
    });

    const { record, sync } = await this.upsertSshKey({
      name: options.name || `${filename} (${generated.metadata.keyType || type.toUpperCase()})`,
      filename,
      privateKey: generated.privateKey,
      publicKey: generated.publicKey,
      passphrase: options.passphrase || '',
      keyType: generated.metadata.keyType,
      bits: generated.metadata.bits,
      format: generated.metadata.format,
      encrypted: generated.metadata.encrypted,
      fingerprint: generated.metadata.fingerprint,
      sourceHost: hostname,
      tags: options.tags !== undefined ? options.tags : ['generated'],
      note: options.note !== undefined ? options.note : `由凭据中心生成 (${hostname})`,
    });

    let localRestore = null;
    if (options.writeToLocal !== false) {
      try {
        localRestore = await restoreSshKeyToLocal({
          filename: record.filename,
          privateKey: record.privateKey,
          publicKey: record.publicKey,
          mode: options.restoreMode === 'backup-overwrite' ? 'backup-overwrite' : 'safe',
          writePublicKey: true,
          homeDir: this.storeOpts.homeDir,
        });
      } catch (err) {
        localRestore = { status: 'error', filename: record.filename, error: err?.message || String(err) };
      }
    }

    appendAuditEntry({
      action: 'sshKey.generate',
      profileKind: 'sshKey',
      profileId: record.id,
      profileName: `${record.name} (${record.filename})`,
      ok: true,
    }, this.storeOpts);

    return { record, localRestore, sync };
  }

  async bootstrapLocalSsh(options = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const allKeys = this._data.sshKeys || [];
    const allHosts = this._data.sshHosts || [];
    const restoreKeySet = Array.isArray(options.restoreKeyIds)
      ? new Set(options.restoreKeyIds.map((x) => String(x)))
      : null;
    const keyRestoreMode = options.keyRestoreMode === 'backup-overwrite' ? 'backup-overwrite' : 'safe';
    const restoreKeysEnabled = options.restoreKeys !== false;
    const syncConfigEnabled = options.syncConfig !== false;

    const keyResults = [];
    if (restoreKeysEnabled) {
      const targetKeys = allKeys.filter((k) => !restoreKeySet || restoreKeySet.has(k.id));
      for (const k of targetKeys) {
        try {
          const r = await restoreSshKeyToLocal({
            filename: k.filename,
            privateKey: k.privateKey,
            publicKey: k.publicKey,
            mode: keyRestoreMode,
            writePublicKey: true,
            homeDir: this.storeOpts.homeDir,
          });
          keyResults.push({ id: k.id, name: k.name, filename: k.filename, ok: true, ...r });
        } catch (err) {
          keyResults.push({
            id: k.id,
            name: k.name,
            filename: k.filename,
            ok: false,
            status: err?.code === 'AUTH_KEY_EXISTS' ? 'conflict' : 'error',
            error: err?.message || String(err),
          });
        }
      }
    }

    let configSync = null;
    if (syncConfigEnabled) {
      configSync = applySshConfigSync({
        sshHosts: allHosts,
        sshKeys: allKeys,
        selectedIds: options.syncHostIds,
        fileName: options.fileName,
        homeDir: this.storeOpts.homeDir,
      });
    }

    appendAuditEntry({
      action: 'ssh.bootstrap-local',
      profileKind: 'ssh',
      profileName: `恢复私钥 ${keyResults.filter((x) => x.ok).length}/${keyResults.length} · 同步主机 ${configSync ? configSync.entries.length : 0} 台`,
      ok: keyResults.every((x) => x.ok),
    }, this.storeOpts);

    return {
      keyResults,
      configSync,
    };
  }

  async deleteSshHost(id) {
    await this.ensureReady();
    this.requireUnlocked();
    const idx = this._data.sshHosts.findIndex((x) => x.id === id);
    if (idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机: ${id}`, 404);
    }
    const removed = this._data.sshHosts[idx];
    const nextList = this._data.sshHosts.filter((x) => x.id !== id);
    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}), [removed.id]: new Date().toISOString() },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    this._persistLocal({ ...this._data, sshHosts: nextList, deletedIds: nextDeleted });
    appendAuditEntry({
      action: 'ssh.delete',
      profileKind: 'ssh',
      profileId: removed.id,
      profileName: removed.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('ssh');
    const sync = await this._maybeAutoSyncAfterWrite();
    return { removed, sync };
  }

  async upsertAccount(input, id = null) {
    await this.ensureReady();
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

    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    delete nextDeleted.account[record.id];

    this._persistLocal({ ...this._data, accounts: list, deletedIds: nextDeleted });
    appendAuditEntry({
      action: idx >= 0 ? 'account.update' : 'account.create',
      profileKind: 'account',
      profileId: record.id,
      profileName: record.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('account');
    const sync = await this._maybeAutoSyncAfterWrite();
    return { record, sync };
  }

  async deleteAccount(id) {
    await this.ensureReady();
    this.requireUnlocked();
    const idx = this._data.accounts.findIndex((x) => x.id === id);
    if (idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到通用账号: ${id}`, 404);
    }
    const removed = this._data.accounts[idx];
    const nextList = this._data.accounts.filter((x) => x.id !== id);
    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}), [removed.id]: new Date().toISOString() },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    this._persistLocal({ ...this._data, accounts: nextList, deletedIds: nextDeleted });
    appendAuditEntry({
      action: 'account.delete',
      profileKind: 'account',
      profileId: removed.id,
      profileName: removed.name,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('account');
    const sync = await this._maybeAutoSyncAfterWrite();
    return { removed, sync };
  }

  async discoverLocalSshKeys() {
    await this.ensureReady();
    this.requireUnlocked();
    const existingFingerprints = new Set(
      (this._data.sshKeys || []).map((k) => k.fingerprint).filter(Boolean),
    );
    return discoverLocalSshKeys({
      homeDir: this.storeOpts.homeDir,
      existingFingerprints,
    });
  }

  async upsertSshKey(input = {}, id = null, { skipAutoSync = false } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const list = (this._data.sshKeys || []).map((item) => ({ ...item }));
    const idx = id ? list.findIndex((x) => x.id === id) : -1;
    if (id && idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 私钥备份条目: ${id}`, 404);
    }
    const existing = idx >= 0 ? list[idx] : null;
    const filename = validateKeyFilename(input.filename !== undefined ? input.filename : (existing?.filename || 'id_ed25519'));

    let nextInput = { ...input, filename };
    const effectivePem = input.privateKey !== undefined && String(input.privateKey).trim() !== ''
      ? String(input.privateKey)
      : (existing?.privateKey || '');
    const effectivePub = input.publicKey !== undefined ? String(input.publicKey) : (existing?.publicKey || '');

    if (!effectivePem) {
      throw createAuthError('AUTH_INVALID_INPUT', '请粘贴或选择有效的 SSH 私钥内容', 400);
    }

    const shouldInspectMeta = (input.privateKey !== undefined && String(input.privateKey).trim() !== '')
      || input.publicKey !== undefined
      || !existing?.fingerprint
      || String(existing?.fingerprint || '').startsWith('pem-sha256:');

    if (shouldInspectMeta) {
      const meta = await inspectPrivateKeyMetadata(effectivePem, { publicKey: effectivePub });
      nextInput = {
        ...nextInput,
        privateKey: effectivePem,
        publicKey: meta.publicKey || effectivePub,
        keyType: meta.keyType,
        bits: meta.bits,
        format: meta.format,
        encrypted: meta.encrypted,
        fingerprint: meta.fingerprint,
        sourceHost: input.sourceHost !== undefined ? input.sourceHost : (existing?.sourceHost || os.hostname()),
      };
    }

    const record = buildSshKeyRecord(nextInput, existing);
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    delete nextDeleted.sshKey[record.id];

    this._persistLocal({ ...this._data, sshKeys: list, deletedIds: nextDeleted });
    appendAuditEntry({
      action: idx >= 0 ? 'sshKey.update' : 'sshKey.create',
      profileKind: 'sshKey',
      profileId: record.id,
      profileName: `${record.name} (${record.filename})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('sshKey');
    const sync = skipAutoSync ? { attempted: false } : await this._maybeAutoSyncAfterWrite();
    return { record, sync };
  }

  async importLocalSshKeys(items = [], { allowExternalPaths = false, skipAutoSync = false, continueOnError = false } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const arr = Array.isArray(items) ? items : [];
    if (arr.length === 0) {
      throw createAuthError('AUTH_INVALID_INPUT', '请至少勾选一个本机 ~/.ssh 私钥文件', 400);
    }
    const list = (this._data.sshKeys || []).map((item) => ({ ...item }));
    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}) },
    };
    const imported = [];
    const skipped = [];
    const hostname = os.hostname();

    for (const item of arr) {
      const target = typeof item === 'string' ? { filename: item } : (item || {});
      // Security invariant: HTTP callers CANNOT opt out of ~/.ssh directory restriction.
      // Only trusted internal callers may explicitly pass allowExternalPaths: true.
      const restrict = !allowExternalPaths;
      const sourceRef = allowExternalPaths ? (target.filePath || target.filename) : target.filename;
      let loaded;
      let safeFile;
      try {
        loaded = await readLocalSshKeyFile(sourceRef, {
          homeDir: this.storeOpts.homeDir,
          restrictToSshDir: restrict,
        });
        safeFile = validateKeyFilename(target.filename || loaded.filename);
      } catch (err) {
        if (continueOnError) {
          skipped.push({ ref: String(sourceRef || ''), error: err?.message || String(err) });
          continue;
        }
        throw err;
      }
      const existingIdx = loaded.metadata.fingerprint
        ? list.findIndex((k) => k.fingerprint === loaded.metadata.fingerprint)
        : -1;
      const existing = existingIdx >= 0 ? list[existingIdx] : null;
      const record = buildSshKeyRecord({
        name: target.name || existing?.name || `${hostname} · ${safeFile}`,
        filename: safeFile,
        privateKey: loaded.privateKey,
        publicKey: loaded.publicKey,
        passphrase: target.passphrase,
        keyType: loaded.metadata.keyType,
        bits: loaded.metadata.bits,
        format: loaded.metadata.format,
        encrypted: loaded.metadata.encrypted,
        fingerprint: loaded.metadata.fingerprint,
        sourceHost: existing?.sourceHost || hostname,
        tags: target.tags !== undefined ? target.tags : (existing?.tags || ['local-backup']),
        note: target.note !== undefined ? target.note : (existing?.note || `备份自 ${hostname}:~/.ssh/${safeFile}`),
      }, existing);

      if (existingIdx >= 0) list[existingIdx] = record;
      else list.push(record);
      delete nextDeleted.sshKey[record.id];
      imported.push(record);
    }

    if (imported.length > 0) {
      this._persistLocal({ ...this._data, sshKeys: list, deletedIds: nextDeleted });
      appendAuditEntry({
        action: 'sshKey.import-local',
        profileKind: 'sshKey',
        profileName: imported.map((r) => r.filename).join(', '),
        ok: true,
      }, this.storeOpts);
      this._emitInventory('sshKey');
    }
    const sync = (skipAutoSync || imported.length === 0) ? { attempted: false } : await this._maybeAutoSyncAfterWrite();
    return { imported, skipped, sync };
  }

  async deleteSshKey(id) {
    await this.ensureReady();
    this.requireUnlocked();
    const list = this._data.sshKeys || [];
    const idx = list.findIndex((x) => x.id === id);
    if (idx < 0) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 私钥备份条目: ${id}`, 404);
    }
    const removed = list[idx];
    const nextList = list.filter((x) => x.id !== id);
    let hostsUnbound = false;
    const nextHosts = (this._data.sshHosts || []).map((h) => {
      if (h.sshKeyId === id) {
        hostsUnbound = true;
        return { ...h, sshKeyId: '', updatedAt: new Date().toISOString() };
      }
      return h;
    });
    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
      sshKey: { ...(this._data.deletedIds?.sshKey || {}), [removed.id]: new Date().toISOString() },
    };
    this._persistLocal({ ...this._data, sshHosts: nextHosts, sshKeys: nextList, deletedIds: nextDeleted });
    appendAuditEntry({
      action: 'sshKey.delete',
      profileKind: 'sshKey',
      profileId: removed.id,
      profileName: `${removed.name} (${removed.filename})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory('sshKey');
    if (hostsUnbound) {
      this._emitInventory('ssh');
    }
    const sync = await this._maybeAutoSyncAfterWrite();
    return { removed, sync };
  }

  async restoreSshKey(id, options = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    const record = (this._data.sshKeys || []).find((x) => x.id === id);
    if (!record) {
      throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 私钥备份条目: ${id}`, 404);
    }
    const result = await restoreSshKeyToLocal({
      filename: options.filename || record.filename,
      privateKey: record.privateKey,
      publicKey: record.publicKey,
      mode: options.mode === 'backup-overwrite' ? 'backup-overwrite' : 'safe',
      writePublicKey: options.writePublicKey !== false,
      homeDir: this.storeOpts.homeDir,
    });
    appendAuditEntry({
      action: 'sshKey.restore',
      profileKind: 'sshKey',
      profileId: record.id,
      profileName: `${record.name} -> ~/.ssh/${result.filename}`,
      ok: true,
    }, this.storeOpts);
    return result;
  }

  getShardChannelStatus() {
    this._checkExpiry();
    const unlocked = Boolean(this._keyBuf && this._data);
    const gh = this.getGitHubSyncSummary();
    const ready = Boolean(unlocked && gh.configured && gh.repoPrivateVerified && this._githubToken && this._vaultPassphrase);
    return {
      ready,
      unlocked,
      configured: Boolean(gh.configured),
      repoPrivateVerified: Boolean(gh.repoPrivateVerified),
      repoUrl: gh.repoUrl || '',
      branch: gh.branch || '',
      githubLogin: gh.githubLogin || '',
      baseFilePath: gh.filePath || 'vault.enc.json',
    };
  }

  async pullPluginShard(namespace, meta = {}) {
    const ns = normalizeShardNamespace(namespace);
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();
      const cfg = this._requireGitHubReady();
      const shardFileName = `dsh-${ns}.enc.json`;
      const filePath = deriveSiblingVaultPath(cfg.filePath, shardFileName);

      const remote = await this.githubDeps.pullEncryptedVault({
        repoUrl: cfg.repoUrl,
        token: this._githubToken,
        branch: cfg.branch,
        filePath,
        apiBaseUrl: cfg.apiBaseUrl,
        proxy: cfg.proxy,
      });

      if (!remote.exists || !remote.envelope) {
        appendAuditEntry({
          action: 'shard.pull',
          consumer: meta.consumer || 'unknown',
          purpose: meta.purpose || filePath,
          origin: meta.origin === 'agent' ? 'agent' : 'ui',
          profileKind: 'shard',
          profileId: ns,
          profileName: `${filePath} (empty)`,
          ok: true,
        }, this.storeOpts);
        return {
          exists: false,
          sha: '',
          filePath,
          namespace: ns,
          revision: 0,
          updatedAt: null,
          data: null,
        };
      }

      const expectedTag = `shard:${ns}`;
      if (remote.envelope?.aadMeta?.accountTag !== expectedTag) {
        appendAuditEntry({
          action: 'shard.pull',
          consumer: meta.consumer || 'unknown',
          purpose: meta.purpose || filePath,
          origin: meta.origin === 'agent' ? 'agent' : 'ui',
          profileKind: 'shard',
          profileId: ns,
          profileName: filePath,
          ok: false,
          errorCode: 'AUTH_SHARD_MISMATCH',
        }, this.storeOpts);
        throw createAuthError('AUTH_SHARD_MISMATCH', `远端分片 ${filePath} 命名空间校验失败`, 400);
      }

      const saltBuf = Buffer.from(String(remote.envelope.salt || ''), 'base64');
      if (saltBuf.length < 16) {
        throw createAuthError('AUTH_CORRUPT_VAULT', `远端分片 ${filePath} salt 无效`, 500);
      }
      const key = await deriveKey(this._vaultPassphrase, saltBuf, remote.envelope.kdf || this.kdfParams);
      let payload;
      try {
        payload = decryptVaultPayload(remote.envelope, key);
      } catch {
        appendAuditEntry({
          action: 'shard.pull',
          consumer: meta.consumer || 'unknown',
          purpose: meta.purpose || filePath,
          origin: meta.origin === 'agent' ? 'agent' : 'ui',
          profileKind: 'shard',
          profileId: ns,
          profileName: filePath,
          ok: false,
          errorCode: 'AUTH_INVALID_PASSWORD',
        }, this.storeOpts);
        throw createAuthError(
          'AUTH_INVALID_PASSWORD',
          `仓库加密口令无法解密远端插件分片 (${filePath})，请确认加密口令一致`,
          401,
        );
      } finally {
        zeroBuffer(key);
      }

      if (
        !payload
        || typeof payload !== 'object'
        || payload.shardFormat !== PLUGIN_SHARD_FORMAT
        || payload.namespace !== ns
      ) {
        throw createAuthError('AUTH_SHARD_MISMATCH', `远端分片 ${filePath} 内容格式或命名空间不匹配`, 400);
      }

      appendAuditEntry({
        action: 'shard.pull',
        consumer: meta.consumer || 'unknown',
        purpose: meta.purpose || filePath,
        origin: meta.origin === 'agent' ? 'agent' : 'ui',
        profileKind: 'shard',
        profileId: ns,
        profileName: `${filePath} (rev ${payload.revision ?? 0})`,
        ok: true,
      }, this.storeOpts);

      return {
        exists: true,
        sha: remote.sha,
        filePath,
        namespace: ns,
        revision: Number(payload.revision || 0),
        updatedAt: payload.updatedAt || null,
        data: payload.data,
      };
    });
  }

  async pushPluginShard(namespace, dataObj, options = {}, meta = {}) {
    const ns = normalizeShardNamespace(namespace);
    if (dataObj === undefined || dataObj === null || typeof dataObj !== 'object' || Array.isArray(dataObj)) {
      throw createAuthError('AUTH_INVALID_SHARD', '插件分片负载必须为 JSON 对象', 400);
    }
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();
      const cfg = this._requireGitHubReady();
      const shardFileName = `dsh-${ns}.enc.json`;
      const filePath = deriveSiblingVaultPath(cfg.filePath, shardFileName);

      const revision = Number.isInteger(Number(options.revision)) && Number(options.revision) >= 0
        ? Number(options.revision)
        : 1;
      const wrapped = {
        shardFormat: PLUGIN_SHARD_FORMAT,
        shardVersion: 1,
        namespace: ns,
        revision,
        updatedAt: new Date().toISOString(),
        data: dataObj,
      };
      const approxSize = Buffer.byteLength(JSON.stringify(wrapped), 'utf8');
      if (approxSize > MAX_PLUGIN_SHARD_BYTES) {
        throw createAuthError('AUTH_SHARD_TOO_LARGE', `插件分片数据超过 4 MiB 上限 (${filePath})`, 413);
      }

      let expectedSha = String(options.expectedSha || '');
      if (options.force === true && !expectedSha) {
        const remote = await this.githubDeps.pullEncryptedVault({
          repoUrl: cfg.repoUrl,
          token: this._githubToken,
          branch: cfg.branch,
          filePath,
          apiBaseUrl: cfg.apiBaseUrl,
          proxy: cfg.proxy,
        });
        if (remote.exists) expectedSha = remote.sha;
      }

      const envelope = encryptVaultPayload(wrapped, this._keyBuf, {
        saltBuf: this._saltBuf,
        kdf: this._kdf || this.kdfParams,
        aadMeta: {
          schemaVersion: 1,
          revision,
          accountTag: `shard:${ns}`,
        },
      });

      const pushed = await this.githubDeps.pushEncryptedVault({
        repoUrl: cfg.repoUrl,
        token: this._githubToken,
        branch: cfg.branch,
        filePath,
        apiBaseUrl: cfg.apiBaseUrl,
        proxy: cfg.proxy,
        envelope,
        expectedSha,
        revision,
      });

      appendAuditEntry({
        action: 'shard.push',
        consumer: meta.consumer || 'unknown',
        purpose: meta.purpose || filePath,
        origin: meta.origin === 'agent' ? 'agent' : 'ui',
        profileKind: 'shard',
        profileId: ns,
        profileName: `${filePath} (rev ${revision})`,
        ok: true,
      }, this.storeOpts);

      return {
        ok: true,
        sha: pushed.sha,
        commitSha: pushed.commitSha,
        branch: pushed.branch,
        filePath,
        namespace: ns,
        revision,
      };
    });
  }

  dispose() {
    this.lock('dispose', { silent: true });
    zeroBuffer(this._sealRootBuf);
    this._sealRootBuf = null;
  }
}
