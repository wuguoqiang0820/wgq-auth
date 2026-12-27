/**
 * DSH-Account-authenticated Vault Session Manager with Magpie-style
 * strongly encrypted GitHub Private Repository sync.
 *
 * Security invariants:
 * - Access to settings & authorization requires an active signed-in DSH account (`ctx.deepseekAccount`).
 * - Signing out or switching DSH accounts immediately zeros all in-memory keys, tokens, passphrases, and vault data.
 * - Credentials stored in GitHub are ALWAYS strongly encrypted (scrypt + HKDF-SHA256 + AES-256-GCM + AAD)
 *   and strictly enforced to reside in a PRIVATE GitHub repository (`private === true`).
 * - Local cached GitHub PAT & vault passphrase are sealed with AES-256-GCM bound to the DSH account key.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { appendAuditEntry } from './audit-log.js';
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
import { resolveSealRootKey, signedOutAccountSnapshot } from './dsh-account.js';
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
  defaultSyncConfig,
  defaultVaultData,
  legacyVaultFileExists,
  migrateAccountDirectoryIfNeeded,
  normalizeVaultData,
  readAccountSecretsSealed,
  readAccountSyncConfig,
  readAccountVaultEnvelope,
  readPolicy,
  readVaultEnvelope,
  writeAccountSecretsSealed,
  writeAccountSyncConfig,
  writeAccountVaultEnvelope,
  writePolicy,
} from './vault-store.js';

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
    this.dshAccountBridge = options.dshAccountBridge || null;
    this.envDeps = options.envDeps || {};
    this.githubDeps = {
      inspectGitHubTarget: options.githubDeps?.inspectGitHubTarget || inspectGitHubTarget,
      createPrivateRepo: options.githubDeps?.createPrivateRepo || createPrivateRepo,
      pullEncryptedVault: options.githubDeps?.pullEncryptedVault || pullEncryptedVault,
      pushEncryptedVault: options.githubDeps?.pushEncryptedVault || pushEncryptedVault,
    };

    // Active DSH account state (non-secret metadata only)
    this._dshAccount = this.dshAccountBridge
      ? this.dshAccountBridge.getCachedSnapshot()
      : signedOutAccountSnapshot({ available: false });

    // In-memory cryptographic session state (zeroed on lock / sign-out / account switch / dispose)
    this._activeAccountKey = '';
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
    this._unsubDsh = null;

    if (this.dshAccountBridge && typeof this.dshAccountBridge.subscribe === 'function') {
      this._unsubDsh = this.dshAccountBridge.subscribe(({ reason, snapshot }) => {
        void this.applyDshAccountSnapshot(snapshot, { reason });
      });
    }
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

  _accountTag(accountKey) {
    return accountKey ? accountHashOf(accountKey) : '';
  }

  getDshAccountInfo() {
    const a = this._dshAccount || signedOutAccountSnapshot({ available: false });
    return {
      available: Boolean(a.available),
      signedIn: Boolean(a.signedIn),
      status: a.status || (a.available ? 'signed-out' : 'unavailable'),
      userId: a.userId || null,
      name: a.name || null,
      contact: a.contact || null,
      avatarUrl: a.avatarUrl || null,
      origin: a.origin || '',
      reason: a.reason || '',
    };
  }

  getGitHubSyncSummary() {
    const accountKey = this._dshAccount?.signedIn ? this._dshAccount.accountKey : '';
    const cfg = accountKey ? readAccountSyncConfig(accountKey, this.storeOpts) : defaultSyncConfig();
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
    this.requireDshSignedIn();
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
    const dsh = this.getDshAccountInfo();
    const unlocked = Boolean(dsh.signedIn && this._keyBuf && this._data && this._activeAccountKey === this._dshAccount?.accountKey);
    let state = 'dsh-signed-out';
    if (!dsh.available) state = 'dsh-unavailable';
    else if (!dsh.signedIn) state = 'dsh-signed-out';
    else if (unlocked) state = 'unlocked';
    else state = 'locked';

    const githubSync = this.getGitHubSyncSummary();

    return {
      version: 1,
      authMode: 'dsh-account',
      state,
      unlocked,
      manuallyPaused: Boolean(this._manuallyPaused),
      expiresAt: unlocked ? this._expiresAt : null,
      counts: unlocked
        ? {
            ssh: this._data.sshHosts.length,
            account: this._data.accounts.length,
          }
        : null,
      dshAccount: dsh,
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

  requireDshSignedIn() {
    if (!this._dshAccount?.available) {
      throw createAuthError('AUTH_DSH_UNAVAILABLE', '当前 DSH 环境未挂载账号服务，无法进入设置与授权', 503);
    }
    if (!this._dshAccount?.signedIn || !this._dshAccount?.accountKey) {
      throw createAuthError('AUTH_DSH_ACCOUNT_REQUIRED', '请先登录 DSH 账号以进入凭据设置与授权中心', 401);
    }
  }

  requireUnlocked() {
    this._checkExpiry();
    this.requireDshSignedIn();
    if (!this._keyBuf || !this._data || this._activeAccountKey !== this._dshAccount.accountKey) {
      throw createAuthError('AUTH_LOCKED', '凭据授权已暂停，请点击通过 DSH 账号恢复授权', 423);
    }
  }

  /**
   * Refresh live DSH account status from `ctx.deepseekAccount` and synchronize
   * vault unlock/lock state accordingly.
   */
  async refreshDshAccount({ fetchProfile = false, autoAuthorize = true } = {}) {
    if (!this.dshAccountBridge) {
      return this.getStatus();
    }
    const snap = await this.dshAccountBridge.refresh({ fetchProfile });
    await this.applyDshAccountSnapshot(snap, { reason: 'refresh', autoAuthorize });
    return this.getStatus();
  }

  async applyDshAccountSnapshot(snapshot, { reason = 'watch', autoAuthorize = true } = {}) {
    const prevKey = this._dshAccount?.signedIn ? this._dshAccount.accountKey : '';
    const next = snapshot || signedOutAccountSnapshot({ available: false });
    this._dshAccount = next;

    // Signed out or unavailable -> immediately revoke & zero memory
    if (!next.available || !next.signedIn || !next.accountKey) {
      this._manuallyPaused = false;
      this.lock(reason || 'dsh-signed-out');
      this._emitState();
      return this.getStatus();
    }

    // Handle offline-fallback -> permanent userId migration cleanly
    if (next.previousFallbackKey && next.previousFallbackKey !== next.accountKey) {
      try {
        const sealRoot = await this._getSealRootKey();
        migrateAccountDirectoryIfNeeded(next.previousFallbackKey, next.accountKey, sealRoot, this.storeOpts);
      } catch {
        // best effort
      }
    }

    // DSH account switched -> zero previous account's memory immediately
    if (prevKey && prevKey !== next.accountKey && prevKey !== next.previousFallbackKey) {
      this._manuallyPaused = false;
      this.lock('dsh-account-switched');
    }

    // Auto-authorize if enabled and not manually paused
    const policy = readPolicy(this.storeOpts);
    const alreadyUnlockedForAccount = Boolean(this._keyBuf && this._data && this._activeAccountKey === next.accountKey);
    if (autoAuthorize && policy.autoAuthorizeWithDshAccount && !this._manuallyPaused && !alreadyUnlockedForAccount) {
      try {
        await this.authorizeWithDshAccount({ skipBridgeRefresh: true });
      } catch {
        // Keep locked if local unseal/decrypt fails; user can inspect or reconfigure in UI
      }
    } else if (alreadyUnlockedForAccount && prevKey === next.previousFallbackKey && next.previousFallbackKey) {
      // Update active key reference after fallback -> userId upgrade
      this._activeAccountKey = next.accountKey;
    }

    this._emitState();
    return this.getStatus();
  }

  /**
   * Explicitly verify DSH account sign-in and authorize/unlock the vault for this DSH account.
   */
  async authorizeWithDshAccount({ skipBridgeRefresh = false } = {}) {
    if (!skipBridgeRefresh && this.dshAccountBridge) {
      const snap = await this.dshAccountBridge.refresh({ fetchProfile: true });
      this._dshAccount = snap;
      if (snap.signedIn && snap.previousFallbackKey && snap.previousFallbackKey !== snap.accountKey) {
        try {
          const sealRoot = await this._getSealRootKey();
          migrateAccountDirectoryIfNeeded(snap.previousFallbackKey, snap.accountKey, sealRoot, this.storeOpts);
        } catch {}
      }
    }

    this.requireDshSignedIn();
    const accountKey = this._dshAccount.accountKey;
    this._manuallyPaused = false;

    const sealRoot = await this._getSealRootKey();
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
      // First-time DSH login before user configures a custom passphrase:
      // create a high-entropy CSPRNG passphrase bound to this DSH account.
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
          accountTag: this._accountTag(accountKey),
        },
      });
      writeAccountVaultEnvelope(accountKey, envelope, this.storeOpts);
      kdf = envelope.kdf;
    }

    // Swap into memory cleanly
    this._clearSecretsOnly();
    this._activeAccountKey = accountKey;
    this._keyBuf = keyBuf;
    this._saltBuf = saltBuf;
    this._kdf = kdf;
    this._data = data;
    this._githubToken = githubToken;
    this._vaultPassphrase = vaultPassphrase;
    this._passphraseMode = passphraseMode;
    this._scheduleAutoLock();

    appendAuditEntry({
      action: 'dsh.authorize',
      purpose: 'dsh-account-unlock',
      profileName: this._dshAccount.name || this._dshAccount.contact || this._dshAccount.userId || 'dsh-account',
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
    this._activeAccountKey = '';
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
    const accountKey = this._activeAccountKey;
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
        accountTag: this._accountTag(accountKey),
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

  /**
   * Auto-push after local write if GitHub private repo sync is configured and enabled.
   * Never throws away local writes; returns structured sync outcome for UI feedback.
   */
  async _maybeAutoSyncAfterWrite() {
    const accountKey = this._activeAccountKey;
    if (!accountKey) return { attempted: false };
    const cfg = readAccountSyncConfig(accountKey, this.storeOpts);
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

  /**
   * Test GitHub Token & Private Repo (works with unsaved draft fields or saved credentials).
   */
  async testGitHubConnection(input = {}) {
    this.requireUnlocked();
    const accountKey = this._activeAccountKey;
    const savedCfg = readAccountSyncConfig(accountKey, this.storeOpts);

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

  /**
   * Create a new PRIVATE GitHub repository directly from settings (Magpie-style convenience).
   */
  async createGitHubPrivateRepo(input = {}) {
    this.requireUnlocked();
    const accountKey = this._activeAccountKey;
    const savedCfg = readAccountSyncConfig(accountKey, this.storeOpts);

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

  /**
   * Configure Magpie-style GitHub Private Repo + Token + Strong Encryption Passphrase.
   * Re-encrypts local vault whenever the user changes the encryption passphrase.
   */
  async configureGitHub(input = {}) {
    this.requireUnlocked();
    const accountKey = this._activeAccountKey;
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

    // Resolve write-only GitHub PAT token
    let nextToken = this._githubToken;
    if (input.clearToken === true) {
      nextToken = '';
    } else if (typeof input.token === 'string' && input.token.trim() !== '') {
      nextToken = input.token.trim();
    }

    // Resolve write-only Strong Encryption Passphrase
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

    // Never allow binding GitHub with an unknown auto-generated passphrase
    // (unless the caller is deferring passphrase verification to an immediate remote pull).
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

    // Optional live verification (default true when repo & token are present and verify !== false)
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

    // If encryption passphrase changed (and we're NOT immediately pulling a remote vault encrypted with it),
    // re-encrypt the local vault with a fresh salt + scrypt key!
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
          accountTag: this._accountTag(accountKey),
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

  /**
   * Rotate the strong encryption passphrase, re-encrypt local vault with fresh salt/IV,
   * and push to GitHub private repo if configured.
   */
  async rotateVaultPassphrase(newPassphrase) {
    this.requireUnlocked();
    validateVaultPassphrase(newPassphrase);
    const accountKey = this._activeAccountKey;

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
        accountTag: this._accountTag(accountKey),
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

  /**
   * Synchronize strongly encrypted vault with the configured GitHub private repository.
   * Modes:
   * - 'sync' (default): pull remote, if remote absent push local; if remote unchanged push local if newer;
   *   if remote changed, decrypt & item-level merge and push merged ciphertext!
   * - 'pull': pull & decrypt remote, replacing local if remote exists (fails if remote absent).
   * - 'pull-if-newer': pull & merge only when remote SHA differs from last synced SHA (safe background open sync).
   * - 'push': push local encrypted envelope using optimistic `remoteSha` (throws 409 AUTH_GITHUB_CONFLICT if remote changed).
   * - 'force-push': fetch latest remote SHA and overwrite remote with local encrypted envelope.
   * - 'force-pull': pull & decrypt remote and overwrite local unconditionally.
   */
  async syncWithGitHub({ mode = 'sync', passphraseOverride = '' } = {}) {
    return this._enqueueSync(async () => {
      this.requireUnlocked();
      const accountKey = this._activeAccountKey;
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
          } catch (err) {
            zeroBuffer(remoteKey);
            throw createAuthError(
              'AUTH_INVALID_PASSWORD',
              '仓库加密口令无法解密远端 GitHub 密文（请确认与写入该私库时使用的加密口令一致）',
              401,
            );
          }

          if (mergedData) {
            // Merge local + remote and keep our current key (or switch to remoteKey)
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

          // Replace local vault with decrypted remote vault
          writeAccountVaultEnvelope(accountKey, remoteEnv, this.storeOpts);
          zeroBuffer(this._keyBuf);
          zeroBuffer(this._saltBuf);
          this._keyBuf = remoteKey;
          this._saltBuf = remoteSalt;
          this._kdf = remoteEnv.kdf || this.kdfParams;
          this._data = decrypted;

          // If passphraseOverride succeeded, persist it sealed locally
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
              accountTag: this._accountTag(accountKey),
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
          // mode === 'sync' (smart bidirectional sync)
          const remote = await this.githubDeps.pullEncryptedVault(ghArgs);
          if (!remote.exists || !remote.envelope) {
            // Remote empty -> push local vault to initialize private repo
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
            // Remote unchanged since last sync -> push if local revision is ahead, else up-to-date
            if (Number(this._data.revision || 0) > Number(cfg.remoteRevision || 0)) {
              const envelope = encryptVaultPayload(this._data, this._keyBuf, {
                saltBuf: this._saltBuf,
                kdf: this._kdf || this.kdfParams,
                aadMeta: {
                  schemaVersion: this._data.schemaVersion,
                  revision: this._data.revision,
                  accountTag: this._accountTag(accountKey),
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
            // Remote has new commits! If local is empty, pull directly; otherwise decrypt & smart-merge!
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

  /**
   * Import SSH hosts & generic accounts from a legacy v1 master-password `~/.dsh-auth/vault.enc.json`
   * into the active DSH-account-authenticated v2 vault (and sync to GitHub if configured).
   */
  async importLegacyV1Vault(masterPassword) {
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

  _readEnvSyncState(accountKey) {
    const base = {
      pluginsSha: '',
      configSha: '',
      pluginsRevision: 0,
      configRevision: 0,
      lastPushAt: null,
      lastRestoreAt: null,
      lastBackupId: '',
    };
    if (!accountKey) return base;
    try {
      const dataDir = resolveDataDir(this.storeOpts.dataDir, this.storeOpts.env, this.storeOpts.homeDir);
      const file = resolveAccountEnvStatePath(dataDir, accountKey);
      if (!fs.existsSync(file)) return base;
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      return parsed && typeof parsed === 'object' ? { ...base, ...parsed } : base;
    } catch {
      return base;
    }
  }

  _writeEnvSyncState(accountKey, patch = {}) {
    const next = { ...this._readEnvSyncState(accountKey), ...patch };
    const dataDir = resolveDataDir(this.storeOpts.dataDir, this.storeOpts.env, this.storeOpts.homeDir);
    const file = resolveAccountEnvStatePath(dataDir, accountKey);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, file);
    return next;
  }

  _requireGitHubReady() {
    const accountKey = this._activeAccountKey;
    const cfg = readAccountSyncConfig(accountKey, this.storeOpts);
    if (!cfg.owner || !cfg.repo || !cfg.repoUrl) {
      throw createAuthError('AUTH_GITHUB_NOT_CONFIGURED', '请先在「GitHub 私库同步」中配置 GitHub 私有仓库', 400);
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
    const accountKey = this._activeAccountKey;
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
        accountTag: this._accountTag(accountKey),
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

  /**
   * Inspect local DSH profiles, plugins (with Git portability status), configs, API key refs (masked),
   * and restore backups.
   */
  async inspectDshEnvironment() {
    this.requireUnlocked();
    const captured = await captureDshEnvironment(this.storeOpts);
    const envSyncState = this._readEnvSyncState(this._activeAccountKey);
    const backups = listDshBackups(this.storeOpts);
    return {
      local: captured.summary,
      envSyncState,
      backups,
      bootstrapCommand: BOOTSTRAP_INSTALL_CMD,
    };
  }

  /**
   * Capture local DSH plugins + configs + API Key `refs:` (strictly excluding `records:`),
   * encrypt them into `dsh-plugins.enc.json` & `dsh-config.enc.json`, and push to GitHub private repo.
   */
  async pushDshEnvironment(options = {}) {
    return this._enqueueSync(async () => {
      this.requireUnlocked();
      const accountKey = this._activeAccountKey;
      const cfg = this._requireGitHubReady();
      const envState = this._readEnvSyncState(accountKey);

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
      const result = {
        plugins: null,
        config: null,
      };
      const statePatch = {
        lastPushAt: new Date().toISOString(),
      };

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

      const nextEnvState = this._writeEnvSyncState(accountKey, statePatch);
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

  /**
   * Pull & decrypt `dsh-plugins.enc.json` & `dsh-config.enc.json` from GitHub private repo
   * and build a Dry-Run Diff Restore Plan (NEVER returns plaintext secrets).
   */
  async previewDshEnvironmentRestore() {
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
      envSyncState: this._readEnvSyncState(this._activeAccountKey),
      backups: listDshBackups(this.storeOpts),
    };
  }

  /**
   * Pull & decrypt fresh remote environment snapshots, create an automatic local backup,
   * and restore selected plugins, DSH configs, and API Key `refs:`.
   */
  async applyDshEnvironmentRestore(options = {}) {
    return this._enqueueSync(async () => {
      this.requireUnlocked();
      const accountKey = this._activeAccountKey;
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

      const nextEnvState = this._writeEnvSyncState(accountKey, {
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

  async upsertSshHost(input, id = null) {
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

    const nextDeleted = {
      ssh: { ...(this._data.deletedIds?.ssh || {}) },
      account: { ...(this._data.deletedIds?.account || {}) },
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
    const sync = await this._maybeAutoSyncAfterWrite();
    return { record, sync };
  }

  async recordSshTestResult(id, probeResult) {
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
    this._persistLocal({ ...this._data, sshHosts: list });
    this._emitInventory('ssh');
    await this._maybeAutoSyncAfterWrite();
    return list[idx];
  }

  async deleteSshHost(id) {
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

  dispose() {
    if (this._unsubDsh) {
      try { this._unsubDsh(); } catch {}
      this._unsubDsh = null;
    }
    this.lock('dispose', { silent: true });
    zeroBuffer(this._sealRootBuf);
    this._sealRootBuf = null;
  }
}
