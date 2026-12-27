import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  createAuthError,
  sealLocalSecretPayload,
  unsealLocalSecretPayload,
} from './crypto.js';
import {
  DEFAULT_GITHUB_API_BASE,
  DEFAULT_VAULT_BRANCH,
  DEFAULT_VAULT_FILE_PATH,
} from './github-sync.js';
import {
  resolveAccountDir,
  resolveAccountSecretsPath,
  resolveAccountSyncConfigPath,
  resolveAccountVaultPath,
  resolveDataDir,
  resolveLegacyVaultPath,
  resolvePolicyPath,
  resolveVaultPath,
} from './paths.js';

export const VAULT_DATA_SCHEMA_VERSION = 2;

export function defaultPolicy() {
  return {
    schemaVersion: 2,
    autoAuthorizeWithDshAccount: true,
    autoLockMinutes: 0, // 0 = follow DSH account login lifetime; 1..1440 = auto pause authorization after idle minutes
    lockOnIdle: true,
    allowAgentResolve: false,
  };
}

export function defaultVaultData() {
  return {
    schemaVersion: VAULT_DATA_SCHEMA_VERSION,
    revision: 0,
    updatedAt: new Date().toISOString(),
    sshHosts: [],
    accounts: [],
    deletedIds: {
      ssh: {},
      account: {},
    },
  };
}

export function defaultSyncConfig() {
  return {
    schemaVersion: 2,
    repoUrl: '',
    owner: '',
    repo: '',
    branch: DEFAULT_VAULT_BRANCH,
    filePath: DEFAULT_VAULT_FILE_PATH,
    apiBaseUrl: DEFAULT_GITHUB_API_BASE,
    proxy: '',
    autoSyncOnWrite: true,
    autoPullOnOpen: true,
    githubLogin: '',
    tokenType: '',
    tokenPreview: '',
    hasToken: false,
    hasPassphrase: false,
    passphraseMode: 'auto', // 'user' | 'auto'
    repoPrivateVerified: false,
    remoteSha: '',
    remoteRevision: 0,
    lastSyncAt: null,
    lastSyncDirection: '',
    lastSyncOk: null,
    lastSyncError: '',
    lastCommitSha: '',
  };
}

function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

export function readPolicy(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolvePolicyPath(dataDir);
  const base = defaultPolicy();
  if (!fs.existsSync(file)) return base;
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return base;
    const autoLock = Number(parsed.autoLockMinutes);
    return {
      schemaVersion: 2,
      autoAuthorizeWithDshAccount: typeof parsed.autoAuthorizeWithDshAccount === 'boolean'
        ? parsed.autoAuthorizeWithDshAccount
        : base.autoAuthorizeWithDshAccount,
      autoLockMinutes: Number.isFinite(autoLock) && autoLock >= 0 && autoLock <= 1440
        ? Math.round(autoLock)
        : base.autoLockMinutes,
      lockOnIdle: typeof parsed.lockOnIdle === 'boolean' ? parsed.lockOnIdle : base.lockOnIdle,
      allowAgentResolve: typeof parsed.allowAgentResolve === 'boolean' ? parsed.allowAgentResolve : base.allowAgentResolve,
    };
  } catch {
    return base;
  }
}

export function writePolicy(patch = {}, opts = {}) {
  const current = readPolicy(opts);
  const next = { ...current };
  if (typeof patch.autoAuthorizeWithDshAccount === 'boolean') {
    next.autoAuthorizeWithDshAccount = patch.autoAuthorizeWithDshAccount;
  }
  if (patch.autoLockMinutes !== undefined) {
    const n = Number(patch.autoLockMinutes);
    if (!Number.isFinite(n) || n < 0 || n > 1440) {
      throw createAuthError('AUTH_INVALID_POLICY', '自动暂停授权时间须为 0（跟随 DSH 账号）或 1 至 1440 分钟');
    }
    next.autoLockMinutes = Math.round(n);
  }
  if (typeof patch.lockOnIdle === 'boolean') next.lockOnIdle = patch.lockOnIdle;
  if (typeof patch.allowAgentResolve === 'boolean') next.allowAgentResolve = patch.allowAgentResolve;

  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  atomicWriteJson(resolvePolicyPath(dataDir), next);
  return next;
}

// Legacy v1 vault helpers (read-only migration support + backward compat)
export function vaultFileExists(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  return fs.existsSync(resolveVaultPath(dataDir));
}

export function legacyVaultFileExists(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  return fs.existsSync(resolveLegacyVaultPath(dataDir));
}

export function readVaultEnvelope(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveVaultPath(dataDir);
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw createAuthError('AUTH_CORRUPT_VAULT', '无法解析凭据库文件', 500);
  }
}

export function writeVaultEnvelope(envelope, opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  atomicWriteJson(resolveVaultPath(dataDir), envelope);
}

// Account-scoped v2 vault helpers
export function accountVaultFileExists(accountKey, opts = {}) {
  if (!accountKey) return false;
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  return fs.existsSync(resolveAccountVaultPath(dataDir, accountKey));
}

export function readAccountVaultEnvelope(accountKey, opts = {}) {
  if (!accountKey) return null;
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveAccountVaultPath(dataDir, accountKey);
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw createAuthError('AUTH_CORRUPT_VAULT', '无法解析本地加密凭据库文件', 500);
  }
}

export function writeAccountVaultEnvelope(accountKey, envelope, opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  atomicWriteJson(resolveAccountVaultPath(dataDir, accountKey), envelope);
}

export function readAccountSyncConfig(accountKey, opts = {}) {
  const base = defaultSyncConfig();
  if (!accountKey) return base;
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveAccountSyncConfigPath(dataDir, accountKey);
  if (!fs.existsSync(file)) return base;
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return base;
    return {
      ...base,
      ...parsed,
      schemaVersion: 2,
      autoSyncOnWrite: typeof parsed.autoSyncOnWrite === 'boolean' ? parsed.autoSyncOnWrite : base.autoSyncOnWrite,
      autoPullOnOpen: typeof parsed.autoPullOnOpen === 'boolean' ? parsed.autoPullOnOpen : base.autoPullOnOpen,
      hasToken: Boolean(parsed.hasToken),
      hasPassphrase: Boolean(parsed.hasPassphrase),
      repoPrivateVerified: Boolean(parsed.repoPrivateVerified),
    };
  } catch {
    return base;
  }
}

export function writeAccountSyncConfig(accountKey, patch = {}, opts = {}) {
  const current = readAccountSyncConfig(accountKey, opts);
  const next = {
    ...current,
    ...patch,
    schemaVersion: 2,
  };
  // Never allow secret fields in plaintext sync-config.json
  delete next.token;
  delete next.githubToken;
  delete next.passphrase;
  delete next.vaultPassphrase;

  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  atomicWriteJson(resolveAccountSyncConfigPath(dataDir, accountKey), next);
  return next;
}

export function readAccountSecretsSealed(accountKey, sealRootBuf, opts = {}) {
  if (!accountKey) return null;
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveAccountSecretsPath(dataDir, accountKey);
  if (!fs.existsSync(file)) return null;
  let envelope;
  try {
    envelope = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw createAuthError('AUTH_SEAL_CORRUPT', '本地加密配置文件已损坏', 500);
  }
  const plain = unsealLocalSecretPayload(envelope, sealRootBuf, accountKey);
  return {
    githubToken: typeof plain?.githubToken === 'string' ? plain.githubToken : '',
    vaultPassphrase: typeof plain?.vaultPassphrase === 'string' ? plain.vaultPassphrase : '',
    passphraseMode: plain?.passphraseMode === 'user' ? 'user' : 'auto',
  };
}

export function writeAccountSecretsSealed(accountKey, secretsObj, sealRootBuf, opts = {}) {
  const clean = {
    githubToken: typeof secretsObj?.githubToken === 'string' ? secretsObj.githubToken : '',
    vaultPassphrase: typeof secretsObj?.vaultPassphrase === 'string' ? secretsObj.vaultPassphrase : '',
    passphraseMode: secretsObj?.passphraseMode === 'user' ? 'user' : 'auto',
  };
  const sealed = sealLocalSecretPayload(clean, sealRootBuf, accountKey);
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  atomicWriteJson(resolveAccountSecretsPath(dataDir, accountKey), sealed);
}

/**
 * Seamlessly migrate an offline fallback account directory (`dsh-local:...`)
 * to the permanent DSH `userId` account directory (`dsh:<origin>:<userId>`) once profile resolves.
 */
export function migrateAccountDirectoryIfNeeded(fromKey, toKey, sealRootBuf, opts = {}) {
  if (!fromKey || !toKey || fromKey === toKey) return false;
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const fromDir = resolveAccountDir(dataDir, fromKey);
  const toDir = resolveAccountDir(dataDir, toKey);
  if (!fs.existsSync(fromDir) || fs.existsSync(toDir)) return false;

  fs.mkdirSync(toDir, { recursive: true, mode: 0o700 });
  const fromCfg = resolveAccountSyncConfigPath(dataDir, fromKey);
  if (fs.existsSync(fromCfg)) {
    fs.copyFileSync(fromCfg, resolveAccountSyncConfigPath(dataDir, toKey));
    fs.chmodSync(resolveAccountSyncConfigPath(dataDir, toKey), 0o600);
  }
  const fromVault = resolveAccountVaultPath(dataDir, fromKey);
  if (fs.existsSync(fromVault)) {
    fs.copyFileSync(fromVault, resolveAccountVaultPath(dataDir, toKey));
    fs.chmodSync(resolveAccountVaultPath(dataDir, toKey), 0o600);
  }
  try {
    const oldSecrets = readAccountSecretsSealed(fromKey, sealRootBuf, opts);
    if (oldSecrets) {
      writeAccountSecretsSealed(toKey, oldSecrets, sealRootBuf, opts);
    }
  } catch {
    // ignore if unseal fails
  }
  return true;
}

function sanitizeLine(val, maxLen = 256) {
  const s = String(val ?? '').trim();
  if (/[\r\n\0]/.test(s)) {
    throw createAuthError('AUTH_INVALID_INPUT', '字段包含非法换行或控制字符');
  }
  return s.slice(0, maxLen);
}

function sanitizeMultilineSecret(val, maxLen = 65536) {
  const s = String(val ?? '');
  if (s.includes('\0')) {
    throw createAuthError('AUTH_INVALID_INPUT', '机密字段包含非法空字节');
  }
  return s.slice(0, maxLen);
}

function sanitizeStringList(input, maxItems = 32, maxLen = 80) {
  const arr = Array.isArray(input)
    ? input
    : (typeof input === 'string' ? input.split(/[,，\s]+/) : []);
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    const clean = String(item ?? '').replace(/[\r\n\0]/g, '').trim().slice(0, maxLen);
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= maxItems) break;
  }
  return out;
}

function normalizeServiceSlug(raw) {
  const clean = sanitizeLine(raw || 'generic', 64).toLowerCase();
  if (!clean) return 'generic';
  if (!/^[a-z0-9][a-z0-9._-]*$/.test(clean)) {
    throw createAuthError('AUTH_INVALID_INPUT', `非法服务类型标识: ${raw}`);
  }
  return clean;
}

function normalizePort(raw) {
  if (raw === undefined || raw === null || raw === '') return 22;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw createAuthError('AUTH_INVALID_INPUT', `非法 SSH 端口: ${raw}`);
  }
  return n;
}

function normalizeExtraMap(raw, existing = {}) {
  if (raw === undefined) return { ...existing };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    const key = sanitizeLine(k, 64);
    if (!key) continue;
    out[key] = sanitizeLine(v, 512);
    count += 1;
    if (count >= 24) break;
  }
  return out;
}

function normalizeTombstoneMap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  let n = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (!k || typeof v !== 'string') continue;
    out[String(k).slice(0, 64)] = v.slice(0, 64);
    n += 1;
    if (n >= 500) break;
  }
  return out;
}

export function normalizeVaultData(raw) {
  const base = defaultVaultData();
  if (!raw || typeof raw !== 'object') return base;
  const sshHosts = Array.isArray(raw.sshHosts)
    ? raw.sshHosts.filter((x) => x && typeof x === 'object' && x.id && x.host)
    : [];
  const accounts = Array.isArray(raw.accounts)
    ? raw.accounts.filter((x) => x && typeof x === 'object' && x.id && x.name)
    : [];
  const rev = Number(raw.revision);
  return {
    schemaVersion: VAULT_DATA_SCHEMA_VERSION,
    revision: Number.isInteger(rev) && rev >= 0 ? rev : 0,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : base.updatedAt,
    sshHosts,
    accounts,
    deletedIds: {
      ssh: normalizeTombstoneMap(raw.deletedIds?.ssh),
      account: normalizeTombstoneMap(raw.deletedIds?.account),
    },
  };
}

export function buildSshHostRecord(input, existing = null) {
  const now = new Date().toISOString();
  const host = input.host !== undefined ? sanitizeLine(input.host, 253) : (existing?.host || '');
  if (!host) {
    throw createAuthError('AUTH_INVALID_INPUT', '请填写 SSH 服务器地址 (host)');
  }
  const user = input.user !== undefined ? sanitizeLine(input.user || 'root', 128) : (existing?.user || 'root');
  const port = input.port !== undefined ? normalizePort(input.port) : (existing?.port || 22);
  const name = input.name !== undefined
    ? sanitizeLine(input.name, 120) || `${user}@${host}`
    : (existing?.name || `${user}@${host}`);

  const resolveSecret = (field, clearField, isMultiline = false) => {
    if (input[clearField] === true) return '';
    if (input[field] !== undefined && String(input[field]) !== '') {
      return isMultiline ? sanitizeMultilineSecret(input[field]) : sanitizeMultilineSecret(input[field], 4096);
    }
    return existing?.[field] || '';
  };

  const password = resolveSecret('password', 'clearPassword', false);
  const privateKey = resolveSecret('privateKey', 'clearPrivateKey', true);
  const keyPath = input.clearKeyPath === true
    ? ''
    : (input.keyPath !== undefined ? sanitizeLine(input.keyPath, 1024) : (existing?.keyPath || ''));
  const passphrase = resolveSecret('passphrase', 'clearPassphrase', false);
  const sudoPassword = resolveSecret('sudoPassword', 'clearSudoPassword', false);
  const useAgent = input.useAgent !== undefined ? Boolean(input.useAgent) : Boolean(existing?.useAgent);

  return {
    id: existing?.id || crypto.randomBytes(6).toString('hex'),
    name,
    host,
    port,
    user: user || 'root',
    password,
    privateKey,
    keyPath,
    passphrase,
    sudoPassword,
    useAgent,
    insecureIgnoreHostKey: input.insecureIgnoreHostKey !== undefined
      ? Boolean(input.insecureIgnoreHostKey)
      : Boolean(existing?.insecureIgnoreHostKey),
    knownHostFingerprint: input.knownHostFingerprint !== undefined
      ? sanitizeLine(input.knownHostFingerprint, 256)
      : (existing?.knownHostFingerprint || ''),
    tags: input.tags !== undefined ? sanitizeStringList(input.tags) : (existing?.tags || []),
    allowedConsumers: input.allowedConsumers !== undefined
      ? sanitizeStringList(input.allowedConsumers)
      : (existing?.allowedConsumers || []),
    note: input.note !== undefined ? sanitizeLine(input.note, 300) : (existing?.note || ''),
    isDefault: input.isDefault !== undefined ? Boolean(input.isDefault) : Boolean(existing?.isDefault),
    lastTestedAt: existing?.lastTestedAt || null,
    lastTestOk: existing?.lastTestOk ?? null,
    lastTestSummary: existing?.lastTestSummary || '',
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
}

export function buildAccountRecord(input, existing = null) {
  const now = new Date().toISOString();
  const service = input.service !== undefined
    ? normalizeServiceSlug(input.service)
    : (existing?.service || 'generic');
  const endpoint = input.endpoint !== undefined ? sanitizeLine(input.endpoint, 512) : (existing?.endpoint || '');
  const username = input.username !== undefined ? sanitizeLine(input.username, 256) : (existing?.username || '');
  const name = input.name !== undefined
    ? sanitizeLine(input.name, 120)
    : (existing?.name || '');

  const resolveSecret = (field, clearField) => {
    if (input[clearField] === true) return '';
    if (input[field] !== undefined && String(input[field]) !== '') {
      return sanitizeMultilineSecret(input[field], 8192);
    }
    return existing?.[field] || '';
  };

  const password = resolveSecret('password', 'clearPassword');
  const token = resolveSecret('token', 'clearToken');
  const finalName = name || [service !== 'generic' ? service : '', username || endpoint].filter(Boolean).join(' · ');
  if (!finalName) {
    throw createAuthError('AUTH_INVALID_INPUT', '请至少填写账号名称、用户名或服务端地址');
  }

  return {
    id: existing?.id || crypto.randomBytes(6).toString('hex'),
    name: finalName,
    service,
    endpoint,
    username,
    password,
    token,
    extra: normalizeExtraMap(input.extra, existing?.extra || {}),
    tags: input.tags !== undefined ? sanitizeStringList(input.tags) : (existing?.tags || []),
    allowedConsumers: input.allowedConsumers !== undefined
      ? sanitizeStringList(input.allowedConsumers)
      : (existing?.allowedConsumers || []),
    note: input.note !== undefined ? sanitizeLine(input.note, 300) : (existing?.note || ''),
    isDefault: input.isDefault !== undefined ? Boolean(input.isDefault) : Boolean(existing?.isDefault),
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
}

export function getSshAuthMethods(rec) {
  const methods = [];
  if (rec.privateKey) methods.push('key');
  if (rec.keyPath) methods.push('keyPath');
  if (rec.password) methods.push('password');
  if (rec.useAgent) methods.push('agent');
  return methods;
}

export function getAccountFieldsPresent(rec) {
  const fields = [];
  if (rec.endpoint) fields.push('endpoint');
  if (rec.username) fields.push('username');
  if (rec.password) fields.push('password');
  if (rec.token) fields.push('token');
  return fields;
}

/**
 * Redacted summary for UI & cross-plugin listing. NEVER includes secret material.
 */
export function toSshHostSummary(rec) {
  return {
    id: rec.id,
    name: rec.name,
    host: rec.host,
    port: rec.port,
    user: rec.user,
    authMethods: getSshAuthMethods(rec),
    hasPassword: Boolean(rec.password),
    hasPrivateKey: Boolean(rec.privateKey),
    hasKeyPath: Boolean(rec.keyPath),
    keyPath: rec.keyPath || '',
    hasPassphrase: Boolean(rec.passphrase),
    hasSudoPassword: Boolean(rec.sudoPassword),
    useAgent: Boolean(rec.useAgent),
    insecureIgnoreHostKey: Boolean(rec.insecureIgnoreHostKey),
    knownHostFingerprint: rec.knownHostFingerprint || '',
    tags: Array.isArray(rec.tags) ? [...rec.tags] : [],
    allowedConsumers: Array.isArray(rec.allowedConsumers) ? [...rec.allowedConsumers] : [],
    note: rec.note || '',
    isDefault: Boolean(rec.isDefault),
    lastTestedAt: rec.lastTestedAt || null,
    lastTestOk: rec.lastTestOk ?? null,
    lastTestSummary: rec.lastTestSummary || '',
    createdAt: rec.createdAt || null,
    updatedAt: rec.updatedAt || null,
  };
}

export function toAccountSummary(rec) {
  return {
    id: rec.id,
    name: rec.name,
    service: rec.service || 'generic',
    endpoint: rec.endpoint || '',
    username: rec.username || '',
    fieldsPresent: getAccountFieldsPresent(rec),
    hasPassword: Boolean(rec.password),
    hasToken: Boolean(rec.token),
    extraKeys: Object.keys(rec.extra || {}),
    tags: Array.isArray(rec.tags) ? [...rec.tags] : [],
    allowedConsumers: Array.isArray(rec.allowedConsumers) ? [...rec.allowedConsumers] : [],
    note: rec.note || '',
    isDefault: Boolean(rec.isDefault),
    createdAt: rec.createdAt || null,
    updatedAt: rec.updatedAt || null,
  };
}
