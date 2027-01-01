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
  expandHomePath,
  resolveAccountDir,
  resolveAccountEnvStatePath,
  resolveAccountSecretsPath,
  resolveAccountSyncConfigPath,
  resolveAccountVaultPath,
  resolveDataDir,
  resolveIdentityCachePath,
  resolveLegacyVaultPath,
  resolvePolicyPath,
  resolveSealKeyPath,
  resolveVaultPath,
} from './paths.js';

export const VAULT_DATA_SCHEMA_VERSION = 2;
export const LOCAL_WORKSPACE_KEY = 'local-default';
const CREDENTIAL_SEAL_KEY = 'wgq-auth/local-seal-root';

export function defaultPolicy() {
  return {
    schemaVersion: 2,
    autoLockMinutes: 0, // 0 = always active unless manually paused; 1..1440 = auto pause injection after idle minutes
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
    sshKeys: [],
    deletedIds: {
      ssh: {},
      account: {},
      sshKey: {},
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

/**
 * Resolve or initialize the 32-byte machine seal root key used ONLY to wrap
 * local secrets (`secrets.enc.json` holding GitHub PAT & vault passphrase).
 * Prefers official DSH `ctx.credentials` when mounted; falls back to 0600 `.seal-key`.
 */
export async function resolveSealRootKey(ctx, storeOpts = {}) {
  const credentials = typeof ctx?.get === 'function' ? ctx.get('credentials') : ctx?.credentials;
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveSealKeyPath(dataDir);

  if (credentials && typeof credentials.readRecord === 'function') {
    try {
      const rec = await credentials.readRecord(CREDENTIAL_SEAL_KEY);
      const b64 = rec?.kind === 'grant' ? rec?.payload?.keyB64 : '';
      if (typeof b64 === 'string' && b64) {
        const buf = Buffer.from(b64, 'base64');
        if (buf.length === 32) return buf;
      }
    } catch {
      // fall through to local file
    }
  }

  if (fs.existsSync(file)) {
    try {
      const raw = fs.readFileSync(file, 'utf8').trim();
      const buf = Buffer.from(raw, 'base64');
      if (buf.length === 32) {
        if (credentials && typeof credentials.modifyRecord === 'function') {
          try {
            await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, async (cur) => (
              cur ? undefined : { kind: 'grant', payload: { version: 1, keyB64: raw } }
            ));
          } catch {}
        }
        return buf;
      }
    } catch {
      // regenerate below if unreadable
    }
  }

  const fresh = crypto.randomBytes(32);
  const b64 = fresh.toString('base64');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, `${b64}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);

  if (credentials && typeof credentials.modifyRecord === 'function') {
    try {
      await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, async (cur) => (
        cur ? undefined : { kind: 'grant', payload: { version: 1, keyB64: b64 } }
      ));
    } catch {}
  }

  return fresh;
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
  if (patch.autoLockMinutes !== undefined) {
    const n = Number(patch.autoLockMinutes);
    if (!Number.isFinite(n) || n < 0 || n > 1440) {
      throw createAuthError('AUTH_INVALID_POLICY', '空闲自动暂停时间须为 0（持续保持）或 1 至 1440 分钟');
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

// Workspace-scoped v2 vault helpers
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
 * One-time seamless migration from an earlier DSH-account-scoped directory
 * (`accounts/<hash(dsh:...)>`) into the login-free `local-default` workspace so
 * existing GitHub config, tokens, passphrases, and vault entries are preserved.
 */
export function migratePreviousDshAccountToLocalDefault(sealRootBuf, opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const targetDir = resolveAccountDir(dataDir, LOCAL_WORKSPACE_KEY);
  if (fs.existsSync(targetDir)) return false;

  const cachePath = resolveIdentityCachePath(dataDir);
  if (!fs.existsSync(cachePath)) return false;

  let cache;
  try {
    cache = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
  } catch {
    return false;
  }
  if (!cache || typeof cache !== 'object') return false;

  const entries = Object.values(cache)
    .filter((v) => v && typeof v === 'object')
    .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));

  const candidateKeys = [];
  for (const item of entries) {
    const origin = String(item.origin || 'https://platform.deepseek.com');
    if (item.userId) candidateKeys.push(`dsh:${origin}:${item.userId}`);
    if (item.fallbackKey) candidateKeys.push(String(item.fallbackKey));
  }

  for (const oldKey of candidateKeys) {
    if (!oldKey || oldKey === LOCAL_WORKSPACE_KEY) continue;
    const fromDir = resolveAccountDir(dataDir, oldKey);
    if (!fs.existsSync(fromDir)) continue;

    let unsealed;
    try {
      unsealed = readAccountSecretsSealed(oldKey, sealRootBuf, opts);
    } catch {
      continue;
    }
    if (!unsealed) continue;

    fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    writeAccountSecretsSealed(LOCAL_WORKSPACE_KEY, unsealed, sealRootBuf, opts);

    for (const resolver of [resolveAccountSyncConfigPath, resolveAccountVaultPath, resolveAccountEnvStatePath]) {
      const src = resolver(dataDir, oldKey);
      if (fs.existsSync(src)) {
        const dst = resolver(dataDir, LOCAL_WORKSPACE_KEY);
        fs.copyFileSync(src, dst);
        try { fs.chmodSync(dst, 0o600); } catch {}
      }
    }
    return true;
  }

  return false;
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

export function normalizeSshAlias(raw) {
  const s = sanitizeLine(raw, 80);
  if (!s) return '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(s)) {
    throw createAuthError('AUTH_INVALID_INPUT', 'SSH 别名仅支持字母、数字、点、下划线和连字符，且须以字母或数字开头');
  }
  return s;
}

export function normalizeProxyJump(raw) {
  const s = sanitizeLine(raw, 256);
  if (!s) return '';
  const hops = s.split(',').map((h) => h.trim()).filter(Boolean);
  if (hops.length === 0 || hops.length > 4) {
    throw createAuthError('AUTH_INVALID_INPUT', 'ProxyJump 跳板配置无效（最多支持 4 跳）');
  }
  for (const hop of hops) {
    if (hop.startsWith('-') || !/^[A-Za-z0-9._@:[\]-]{1,128}$/.test(hop)) {
      throw createAuthError('AUTH_INVALID_INPUT', `ProxyJump 包含非法跳板地址: ${hop}`);
    }
  }
  return hops.join(',');
}

export function normalizeHostKeyAlias(raw) {
  const s = sanitizeLine(raw, 128);
  if (!s) return '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(s)) {
    throw createAuthError('AUTH_INVALID_INPUT', 'HostKeyAlias 仅支持字母、数字、点、冒号、下划线和连字符，且须以字母或数字开头');
  }
  return s;
}

function normalizeSshKeyId(raw) {
  const s = sanitizeLine(raw, 64);
  if (!s) return '';
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(s)) {
    throw createAuthError('AUTH_INVALID_INPUT', `无效的关联私钥 ID: ${raw}`);
  }
  return s;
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
  const sshKeys = Array.isArray(raw.sshKeys)
    ? raw.sshKeys.filter((x) => x && typeof x === 'object' && x.id && x.privateKey)
    : [];
  const rev = Number(raw.revision);
  return {
    schemaVersion: VAULT_DATA_SCHEMA_VERSION,
    revision: Number.isInteger(rev) && rev >= 0 ? rev : 0,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : base.updatedAt,
    sshHosts,
    accounts,
    sshKeys,
    deletedIds: {
      ssh: normalizeTombstoneMap(raw.deletedIds?.ssh),
      account: normalizeTombstoneMap(raw.deletedIds?.account),
      sshKey: normalizeTombstoneMap(raw.deletedIds?.sshKey),
    },
  };
}

export function buildSshHostRecord(input, existing = null) {
  const now = new Date().toISOString();
  const host = input.host !== undefined ? sanitizeLine(input.host, 253) : (existing?.host || '');
  if (!host) {
    throw createAuthError('AUTH_INVALID_INPUT', '请填写 SSH 服务器地址 (host)');
  }
  if (host.startsWith('-') || /\s/.test(host)) {
    throw createAuthError('AUTH_INVALID_INPUT', 'SSH 服务器地址不得以 - 开头或包含空白字符');
  }
  const user = input.user !== undefined ? sanitizeLine(input.user || 'root', 128) : (existing?.user || 'root');
  if (user && (user.startsWith('-') || /\s/.test(user))) {
    throw createAuthError('AUTH_INVALID_INPUT', 'SSH 用户名不得以 - 开头或包含空白字符');
  }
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
  const alias = input.alias !== undefined ? normalizeSshAlias(input.alias) : (existing?.alias || '');
  const proxyJump = input.proxyJump !== undefined ? normalizeProxyJump(input.proxyJump) : (existing?.proxyJump || '');
  const hostKeyAlias = input.hostKeyAlias !== undefined ? normalizeHostKeyAlias(input.hostKeyAlias) : (existing?.hostKeyAlias || '');
  const sshKeyId = input.clearSshKeyId === true
    ? ''
    : (input.sshKeyId !== undefined ? normalizeSshKeyId(input.sshKeyId) : (existing?.sshKeyId || ''));

  return {
    id: existing?.id || crypto.randomBytes(6).toString('hex'),
    name,
    alias,
    host,
    port,
    user: user || 'root',
    proxyJump,
    hostKeyAlias,
    sshKeyId,
    password,
    privateKey,
    keyPath,
    passphrase,
    sudoPassword,
    useAgent,
    insecureIgnoreHostKey: input.insecureIgnoreHostKey !== undefined
      ? Boolean(input.insecureIgnoreHostKey)
      : Boolean(existing?.insecureIgnoreHostKey),
    knownHostFingerprint: input.clearKnownHostFingerprint === true
      ? ''
      : (input.knownHostFingerprint !== undefined
        ? sanitizeLine(input.knownHostFingerprint, 256)
        : (existing?.knownHostFingerprint || '')),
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

function normalizeSshKeyPathForMatch(raw, homeDir) {
  const clean = String(raw || '').trim();
  if (!clean) return '';
  const expanded = expandHomePath(clean, homeDir);
  return path.isAbsolute(expanded) ? path.normalize(expanded) : expanded;
}

function resolveSshKeyIdentityForMatch(rec, sshKeys, homeDir) {
  const keyId = String(rec?.sshKeyId || '').trim();
  if (keyId) {
    const linked = findLinkedSshKey(rec, sshKeys);
    if (linked?.filename) {
      return normalizeSshKeyPathForMatch(`~/.ssh/${linked.filename}`, homeDir);
    }
    const fallbackPath = normalizeSshKeyPathForMatch(rec?.keyPath, homeDir);
    return fallbackPath || `keyId:${keyId}`;
  }
  return normalizeSshKeyPathForMatch(rec?.keyPath, homeDir);
}

/**
 * Determine whether two SSH host configurations represent the same SSH connection entry.
 * Matches on normalized (host, port, user, proxyJump), allowing multiple entries for the
 * same endpoint ONLY when they have distinct names/aliases AND distinct non-empty keys
 * (e.g. multiple git@github.com identities with separate IdentityFile / sshKeyId keys).
 */
export function isSameSshHostConfig(a, b, { homeDir, sshKeys = [] } = {}) {
  if (!a || !b) return false;
  const hostA = String(a.host || '').trim().toLowerCase();
  const hostB = String(b.host || '').trim().toLowerCase();
  if (!hostA || hostA !== hostB) return false;

  const portA = Number(a.port) || 22;
  const portB = Number(b.port) || 22;
  if (portA !== portB) return false;

  const userA = String(a.user || 'root').trim() || 'root';
  const userB = String(b.user || 'root').trim() || 'root';
  if (userA !== userB) return false;

  const jumpA = String(a.proxyJump || '').trim().toLowerCase();
  const jumpB = String(b.proxyJump || '').trim().toLowerCase();
  if (jumpA !== jumpB) return false;

  const nameA = String(a.name || '').trim().toLowerCase();
  const nameB = String(b.name || '').trim().toLowerCase();
  const aliasA = String(a.alias || '').trim().toLowerCase();
  const aliasB = String(b.alias || '').trim().toLowerCase();
  if (
    (nameA && nameB && nameA === nameB)
    || (aliasA && aliasB && aliasA === aliasB)
    || (aliasA && nameB && aliasA === nameB)
    || (nameA && aliasB && nameA === aliasB)
  ) {
    return true;
  }

  const keyIdA = String(a.sshKeyId || '').trim();
  const keyIdB = String(b.sshKeyId || '').trim();
  if (keyIdA && keyIdB) {
    return keyIdA === keyIdB;
  }

  const pathA = resolveSshKeyIdentityForMatch(a, sshKeys, homeDir);
  const pathB = resolveSshKeyIdentityForMatch(b, sshKeys, homeDir);
  return !pathA || !pathB || pathA === pathB;
}

export function findDuplicateSshHost(existingHosts = [], candidate, { excludeId = '', homeDir, sshKeys = [] } = {}) {
  if (!candidate) return null;
  for (const item of existingHosts || []) {
    if (!item || (excludeId && item.id === excludeId)) continue;
    if (isSameSshHostConfig(item, candidate, { homeDir, sshKeys })) {
      return item;
    }
  }
  return null;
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

export function findLinkedSshKey(rec, sshKeys = []) {
  if (!rec?.sshKeyId || !Array.isArray(sshKeys) || sshKeys.length === 0) return null;
  return sshKeys.find((k) => k && k.id === rec.sshKeyId) || null;
}

/**
 * Resolve effective SSH connection material by merging an optional linked sshKeys entry.
 * When a host explicitly binds `sshKeyId` to an existing vault key, that linked key takes
 * precedence over legacy inline `privateKey` / `keyPath` so probing, cross-plugin consumers,
 * and `~/.ssh/config.d` export all use the exact same identity.
 */
export function resolveEffectiveSshHost(rec, sshKeys = []) {
  if (!rec) return null;
  const linked = findLinkedSshKey(rec, sshKeys);
  const privateKey = linked?.privateKey || rec.privateKey || '';
  const passphrase = linked?.privateKey
    ? (linked.passphrase || (linked.encrypted ? rec.passphrase : '') || '')
    : (rec.passphrase || '');
  const keyPath = (linked?.filename ? `~/.ssh/${linked.filename}` : '') || rec.keyPath || '';
  return {
    ...rec,
    privateKey,
    passphrase,
    keyPath,
    linkedKey: linked ? toSshKeySummary(linked) : null,
  };
}

export function getSshAuthMethods(rec, sshKeys = []) {
  const linked = findLinkedSshKey(rec, sshKeys);
  const methods = [];
  if (rec.privateKey || linked?.privateKey) methods.push('key');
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
export function toSshHostSummary(rec, sshKeys = []) {
  const linked = findLinkedSshKey(rec, sshKeys);
  return {
    id: rec.id,
    name: rec.name,
    alias: rec.alias || '',
    host: rec.host,
    port: rec.port,
    user: rec.user,
    proxyJump: rec.proxyJump || '',
    hostKeyAlias: rec.hostKeyAlias || '',
    sshKeyId: rec.sshKeyId || '',
    linkedKeyName: linked?.name || '',
    linkedKeyFilename: linked?.filename || '',
    linkedKeyFingerprint: linked?.fingerprint || '',
    authMethods: getSshAuthMethods(rec, sshKeys),
    hasPassword: Boolean(rec.password),
    hasPrivateKey: Boolean(rec.privateKey || linked?.privateKey),
    hasInlinePrivateKey: Boolean(rec.privateKey),
    hasKeyPath: Boolean(rec.keyPath),
    keyPath: rec.keyPath || '',
    hasPassphrase: Boolean(linked?.privateKey ? (linked.passphrase || rec.passphrase) : rec.passphrase),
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

export function buildSshKeyRecord(input, existing = null) {
  const now = new Date().toISOString();
  const resolveSecret = (field, clearField, isMultiline = false) => {
    if (input[clearField] === true) return '';
    if (input[field] !== undefined && String(input[field]) !== '') {
      return isMultiline ? sanitizeMultilineSecret(input[field]) : sanitizeMultilineSecret(input[field], 4096);
    }
    return existing?.[field] || '';
  };

  const privateKey = resolveSecret('privateKey', 'clearPrivateKey', true);
  if (!privateKey) {
    throw createAuthError('AUTH_INVALID_INPUT', 'SSH 私钥内容不能为空');
  }
  const filename = input.filename !== undefined
    ? sanitizeLine(input.filename, 120)
    : (existing?.filename || 'id_ed25519');
  const name = input.name !== undefined
    ? (sanitizeLine(input.name, 120) || filename)
    : (existing?.name || filename);
  const publicKey = input.clearPublicKey === true
    ? ''
    : (input.publicKey !== undefined ? sanitizeLine(input.publicKey, 8192) : (existing?.publicKey || ''));
  const passphrase = resolveSecret('passphrase', 'clearPassphrase', false);

  return {
    id: existing?.id || crypto.randomBytes(6).toString('hex'),
    name,
    filename,
    privateKey,
    publicKey,
    passphrase,
    keyType: input.keyType !== undefined ? sanitizeLine(input.keyType, 32) : (existing?.keyType || ''),
    bits: input.bits !== undefined ? (Number(input.bits) || 0) : (Number(existing?.bits) || 0),
    format: input.format !== undefined ? sanitizeLine(input.format, 32) : (existing?.format || ''),
    encrypted: input.encrypted !== undefined ? Boolean(input.encrypted) : Boolean(existing?.encrypted),
    fingerprint: input.fingerprint !== undefined ? sanitizeLine(input.fingerprint, 128) : (existing?.fingerprint || ''),
    sourceHost: input.sourceHost !== undefined ? sanitizeLine(input.sourceHost, 128) : (existing?.sourceHost || ''),
    tags: input.tags !== undefined ? sanitizeStringList(input.tags) : (existing?.tags || []),
    note: input.note !== undefined ? sanitizeLine(input.note, 300) : (existing?.note || ''),
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
}

/**
 * Redacted SSH key summary for UI & cross-plugin listing. NEVER contains privateKey or passphrase.
 */
export function toSshKeySummary(rec) {
  return {
    id: rec.id,
    name: rec.name,
    filename: rec.filename || 'id_ed25519',
    keyType: rec.keyType || '',
    bits: Number(rec.bits) || 0,
    format: rec.format || '',
    encrypted: Boolean(rec.encrypted),
    fingerprint: rec.fingerprint || '',
    hasPrivateKey: Boolean(rec.privateKey),
    hasPublicKey: Boolean(rec.publicKey),
    publicKey: rec.publicKey || '',
    hasPassphrase: Boolean(rec.passphrase),
    sourceHost: rec.sourceHost || '',
    tags: Array.isArray(rec.tags) ? [...rec.tags] : [],
    note: rec.note || '',
    createdAt: rec.createdAt || null,
    updatedAt: rec.updatedAt || null,
  };
}
