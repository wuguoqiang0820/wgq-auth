import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';

export function resolveHomeDir(homeDir) {
  return homeDir || process.env.HOME || process.env.USERPROFILE || os.homedir();
}

export function resolveDataDir(customDir, env = process.env, homeDir) {
  if (customDir) return path.resolve(customDir);
  if (env.DSH_AUTH_DIR && env.DSH_AUTH_DIR.trim()) {
    return path.resolve(expandHomePath(env.DSH_AUTH_DIR.trim(), resolveHomeDir(homeDir)));
  }
  return path.join(resolveHomeDir(homeDir), '.dsh-auth');
}

export function resolveVaultPath(dataDir) {
  return path.join(dataDir, 'vault.enc.json');
}

export function resolveLegacyVaultPath(dataDir) {
  return resolveVaultPath(dataDir);
}

export function resolvePolicyPath(dataDir) {
  return path.join(dataDir, 'policy.json');
}

export function resolveAuditPath(dataDir) {
  return path.join(dataDir, 'audit.jsonl');
}

export function resolveIdentityCachePath(dataDir) {
  return path.join(dataDir, 'dsh-identity-cache.json');
}

export function resolveSealKeyPath(dataDir) {
  return path.join(dataDir, '.seal-key');
}

export function accountHashOf(accountKey) {
  const clean = String(accountKey || '').trim();
  if (!clean) {
    throw new Error('accountKey is required');
  }
  return crypto.createHash('sha256').update(clean, 'utf8').digest('hex').slice(0, 24);
}

export function resolveAccountDir(dataDir, accountKey) {
  return path.join(dataDir, 'accounts', accountHashOf(accountKey));
}

export function resolveAccountVaultPath(dataDir, accountKey) {
  return path.join(resolveAccountDir(dataDir, accountKey), 'vault.enc.json');
}

export function resolveAccountSyncConfigPath(dataDir, accountKey) {
  return path.join(resolveAccountDir(dataDir, accountKey), 'sync-config.json');
}

export function resolveAccountSecretsPath(dataDir, accountKey) {
  return path.join(resolveAccountDir(dataDir, accountKey), 'secrets.enc.json');
}

export function resolveSshConfigPath(homeDir) {
  return path.join(resolveHomeDir(homeDir), '.ssh', 'config');
}

export function resolveDshHome(customDshHome, env = process.env, homeDir) {
  if (customDshHome) return path.resolve(customDshHome);
  if (env.DSH_HOME && env.DSH_HOME.trim()) {
    return path.resolve(expandHomePath(env.DSH_HOME.trim(), resolveHomeDir(homeDir)));
  }
  return path.join(resolveHomeDir(homeDir), '.dsh');
}

export function resolveInstalledPluginsDir(dataDir) {
  return path.join(dataDir, 'installed-plugins');
}

export function resolveBackupsDir(dataDir) {
  return path.join(dataDir, 'backups');
}

export function resolveAccountEnvStatePath(dataDir, accountKey) {
  return path.join(resolveAccountDir(dataDir, accountKey), 'env-sync-state.json');
}

export function deriveSiblingVaultPath(vaultFilePath, siblingName) {
  const clean = String(vaultFilePath || 'vault.enc.json').replace(/^\/+/, '');
  const idx = clean.lastIndexOf('/');
  if (idx < 0) return siblingName;
  return `${clean.slice(0, idx + 1)}${siblingName}`;
}

export function expandHomePath(rawPath, homeDir) {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  if (s === '~') return resolveHomeDir(homeDir);
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(resolveHomeDir(homeDir), s.slice(2));
  }
  return s;
}
