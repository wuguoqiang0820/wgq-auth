import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAuthError, redactSecretText } from './crypto.js';
import { expandHomePath, resolveHomeDir, resolveSshConfigPath } from './paths.js';
import { inspectPrivateKeyMetadata, normalizePemContent, resolveSshDir } from './ssh-keys.js';
import { findLinkedSshKey } from './vault-store.js';

export const MANAGED_CONFIG_D_FILE = '90-wgq-auth.conf';
const SAFE_CONF_FILE_RE = /^[A-Za-z0-9._-]{1,64}\.conf$/;

function runSshKeygenExec(args, timeoutMs = 15000) {
  return new Promise((resolve) => {
    execFile('ssh-keygen', args, {
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        errCode: err?.code,
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
        message: err?.message || '',
      });
    });
  });
}

/**
 * Generate a fresh OpenSSH key pair (`ed25519` or `rsa`) in a 0700 temp directory
 * and return normalized PEM privateKey, publicKey, and extracted metadata.
 */
export async function generateSshKeyPair({
  type = 'ed25519',
  bits = 4096,
  comment = '',
  passphrase = '',
} = {}) {
  const cleanType = String(type || 'ed25519').trim().toLowerCase();
  if (cleanType !== 'ed25519' && cleanType !== 'rsa') {
    throw createAuthError('AUTH_INVALID_INPUT', '仅支持生成 ed25519 或 rsa 密钥类型', 400);
  }
  const cleanBits = cleanType === 'rsa' ? Number(bits || 4096) : 256;
  if (cleanType === 'rsa' && ![2048, 3072, 4096].includes(cleanBits)) {
    throw createAuthError('AUTH_INVALID_INPUT', 'RSA 密钥位数仅支持 2048 / 3072 / 4096', 400);
  }
  const cleanComment = String(comment || '').replace(/[\r\n\0]+/g, ' ').trim().slice(0, 120);
  const cleanPass = String(passphrase ?? '');
  if (cleanPass.includes('\0') || cleanPass.length > 256) {
    throw createAuthError('AUTH_INVALID_INPUT', '密钥口令格式无效或超过 256 字符上限', 400);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-keygen-'));
  try {
    if (process.platform !== 'win32') {
      try { fs.chmodSync(tmpDir, 0o700); } catch {}
    }
    const keyFile = path.join(tmpDir, 'key');
    const args = ['-q', '-t', cleanType];
    if (cleanType === 'rsa') {
      args.push('-b', String(cleanBits));
    }
    args.push('-f', keyFile, '-C', cleanComment, '-N', cleanPass);

    const res = await runSshKeygenExec(args, 20000);
    if (!res.ok) {
      if (res.errCode === 'ENOENT') {
        throw createAuthError('AUTH_TOOL_MISSING', '本机未找到 ssh-keygen 命令，无法生成 SSH 密钥对', 500);
      }
      const msg = redactSecretText(res.stderr || res.message || 'ssh-keygen 执行失败', [cleanPass]);
      throw createAuthError('AUTH_KEYGEN_FAILED', `生成 SSH 密钥失败: ${msg.trim()}`, 500);
    }

    const privateKey = normalizePemContent(fs.readFileSync(keyFile, 'utf8'));
    const publicKey = fs.readFileSync(`${keyFile}.pub`, 'utf8').trim();
    const metadata = await inspectPrivateKeyMetadata(privateKey, { publicKey });
    return {
      privateKey,
      publicKey: metadata.publicKey || publicKey,
      metadata,
    };
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

export function validateConfigDFileName(raw = MANAGED_CONFIG_D_FILE) {
  const name = String(raw || MANAGED_CONFIG_D_FILE).trim();
  if (!name || name.includes('/') || name.includes('\\') || name.includes('..') || !SAFE_CONF_FILE_RE.test(name)) {
    throw createAuthError('AUTH_INVALID_INPUT', '配置文件名须为安全 .conf 文件名（如 90-wgq-auth.conf）', 400);
  }
  return name;
}

export function deriveSshAlias(record, usedAliases = new Set()) {
  const explicit = String(record?.alias || '').trim();
  let base = explicit && /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(explicit)
    ? explicit
    : String(record?.name || '')
        .trim()
        .replace(/[^A-Za-z0-9._-]+/g, '-')
        .replace(/^[^A-Za-z0-9]+/, '')
        .replace(/-+$/, '')
        .slice(0, 64);

  if (!base) {
    const hostSlug = String(record?.host || '')
      .trim()
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^[^A-Za-z0-9]+/, '')
      .slice(0, 48);
    base = hostSlug || `host-${String(record?.id || 'ssh').slice(0, 6)}`;
  }

  let candidate = base;
  let seq = 2;
  while (usedAliases.has(candidate.toLowerCase())) {
    candidate = `${base.slice(0, 72)}-${seq}`;
    seq += 1;
  }
  usedAliases.add(candidate.toLowerCase());
  return candidate;
}

export function hasConfigDIncludeDirective(rawConfig) {
  let inConditionalBlock = false;
  for (const rawLine of String(rawConfig || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const hostMatch = line.match(/^host(?:\s*=\s*|\s+)(.+)$/i);
    if (hostMatch) {
      const patterns = hostMatch[1].trim().split(/\s+/).filter(Boolean);
      inConditionalBlock = !(patterns.length === 1 && patterns[0] === '*');
      continue;
    }
    const matchMatch = line.match(/^match(?:\s*=\s*|\s+)(.+)$/i);
    if (matchMatch) {
      inConditionalBlock = !/^all$/i.test(matchMatch[1].trim());
      continue;
    }
    if (!inConditionalBlock && /^include\s+/i.test(line)) {
      const rest = line.replace(/^include\s+/i, '').trim();
      const tokens = rest.split(/\s+/).map((t) => t.replace(/^["']|["']$/g, ''));
      for (const tok of tokens) {
        if (
          tok === '~/.ssh/config.d/*.conf'
          || tok === 'config.d/*.conf'
          || tok === '~/.ssh/config.d/*'
          || tok === 'config.d/*'
          || tok.endsWith('/.ssh/config.d/*.conf')
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function formatPortableIdentityPath(rawPath, homeDir) {
  const clean = String(rawPath || '').trim();
  if (!clean) return '';
  const home = resolveHomeDir(homeDir);
  if (clean.startsWith('~/')) return clean;
  const resolved = path.resolve(expandHomePath(clean, home));
  const rel = path.relative(home, resolved);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return `~/${rel.replace(/\\/g, '/')}`;
  }
  return resolved;
}

function sanitizeConfigComment(text) {
  return String(text || '').replace(/[\r\n\0]+/g, ' ').trim().slice(0, 160);
}

function extractConcreteHostAliases(rawConfig) {
  const out = [];
  for (const rawLine of String(rawConfig || '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^host(?:\s*=\s*|\s+)(.+)$/i);
    if (!match) continue;
    const tokens = match[1].trim().split(/\s+/).filter(Boolean);
    for (const tok of tokens) {
      const clean = tok.replace(/^["']|["']$/g, '');
      if (clean && !/[*?!]/.test(clean)) out.push(clean);
    }
  }
  return out;
}

function collectEarlierSshAliases(configDDir, mainConfigRaw, safeFileName, hasInclude) {
  const aliasToSource = new Map();
  // 1. Concrete Host blocks in ~/.ssh/config that appear BEFORE any Include of config.d
  if (hasInclude) {
    const preIncludeLines = [];
    for (const rawLine of String(mainConfigRaw || '').split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (/^include\s+/i.test(trimmed) && trimmed.includes('config.d')) {
        break;
      }
      preIncludeLines.push(rawLine);
    }
    for (const alias of extractConcreteHostAliases(preIncludeLines.join('\n'))) {
      const key = alias.toLowerCase();
      if (!aliasToSource.has(key)) aliasToSource.set(key, '~/.ssh/config');
    }
  }

  // 2. Files inside ~/.ssh/config.d/*.conf that sort lexicographically BEFORE safeFileName
  try {
    if (fs.existsSync(configDDir) && fs.statSync(configDDir).isDirectory()) {
      const files = fs.readdirSync(configDDir)
        .filter((f) => f.endsWith('.conf') && f < safeFileName)
        .sort();
      for (const f of files) {
        const full = path.join(configDDir, f);
        try {
          if (!fs.statSync(full).isFile()) continue;
          const raw = fs.readFileSync(full, 'utf8');
          for (const alias of extractConcreteHostAliases(raw)) {
            const key = alias.toLowerCase();
            if (!aliasToSource.has(key)) aliasToSource.set(key, `~/.ssh/config.d/${f}`);
          }
        } catch {}
      }
    }
  } catch {}

  return aliasToSource;
}

function isSafeSshConfigValue(val) {
  const s = String(val || '').trim();
  return Boolean(s) && !/[\r\n\0\s]/.test(s);
}

/**
 * Dry-Run preview of rendering managed SSH hosts into `~/.ssh/config.d/90-wgq-auth.conf`.
 * NEVER mutates any file on disk.
 */
export function planSshConfigSync({
  sshHosts = [],
  sshKeys = [],
  selectedIds = null,
  homeDir,
  fileName = MANAGED_CONFIG_D_FILE,
} = {}) {
  const safeFileName = validateConfigDFileName(fileName);
  const sshDir = resolveSshDir(homeDir);
  const configDDir = path.join(sshDir, 'config.d');
  const targetPath = path.join(configDDir, safeFileName);
  const mainConfigPath = resolveSshConfigPath(homeDir);

  const selectedSet = Array.isArray(selectedIds)
    ? new Set(selectedIds.map((id) => String(id)))
    : null;
  const targetHosts = (sshHosts || []).filter((h) => h && h.host && (!selectedSet || selectedSet.has(h.id)));

  const usedAliases = new Set();
  const entries = [];
  const warnings = [];
  const blocks = [
    '# Managed by @wgq/dsh-auth — DO NOT EDIT MANUALLY',
    '# Modify entries inside DSH「凭据中心」and re-sync to update this file.',
    '',
  ];

  for (const rec of targetHosts) {
    const alias = deriveSshAlias(rec, usedAliases);
    const host = String(rec.host || '').trim();
    const port = Number(rec.port) || 22;
    const user = String(rec.user || 'root').trim() || 'root';
    const proxyJump = String(rec.proxyJump || '').trim();
    const hostKeyAlias = String(rec.hostKeyAlias || '').trim();

    if (!isSafeSshConfigValue(host) || !isSafeSshConfigValue(user)) {
      warnings.push(`跳过包含空白或非法字符的主机「${rec.name}」`);
      continue;
    }

    const linkedKey = findLinkedSshKey(rec, sshKeys);
    let identityFile = '';
    if (linkedKey?.filename) {
      identityFile = `~/.ssh/${linkedKey.filename}`;
    } else if (rec.keyPath) {
      identityFile = formatPortableIdentityPath(rec.keyPath, homeDir);
    }

    let keyExistsOnDisk = null;
    if (identityFile) {
      const expanded = expandHomePath(identityFile, homeDir);
      try {
        keyExistsOnDisk = fs.existsSync(expanded) && fs.statSync(expanded).isFile();
      } catch {
        keyExistsOnDisk = false;
      }
      if (!keyExistsOnDisk) {
        warnings.push(`主机「${alias}」引用的私钥 ${identityFile} 尚未落盘本机，建议先恢复私钥`);
      }
    }

    const lines = [];
    const commentParts = [rec.name !== alias ? rec.name : '', rec.note || ''].map(sanitizeConfigComment).filter(Boolean);
    if (commentParts.length > 0) {
      lines.push(`# ${commentParts.join(' · ')}`);
    }
    lines.push(`Host ${alias}`);
    lines.push(`    HostName ${host}`);
    if (port !== 22) {
      lines.push(`    Port ${port}`);
    }
    lines.push(`    User ${user}`);
    if (proxyJump && isSafeSshConfigValue(proxyJump)) {
      lines.push(`    ProxyJump ${proxyJump}`);
    }
    if (hostKeyAlias && isSafeSshConfigValue(hostKeyAlias)) {
      lines.push(`    HostKeyAlias ${hostKeyAlias}`);
    }
    if (identityFile) {
      if (/[\r\n\0"]/.test(identityFile)) {
        warnings.push(`主机「${alias}」的私钥路径包含不支持的引号或控制字符，已跳过 IdentityFile 输出`);
      } else {
        const formattedId = /\s/.test(identityFile) ? `"${identityFile}"` : identityFile;
        lines.push(`    IdentityFile ${formattedId}`);
        lines.push('    IdentitiesOnly yes');
      }
    }
    lines.push('    GSSAPIAuthentication no');
    lines.push('    ServerAliveInterval 30');
    lines.push('    ServerAliveCountMax 3');
    lines.push('    TCPKeepAlive yes');

    blocks.push(lines.join('\n'), '');
    entries.push({
      id: rec.id,
      name: rec.name,
      alias,
      host,
      port,
      user,
      proxyJump,
      hostKeyAlias,
      identityFile,
      keyExistsOnDisk,
      linkedKeyId: linkedKey?.id || '',
      linkedKeyFilename: linkedKey?.filename || '',
      sshCommand: `ssh ${alias}`,
    });
  }

  const renderedContent = `${blocks.join('\n').trimEnd()}\n`;
  let existingContent = '';
  let targetExists = false;
  try {
    if (fs.lstatSync(sshDir).isSymbolicLink()) {
      warnings.push(`目录 ${sshDir} 是符号链接，出于安全策略执行时将拒绝写入`);
    }
  } catch {}
  try {
    if (fs.lstatSync(configDDir).isSymbolicLink()) {
      warnings.push(`目录 ${configDDir} 是符号链接，出于安全策略执行时将拒绝写入`);
    }
  } catch {}
  try {
    const lst = fs.lstatSync(targetPath);
    if (lst.isSymbolicLink()) {
      warnings.push(`目标文件 ${targetPath} 是符号链接，出于安全策略执行时将拒绝覆盖`);
    } else if (lst.isFile()) {
      targetExists = true;
      existingContent = fs.readFileSync(targetPath, 'utf8');
    }
  } catch {}

  let mainConfigExists = false;
  let mainConfigRaw = '';
  try {
    const lst = fs.lstatSync(mainConfigPath);
    if (!lst.isSymbolicLink() && lst.isFile()) {
      mainConfigExists = true;
      mainConfigRaw = fs.readFileSync(mainConfigPath, 'utf8');
    }
  } catch {}

  const hasInclude = mainConfigExists ? hasConfigDIncludeDirective(mainConfigRaw) : false;
  const willUpdateMainConfig = !hasInclude;
  const changed = !targetExists || existingContent !== renderedContent || willUpdateMainConfig;

  const earlierAliases = collectEarlierSshAliases(configDDir, mainConfigRaw, safeFileName, hasInclude);
  const shadowedAliases = [];
  for (const entry of entries) {
    const shadowSource = earlierAliases.get(entry.alias.toLowerCase());
    if (shadowSource) {
      shadowedAliases.push({ alias: entry.alias, source: shadowSource });
      warnings.push(
        `别名「${entry.alias}」已在 ${shadowSource} 中定义且优先级高于 ${safeFileName}（OpenSSH 按先匹配生效），终端 ssh ${entry.alias} 将优先使用前者`,
      );
    }
  }

  return {
    fileName: safeFileName,
    targetPath,
    mainConfigPath,
    targetExists,
    mainConfigExists,
    hasInclude,
    willUpdateMainConfig,
    changed,
    entries,
    shadowedAliases,
    warnings,
    renderedContent,
    existingContent,
  };
}

function rejectSymlinkPath(filePath, label) {
  try {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink()) {
      throw createAuthError('AUTH_FORBIDDEN_PATH', `出于安全策略拒绝覆盖符号链接: ${label}`, 403);
    }
    return lst;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function atomicWriteMode0600(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(dir, 0o700); } catch {}
  }
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      try { fs.chmodSync(tmpPath, 0o600); } catch {}
    }
    fs.renameSync(tmpPath, filePath);
    if (process.platform !== 'win32') {
      try { fs.chmodSync(filePath, 0o600); } catch {}
    }
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

/**
 * Materialize managed SSH hosts to `~/.ssh/config.d/90-wgq-auth.conf` (0600)
 * and ensure `~/.ssh/config` begins with `Include ~/.ssh/config.d/*.conf` (with automatic backup).
 */
export function applySshConfigSync(options = {}) {
  const plan = planSshConfigSync(options);
  const sshDir = resolveSshDir(options.homeDir);
  const configDDir = path.dirname(plan.targetPath);

  rejectSymlinkPath(sshDir, '~/.ssh');
  rejectSymlinkPath(configDDir, '~/.ssh/config.d');

  fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(sshDir, 0o700); } catch {}
  }

  rejectSymlinkPath(plan.targetPath, `~/.ssh/config.d/${plan.fileName}`);
  const mainStat = rejectSymlinkPath(plan.mainConfigPath, '~/.ssh/config');

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  let targetBackupPath = '';
  let mainConfigBackupPath = '';

  if (plan.targetExists && plan.existingContent !== plan.renderedContent) {
    targetBackupPath = `${plan.targetPath}.bak.${stamp}`;
    fs.copyFileSync(plan.targetPath, targetBackupPath);
    if (process.platform !== 'win32') {
      try { fs.chmodSync(targetBackupPath, 0o600); } catch {}
    }
  }

  atomicWriteMode0600(plan.targetPath, plan.renderedContent);

  let updatedMainConfig = false;
  if (plan.willUpdateMainConfig) {
    let existingMain = '';
    if (mainStat && mainStat.isFile()) {
      existingMain = fs.readFileSync(plan.mainConfigPath, 'utf8');
      mainConfigBackupPath = `${plan.mainConfigPath}.bak.${stamp}`;
      fs.copyFileSync(plan.mainConfigPath, mainConfigBackupPath);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(mainConfigBackupPath, 0o600); } catch {}
      }
    }
    const prefix = '# Managed Include by @wgq/dsh-auth\nInclude ~/.ssh/config.d/*.conf\n';
    const nextMain = existingMain.trim()
      ? `${prefix}\n${existingMain.replace(/^\uFEFF/, '')}`
      : `${prefix}\nHost *\n    GSSAPIAuthentication no\n    ServerAliveInterval 30\n    ServerAliveCountMax 3\n    TCPKeepAlive yes\n`;
    atomicWriteMode0600(plan.mainConfigPath, nextMain);
    updatedMainConfig = true;
  }

  return {
    ...plan,
    applied: true,
    updatedMainConfig,
    targetBackupPath,
    mainConfigBackupPath,
  };
}
