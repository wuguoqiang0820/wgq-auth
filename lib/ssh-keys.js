import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAuthError, withTempKeyFile } from './crypto.js';
import { expandHomePath, resolveHomeDir } from './paths.js';

const MAX_KEY_FILE_BYTES = 128 * 1024;
const SAFE_KEY_FILENAME_RE = /^[A-Za-z0-9._-]{1,120}$/;
const FORBIDDEN_KEY_FILENAMES = new Set([
  '.',
  '..',
  'config',
  'known_hosts',
  'known_hosts.old',
  'authorized_keys',
  'authorized_keys2',
  'environment',
  'rc',
]);

const PRIVATE_KEY_HEADERS = [
  { pattern: /^-----BEGIN OPENSSH PRIVATE KEY-----/m, format: 'openssh' },
  { pattern: /^-----BEGIN ENCRYPTED PRIVATE KEY-----/m, format: 'pkcs8-encrypted', encrypted: true },
  { pattern: /^-----BEGIN PRIVATE KEY-----/m, format: 'pkcs8' },
  { pattern: /^-----BEGIN RSA PRIVATE KEY-----/m, format: 'pkcs1-rsa' },
  { pattern: /^-----BEGIN EC PRIVATE KEY-----/m, format: 'sec1-ec' },
  { pattern: /^-----BEGIN DSA PRIVATE KEY-----/m, format: 'pkcs1-dsa' },
];

export function resolveSshDir(homeDir) {
  return path.join(resolveHomeDir(homeDir), '.ssh');
}

export function validateKeyFilename(raw) {
  const name = String(raw || '').trim();
  if (!name || name.includes('/') || name.includes('\\') || name.includes('\0')) {
    throw createAuthError('AUTH_INVALID_INPUT', '密钥文件名不可包含路径分隔符或非法字符', 400);
  }
  if (!SAFE_KEY_FILENAME_RE.test(name)) {
    throw createAuthError('AUTH_INVALID_INPUT', '密钥文件名仅支持字母、数字、点、下划线和连字符', 400);
  }
  const low = name.toLowerCase();
  if (FORBIDDEN_KEY_FILENAMES.has(low) || low.endsWith('.pub')) {
    throw createAuthError('AUTH_INVALID_INPUT', `禁止使用受保护的文件名: ${name}`, 400);
  }
  return name;
}

function detectOpenSshEncrypted(pemText) {
  // OpenSSH private key binary format begins with:
  // "openssh-key-v1\0" + uint32 ciphername_len + ciphername
  // Unencrypted keys have ciphername === "none".
  try {
    const lines = String(pemText || '')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('-----'));
    const buf = Buffer.from(lines.join(''), 'base64');
    const magic = Buffer.from('openssh-key-v1\0', 'ascii');
    if (buf.length < magic.length + 8) return false;
    if (!buf.subarray(0, magic.length).equals(magic)) return false;
    const len = buf.readUInt32BE(magic.length);
    if (len <= 0 || magic.length + 4 + len > buf.length) return false;
    const cipher = buf.subarray(magic.length + 4, magic.length + 4 + len).toString('ascii');
    return cipher !== 'none';
  } catch {
    return false;
  }
}

export function detectPrivateKeyPem(pemText) {
  const text = String(pemText || '').trim();
  if (!text || text.includes('\0')) {
    return { ok: false, format: '', encrypted: false };
  }
  for (const h of PRIVATE_KEY_HEADERS) {
    if (h.pattern.test(text)) {
      let encrypted = Boolean(h.encrypted);
      if (h.format === 'openssh') {
        encrypted = detectOpenSshEncrypted(text);
      } else if (!encrypted && (/Proc-Type:\s*4,ENCRYPTED/i.test(text) || /DEK-Info:/i.test(text))) {
        encrypted = true;
      }
      return { ok: true, format: h.format, encrypted };
    }
  }
  return { ok: false, format: '', encrypted: false };
}

export function normalizePemContent(raw) {
  const clean = String(raw || '').replace(/\r\n/g, '\n').trim();
  return clean ? `${clean}\n` : '';
}

function runSshKeygen(args, timeoutMs = 4000) {
  return new Promise((resolve) => {
    execFile('ssh-keygen', args, {
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 128 * 1024,
      windowsHide: true,
    }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || '').trim(),
      });
    });
  });
}

function parseSshKeygenFingerprint(output) {
  // Example: "256 SHA256:abcdef... user@host (ED25519)"
  const line = String(output || '').split(/\r?\n/).find((l) => l.includes('SHA256:')) || '';
  if (!line) return { bits: 0, fingerprint: '', keyType: '', comment: '' };
  const m = line.match(/^(\d+)\s+(SHA256:[A-Za-z0-9+/=]+)\s+(.*?)\s+\(([^)]+)\)\s*$/);
  if (m) {
    return {
      bits: Number(m[1]) || 0,
      fingerprint: m[2],
      comment: m[3] === 'no comment' ? '' : m[3],
      keyType: m[4],
    };
  }
  const fp = line.match(/SHA256:[A-Za-z0-9+/=]+/);
  return { bits: 0, fingerprint: fp ? fp[0] : '', keyType: '', comment: '' };
}

export async function inspectPrivateKeyMetadata(pemText, { publicKey = '' } = {}) {
  const normPem = normalizePemContent(pemText);
  const det = detectPrivateKeyPem(normPem);
  if (!det.ok) {
    throw createAuthError('AUTH_INVALID_KEY', '不是有效的 SSH 私钥 PEM 内容（支持 OpenSSH / RSA / EC / PKCS#8）', 400);
  }
  const pemHash = crypto.createHash('sha256').update(normPem, 'utf8').digest('hex').slice(0, 16);
  let parsed = { bits: 0, fingerprint: '', keyType: '', comment: '' };
  let resolvedPublicKey = String(publicKey || '').trim();

  // Prefer .pub for fingerprint (works even when private key is passphrase-protected)
  if (resolvedPublicKey) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-pub-'));
    const pubFile = path.join(dir, 'key.pub');
    try {
      fs.writeFileSync(pubFile, `${resolvedPublicKey}\n`, { mode: 0o600 });
      const res = await runSshKeygen(['-lf', pubFile]);
      if (res.ok) parsed = parseSshKeygenFingerprint(res.stdout);
    } finally {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
    }
  }

  if (!parsed.fingerprint || (!resolvedPublicKey && !det.encrypted)) {
    try {
      await withTempKeyFile(normPem, async (tmpKey) => {
        if (!parsed.fingerprint) {
          const res = await runSshKeygen(['-lf', tmpKey]);
          if (res.ok) parsed = parseSshKeygenFingerprint(res.stdout);
        }
        if (!resolvedPublicKey && !det.encrypted) {
          const pubRes = await runSshKeygen(['-y', '-f', tmpKey]);
          if (pubRes.ok && pubRes.stdout) {
            resolvedPublicKey = pubRes.stdout.split(/\r?\n/)[0].trim();
            if (!parsed.fingerprint) {
              const pubTmp = `${tmpKey}.pub`;
              fs.writeFileSync(pubTmp, `${resolvedPublicKey}\n`, { mode: 0o600 });
              const fpRes = await runSshKeygen(['-lf', pubTmp]);
              if (fpRes.ok) parsed = parseSshKeygenFingerprint(fpRes.stdout);
            }
          }
        }
      });
    } catch {
      // Best-effort metadata extraction
    }
  }

  const fallbackType = det.format === 'pkcs1-rsa'
    ? 'RSA'
    : (det.format === 'sec1-ec' ? 'ECDSA' : (det.format === 'openssh' ? 'OPENSSH' : det.format.toUpperCase()));

  return {
    format: det.format,
    encrypted: det.encrypted,
    keyType: parsed.keyType || fallbackType,
    bits: parsed.bits || 0,
    fingerprint: parsed.fingerprint || `pem-sha256:${pemHash}`,
    comment: parsed.comment || '',
    publicKey: resolvedPublicKey,
  };
}

function assertInsideDir(baseDir, candidatePath) {
  const realBase = fs.existsSync(baseDir) ? fs.realpathSync(baseDir) : path.resolve(baseDir);
  const realTarget = fs.existsSync(candidatePath) ? fs.realpathSync(candidatePath) : path.resolve(candidatePath);
  const rel = path.relative(realBase, realTarget);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw createAuthError('AUTH_FORBIDDEN_PATH', '目标路径超出 ~/.ssh 安全目录范围', 403);
  }
  return realTarget;
}

/**
 * Safely read a local SSH private key (and optional sibling .pub) on Host side.
 */
export async function readLocalSshKeyFile(filenameOrPath, { homeDir, restrictToSshDir = false } = {}) {
  const sshDir = resolveSshDir(homeDir);
  let targetPath;
  let filename;

  if (restrictToSshDir) {
    filename = validateKeyFilename(filenameOrPath);
    targetPath = path.join(sshDir, filename);
    if (!fs.existsSync(targetPath)) {
      throw createAuthError('AUTH_NOT_FOUND', `本地 ~/.ssh 目录中未找到密钥文件: ${filename}`, 404);
    }
    if (fs.lstatSync(targetPath).isSymbolicLink()) {
      throw createAuthError('AUTH_FORBIDDEN_PATH', `安全策略禁止读取符号链接私钥文件: ${filename}`, 403);
    }
    targetPath = assertInsideDir(sshDir, targetPath);
  } else {
    const expanded = expandHomePath(filenameOrPath, homeDir);
    if (!expanded || /[\r\n\0]/.test(expanded)) {
      throw createAuthError('AUTH_INVALID_INPUT', '请提供有效的私钥文件路径', 400);
    }
    targetPath = path.resolve(expanded);
    if (!fs.existsSync(targetPath)) {
      throw createAuthError('AUTH_NOT_FOUND', `私钥文件不存在: ${targetPath}`, 404);
    }
    filename = path.basename(targetPath);
  }

  const st = fs.statSync(targetPath);
  if (!st.isFile()) {
    throw createAuthError('AUTH_INVALID_INPUT', `目标不是普通文件: ${targetPath}`, 400);
  }
  if (st.size > MAX_KEY_FILE_BYTES) {
    throw createAuthError('AUTH_INVALID_KEY', '私钥文件超过 128 KiB 大小上限', 413);
  }

  const privateKey = normalizePemContent(fs.readFileSync(targetPath, 'utf8'));
  const pubPath = `${targetPath}.pub`;
  let publicKey = '';
  try {
    const plst = fs.lstatSync(pubPath);
    if (!plst.isSymbolicLink() && plst.isFile() && plst.size <= 16 * 1024) {
      publicKey = fs.readFileSync(pubPath, 'utf8').trim();
    }
  } catch {}

  const metadata = await inspectPrivateKeyMetadata(privateKey, { publicKey });
  return {
    filename,
    filePath: targetPath,
    privateKey,
    publicKey: metadata.publicKey || publicKey,
    metadata,
  };
}

/**
 * Scan ~/.ssh/ for local SSH private key files. NEVER returns private key plaintext.
 */
export async function discoverLocalSshKeys({ homeDir, existingFingerprints = new Set() } = {}) {
  const sshDir = resolveSshDir(homeDir);
  if (!fs.existsSync(sshDir)) {
    return { sshDir, exists: false, keys: [] };
  }

  const entries = fs.readdirSync(sshDir, { withFileTypes: true });
  const keys = [];

  for (const ent of entries) {
    const name = ent.name;
    const low = name.toLowerCase();
    if (
      FORBIDDEN_KEY_FILENAMES.has(low)
      || low.endsWith('.pub')
      || low.endsWith('.bak')
      || low.includes('.bak.')
      || low.startsWith('.')
    ) {
      continue;
    }
    if (ent.isSymbolicLink()) continue;
    const fullPath = path.join(sshDir, name);
    let st;
    try {
      st = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > MAX_KEY_FILE_BYTES) continue;

    let raw;
    try {
      raw = fs.readFileSync(fullPath, 'utf8');
    } catch {
      continue;
    }
    const det = detectPrivateKeyPem(raw);
    if (!det.ok) continue;

    let publicKey = '';
    const pubPath = `${fullPath}.pub`;
    try {
      const plst = fs.lstatSync(pubPath);
      if (!plst.isSymbolicLink() && plst.isFile() && plst.size <= 16 * 1024) {
        publicKey = fs.readFileSync(pubPath, 'utf8').trim();
      }
    } catch {}

    let meta;
    try {
      meta = await inspectPrivateKeyMetadata(raw, { publicKey });
    } catch {
      continue;
    }

    const modeOctal = process.platform === 'win32' ? '' : (st.mode & 0o777).toString(8).padStart(4, '0');
    keys.push({
      filename: name,
      path: `~/.ssh/${name}`,
      keyType: meta.keyType,
      bits: meta.bits,
      format: meta.format,
      encrypted: meta.encrypted,
      fingerprint: meta.fingerprint,
      comment: meta.comment,
      hasPublicKey: Boolean(meta.publicKey || publicKey),
      mode: modeOctal,
      sizeBytes: st.size,
      mtime: st.mtime.toISOString(),
      alreadyBackedUp: Boolean(meta.fingerprint && existingFingerprints.has(meta.fingerprint)),
    });
  }

  keys.sort((a, b) => a.filename.localeCompare(b.filename));
  return { sshDir, exists: true, keys };
}

/**
 * Safely materialize a backed-up SSH private key into ~/.ssh/ with strict 0600 permissions.
 * Refuses to overwrite a different existing file unless mode === 'backup-overwrite'.
 */
export async function restoreSshKeyToLocal({
  filename,
  privateKey,
  publicKey = '',
  mode = 'safe',
  writePublicKey = true,
  homeDir,
} = {}) {
  const safeName = validateKeyFilename(filename);
  const normPem = normalizePemContent(privateKey);
  const det = detectPrivateKeyPem(normPem);
  if (!det.ok) {
    throw createAuthError('AUTH_INVALID_KEY', '待恢复的私钥内容无效', 400);
  }

  const sshDir = resolveSshDir(homeDir);
  fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(sshDir, 0o700); } catch {}
  }

  const targetPath = path.join(sshDir, safeName);
  const targetPubPath = `${targetPath}.pub`;
  let backupPath = '';
  let publicKeyBackupPath = '';

  const rejectIfSymlink = (p, label) => {
    try {
      const lst = fs.lstatSync(p);
      if (lst.isSymbolicLink()) {
        throw createAuthError('AUTH_FORBIDDEN_PATH', `拒绝读取或覆盖符号链接文件: ~/.ssh/${label}`, 403);
      }
      return lst;
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    }
  };

  const existingStat = rejectIfSymlink(targetPath, safeName);
  const existingPubStat = rejectIfSymlink(targetPubPath, `${safeName}.pub`);

  if (existingStat) {
    if (!existingStat.isFile()) {
      throw createAuthError('AUTH_INVALID_INPUT', `目标路径 ~/.ssh/${safeName} 不是普通文件`, 400);
    }
    const existingRaw = normalizePemContent(fs.readFileSync(targetPath, 'utf8'));
    if (existingRaw === normPem) {
      if (process.platform !== 'win32') {
        try { fs.chmodSync(targetPath, 0o600); } catch {}
      }
      let wrotePub = false;
      if (writePublicKey && publicKey && !existingPubStat) {
        fs.writeFileSync(targetPubPath, `${String(publicKey).trim()}\n`, { encoding: 'utf8', mode: 0o644 });
        wrotePub = true;
      }
      return {
        status: 'unchanged',
        filename: safeName,
        path: targetPath,
        publicKeyPath: wrotePub || Boolean(existingPubStat) ? targetPubPath : '',
        backupPath: '',
        publicKeyBackupPath: '',
        message: `本机已存在完全相同的私钥 ${safeName}（已确保 0600 权限）`,
      };
    }

    if (mode !== 'backup-overwrite') {
      const err = createAuthError(
        'AUTH_KEY_EXISTS',
        `本机 ~/.ssh/${safeName} 已存在且内容不同。请选择「备份旧文件并覆盖」或更换恢复文件名。`,
        409,
      );
      err.existingPath = targetPath;
      throw err;
    }

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backupPath = `${targetPath}.bak.${stamp}`;
    fs.copyFileSync(targetPath, backupPath);
    if (process.platform !== 'win32') {
      try { fs.chmodSync(backupPath, 0o600); } catch {}
    }
    if (existingPubStat && existingPubStat.isFile()) {
      publicKeyBackupPath = `${backupPath}.pub`;
      fs.copyFileSync(targetPubPath, publicKeyBackupPath);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(publicKeyBackupPath, 0o644); } catch {}
      }
    }
  }

  const tmpPath = `${targetPath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmpPath, normPem, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(tmpPath, 0o600); } catch {}
  }
  fs.renameSync(tmpPath, targetPath);
  if (process.platform !== 'win32') {
    try { fs.chmodSync(targetPath, 0o600); } catch {}
  }

  let effectivePub = String(publicKey || '').trim();
  if (writePublicKey && !effectivePub && !det.encrypted) {
    const pubRes = await runSshKeygen(['-y', '-f', targetPath]);
    if (pubRes.ok && pubRes.stdout) {
      effectivePub = pubRes.stdout.split(/\r?\n/)[0].trim();
    }
  }

  let pubWritten = '';
  if (writePublicKey && effectivePub) {
    const tmpPub = `${targetPubPath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpPub, `${effectivePub}\n`, { encoding: 'utf8', mode: 0o644 });
    fs.renameSync(tmpPub, targetPubPath);
    pubWritten = targetPubPath;
  }

  return {
    status: backupPath ? 'overwritten-with-backup' : 'restored',
    filename: safeName,
    path: targetPath,
    publicKeyPath: pubWritten,
    backupPath,
    publicKeyBackupPath,
    message: backupPath
      ? `已备份旧私钥至 ${path.basename(backupPath)} 并恢复 ${safeName} (0600)`
      : `已安全恢复私钥至 ~/.ssh/${safeName} (0600)`,
  };
}
