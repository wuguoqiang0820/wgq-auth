import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { redactSecretText, withTempKeyFile } from './crypto.js';
import { expandHomePath, resolveSshConfigPath } from './paths.js';

/**
 * Pure Node TCP + SSH banner probe (zero external dependencies).
 */
export function probeTcpBanner(host, port = 22, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    let connected = false;
    let banner = '';

    const socket = net.createConnection({ host, port: Number(port) || 22 });

    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      done({
        ok: false,
        connected,
        latencyMs: Date.now() - started,
        banner: banner.trim(),
        error: connected ? 'TCP 已连通，但等待 SSH 协议握手超时' : `连接 ${host}:${port} 超时 (${timeoutMs}ms)`,
      });
    }, timeoutMs);

    socket.on('connect', () => {
      connected = true;
    });

    socket.on('data', (chunk) => {
      banner += chunk.toString('utf8');
      const lineEnd = banner.indexOf('\n');
      if (lineEnd >= 0 || banner.length >= 256) {
        const firstLine = (lineEnd >= 0 ? banner.slice(0, lineEnd) : banner).trim();
        done({
          ok: firstLine.startsWith('SSH-'),
          connected: true,
          latencyMs: Date.now() - started,
          banner: firstLine,
          error: firstLine.startsWith('SSH-') ? '' : `端口响应非 SSH 协议: ${firstLine.slice(0, 80)}`,
        });
      }
    });

    socket.on('error', (err) => {
      done({
        ok: false,
        connected,
        latencyMs: Date.now() - started,
        banner: banner.trim(),
        error: `网络不可达 (${err.code || err.message})`,
      });
    });

    socket.on('end', () => {
      const firstLine = banner.split(/\r?\n/)[0]?.trim() || '';
      done({
        ok: firstLine.startsWith('SSH-'),
        connected,
        latencyMs: Date.now() - started,
        banner: firstLine,
        error: firstLine.startsWith('SSH-') ? '' : '远端主动关闭连接，未返回 SSH Banner',
      });
    });
  });
}

function runExecFile(cmd, args, options = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, {
      encoding: 'utf8',
      timeout: options.timeoutMs || 12000,
      maxBuffer: 256 * 1024,
      env: options.env || process.env,
      windowsHide: true,
    }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err && typeof err.code === 'number' ? err.code : (err ? 1 : 0),
        errCode: err?.code,
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
        message: err?.message || '',
      });
    });
  });
}

/**
 * Fetch remote host key SHA256 fingerprint using `ssh-keyscan` + `ssh-keygen` (best-effort).
 */
export async function fetchHostFingerprint(host, port = 22, timeoutSec = 5) {
  const scan = await runExecFile('ssh-keyscan', ['-p', String(port), '-T', String(timeoutSec), host], {
    timeoutMs: (timeoutSec + 3) * 1000,
  });
  const keyLines = scan.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  if (keyLines.length === 0) return '';

  const preferred = keyLines.find((l) => l.includes('ssh-ed25519')) || keyLines[0];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-fp-'));
  const pubFile = path.join(dir, 'host.pub');
  try {
    fs.writeFileSync(pubFile, `${preferred}\n`, { mode: 0o600 });
    const fp = await runExecFile('ssh-keygen', ['-lf', pubFile], { timeoutMs: 4000 });
    const match = fp.stdout.match(/SHA256:[A-Za-z0-9+/=]+/);
    return match ? match[0] : '';
  } catch {
    return '';
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

/**
 * Create a short-lived SSH_ASKPASS script that ONLY reads the secret from an env var
 * (never writes the secret into the script file or argv), and clean it up in finally.
 */
async function withAskPassHelper(secretValue, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-askpass-'));
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // ignore on Windows
  }
  const isWin = process.platform === 'win32';
  const scriptPath = path.join(dir, isWin ? 'askpass.cmd' : 'askpass.sh');
  const scriptBody = isWin
    ? '@echo off\r\necho %DSH_AUTH_ASKPASS_SECRET%\r\n'
    : '#!/bin/sh\nprintf \'%s\\n\' "$DSH_AUTH_ASKPASS_SECRET"\n';

  try {
    fs.writeFileSync(scriptPath, scriptBody, { mode: 0o700 });
    const askEnv = {
      ...process.env,
      DISPLAY: process.env.DISPLAY || 'dsh-auth-askpass:0',
      SSH_ASKPASS: scriptPath,
      SSH_ASKPASS_REQUIRE: 'force',
      DSH_AUTH_ASKPASS_SECRET: String(secretValue),
    };
    return await fn(askEnv);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

async function runSingleSshAuthAttempt({ host, port, user, keyFile, secret, authMethod, timeoutSec = 8 }) {
  const nullHosts = process.platform === 'win32' ? 'NUL' : '/dev/null';
  const baseArgs = [
    '-o', `ConnectTimeout=${timeoutSec}`,
    '-o', 'StrictHostKeyChecking=no',
    '-o', `UserKnownHostsFile=${nullHosts}`,
    '-o', 'LogLevel=ERROR',
    '-p', String(port),
  ];

  if (authMethod === 'key' || authMethod === 'keyPath') {
    baseArgs.push('-i', keyFile, '-o', 'IdentitiesOnly=yes');
    if (secret) {
      baseArgs.push('-o', 'BatchMode=no', '-o', 'PreferredAuthentications=publickey');
    } else {
      baseArgs.push('-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey');
    }
  } else if (authMethod === 'password') {
    baseArgs.push(
      '-o', 'BatchMode=no',
      '-o', 'PubkeyAuthentication=no',
      '-o', 'PreferredAuthentications=password,keyboard-interactive',
      '-o', 'NumberOfPasswordPrompts=1',
    );
  } else {
    baseArgs.push('-o', 'BatchMode=yes');
  }

  baseArgs.push(`${user}@${host}`, 'uname -srm && hostname');

  const execRunner = async (env) => runExecFile('ssh', baseArgs, {
    timeoutMs: (timeoutSec + 6) * 1000,
    env,
  });

  if (secret) {
    return withAskPassHelper(secret, execRunner);
  }
  return execRunner(process.env);
}

/**
 * Full SSH connectivity probe:
 * 1) Fast TCP + SSH banner check
 * 2) Best-effort SHA256 host fingerprint scan
 * 3) Real authentication attempt (privateKey -> keyPath -> password -> agent)
 */
export async function probeSshConnection(resolvedHost, opts = {}) {
  const host = String(resolvedHost?.host || '').trim();
  const port = Number(resolvedHost?.port) || 22;
  const user = String(resolvedHost?.user || 'root').trim() || 'root';
  const timeoutMs = Number(opts.timeoutMs) || 8000;
  const secretsToRedact = [
    resolvedHost?.password,
    resolvedHost?.passphrase,
    resolvedHost?.privateKey,
    resolvedHost?.sudoPassword,
  ].filter(Boolean);

  if (!host) {
    return { ok: false, stage: 'input', latencyMs: 0, error: '缺少目标主机地址' };
  }

  const tcp = await probeTcpBanner(host, port, Math.min(timeoutMs, 6000));
  if (!tcp.ok) {
    return {
      ok: false,
      stage: 'tcp',
      latencyMs: tcp.latencyMs,
      banner: tcp.banner,
      fingerprint: '',
      remoteOs: '',
      remoteHostname: '',
      authMethodUsed: '',
      error: redactSecretText(tcp.error, secretsToRedact),
    };
  }

  const fingerprint = await fetchHostFingerprint(host, port, 4).catch(() => '');

  // Check if host fingerprint changed compared to pinned value
  if (
    resolvedHost.knownHostFingerprint
    && fingerprint
    && !resolvedHost.insecureIgnoreHostKey
    && resolvedHost.knownHostFingerprint !== fingerprint
  ) {
    return {
      ok: false,
      stage: 'hostkey',
      latencyMs: tcp.latencyMs,
      banner: tcp.banner,
      fingerprint,
      remoteOs: '',
      remoteHostname: '',
      authMethodUsed: '',
      error: `主机指纹变更！已固定 ${resolvedHost.knownHostFingerprint}，当前返回 ${fingerprint}`,
    };
  }

  const attempts = [];
  if (resolvedHost.privateKey) attempts.push('key');
  if (resolvedHost.keyPath) attempts.push('keyPath');
  if (resolvedHost.password) attempts.push('password');
  if (resolvedHost.useAgent || attempts.length === 0) attempts.push('agent');

  const errors = [];
  const authStart = Date.now();

  for (const method of attempts) {
    let res;
    if (method === 'key') {
      res = await withTempKeyFile(resolvedHost.privateKey, (tmpPath) =>
        runSingleSshAuthAttempt({
          host,
          port,
          user,
          keyFile: tmpPath,
          secret: resolvedHost.passphrase || '',
          authMethod: 'key',
          timeoutSec: Math.max(4, Math.round(timeoutMs / 1000)),
        }),
      );
    } else if (method === 'keyPath') {
      const expanded = expandHomePath(resolvedHost.keyPath, opts.homeDir);
      if (!fs.existsSync(expanded)) {
        errors.push(`私钥文件不存在: ${expanded}`);
        continue;
      }
      res = await runSingleSshAuthAttempt({
        host,
        port,
        user,
        keyFile: expanded,
        secret: resolvedHost.passphrase || '',
        authMethod: 'keyPath',
        timeoutSec: Math.max(4, Math.round(timeoutMs / 1000)),
      });
    } else if (method === 'password') {
      res = await runSingleSshAuthAttempt({
        host,
        port,
        user,
        secret: resolvedHost.password,
        authMethod: 'password',
        timeoutSec: Math.max(4, Math.round(timeoutMs / 1000)),
      });
    } else {
      res = await runSingleSshAuthAttempt({
        host,
        port,
        user,
        authMethod: 'agent',
        timeoutSec: Math.max(4, Math.round(timeoutMs / 1000)),
      });
    }

    if (res.ok) {
      const lines = res.stdout.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      return {
        ok: true,
        stage: 'auth',
        latencyMs: Date.now() - authStart,
        tcpLatencyMs: tcp.latencyMs,
        banner: tcp.banner,
        fingerprint,
        remoteOs: lines[0] || '',
        remoteHostname: lines[1] || '',
        authMethodUsed: method,
        error: '',
      };
    }

    if (res.errCode === 'ENOENT') {
      return {
        ok: false,
        stage: 'auth',
        latencyMs: tcp.latencyMs,
        banner: tcp.banner,
        fingerprint,
        remoteOs: '',
        remoteHostname: '',
        authMethodUsed: '',
        error: '本机未找到 OpenSSH `ssh` 命令，TCP 端口与 Banner 已连通',
      };
    }

    const cleanErr = redactSecretText(res.stderr || res.message || `exit ${res.code}`, secretsToRedact).trim();
    errors.push(`[${method}] ${cleanErr.split(/\r?\n/)[0]}`);
  }

  return {
    ok: false,
    stage: 'auth',
    latencyMs: Date.now() - authStart,
    tcpLatencyMs: tcp.latencyMs,
    banner: tcp.banner,
    fingerprint,
    remoteOs: '',
    remoteHostname: '',
    authMethodUsed: '',
    error: errors.join('；') || 'SSH 认证失败',
  };
}

/**
 * Read-only parser for OpenSSH `~/.ssh/config` concrete Host aliases.
 */
export function parseOpenSshConfig(rawText, homeDir) {
  const entries = [];
  let currentAliases = [];
  let currentBlock = null;

  const flush = () => {
    if (!currentBlock || currentAliases.length === 0) return;
    for (const alias of currentAliases) {
      if (!alias || /[*?!]/.test(alias)) continue;
      entries.push({
        name: alias,
        host: currentBlock.hostname || alias,
        port: currentBlock.port || 22,
        user: currentBlock.user || 'root',
        keyPath: currentBlock.identityFile ? expandHomePath(currentBlock.identityFile, homeDir) : '',
        useAgent: !currentBlock.identityFile,
        source: 'ssh-config',
      });
    }
  };

  for (const rawLine of String(rawText || '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.+)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const value = match[2].trim().replace(/^["']|["']$/g, '');

    if (key === 'host') {
      flush();
      currentAliases = value.split(/\s+/).filter(Boolean);
      currentBlock = { hostname: '', port: 22, user: '', identityFile: '' };
      continue;
    }
    if (key === 'match') {
      flush();
      currentAliases = [];
      currentBlock = null;
      continue;
    }
    if (!currentBlock) continue;
    if (key === 'hostname' && !currentBlock.hostname) currentBlock.hostname = value;
    else if (key === 'port') {
      const p = Number(value);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) currentBlock.port = p;
    } else if (key === 'user' && !currentBlock.user) currentBlock.user = value;
    else if (key === 'identityfile' && !currentBlock.identityFile) currentBlock.identityFile = value;
  }
  flush();

  const dedup = new Map();
  for (const item of entries) {
    if (!dedup.has(item.name)) dedup.set(item.name, item);
  }
  return [...dedup.values()];
}

function matchSimpleGlob(pattern, name) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`).test(name);
}

function expandIncludePattern(patternRaw, baseSshDir, homeDir) {
  const expanded = expandHomePath(patternRaw, homeDir);
  const resolved = path.isAbsolute(expanded) ? expanded : path.join(baseSshDir, expanded);
  if (!/[*?]/.test(resolved)) {
    return fs.existsSync(resolved) ? [resolved] : [];
  }
  const dir = path.dirname(resolved);
  const filePat = path.basename(resolved);
  if (!fs.existsSync(dir)) return [];
  try {
    return fs.readdirSync(dir)
      .filter((name) => matchSimpleGlob(filePat, name))
      .sort()
      .map((name) => path.join(dir, name))
      .filter((p) => {
        try { return fs.statSync(p).isFile(); } catch { return false; }
      });
  } catch {
    return [];
  }
}

function readSshConfigWithIncludes(filePath, homeDir, visited = new Set(), depth = 0) {
  if (depth > 5) return [];
  const abs = path.resolve(filePath);
  if (visited.has(abs) || !fs.existsSync(abs)) return [];
  visited.add(abs);
  const baseSshDir = path.dirname(resolveSshConfigPath(homeDir));
  let raw = '';
  try {
    raw = fs.readFileSync(abs, 'utf8');
  } catch {
    return [];
  }

  const out = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (/^include\s+/i.test(trimmed)) {
      const rest = trimmed.replace(/^include\s+/i, '').trim();
      const patterns = rest.split(/\s+/).filter(Boolean);
      for (const pat of patterns) {
        const cleanPat = pat.replace(/^["']|["']$/g, '');
        for (const incFile of expandIncludePattern(cleanPat, baseSshDir, homeDir)) {
          out.push(...readSshConfigWithIncludes(incFile, homeDir, visited, depth + 1));
        }
      }
      continue;
    }
    out.push(line);
  }
  return out;
}

export function discoverLocalSshConfigHosts(opts = {}) {
  const cfgPath = opts.configPath || resolveSshConfigPath(opts.homeDir);
  if (!fs.existsSync(cfgPath)) {
    return { configPath: cfgPath, exists: false, candidates: [] };
  }
  const combinedText = readSshConfigWithIncludes(cfgPath, opts.homeDir).join('\n');
  const candidates = parseOpenSshConfig(combinedText, opts.homeDir).map((c) => {
    let keyExists = false;
    let keyFilename = '';
    if (c.keyPath) {
      try {
        keyExists = fs.existsSync(c.keyPath) && fs.statSync(c.keyPath).isFile();
        keyFilename = path.basename(c.keyPath);
      } catch {}
    }
    return {
      ...c,
      keyExists,
      keyFilename,
    };
  });
  return {
    configPath: cfgPath,
    exists: true,
    candidates,
  };
}
