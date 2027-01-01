/**
 * Magpie-style GitHub Private Repository Sync & Token Authorization Client.
 *
 * Security invariants:
 * - Zero external dependencies (Node native http/https/tls + safe stdin curl for SOCKS5).
 * - HARD FAIL-CLOSED private repository enforcement: refuses to push or pull from any public GitHub repo.
 * - Only strongly encrypted v2 vault envelopes are ever transmitted to GitHub; plaintext secrets never leave Host.
 * - GitHub PAT tokens are never written to URLs, argv, logs, or API responses.
 */
import { execFile } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { createAuthError, redactSecretText, VAULT_ENVELOPE_VERSION, VAULT_FORMAT } from './crypto.js';

export const DEFAULT_GITHUB_API_BASE = 'https://api.github.com';
export const DEFAULT_VAULT_BRANCH = 'main';
export const DEFAULT_VAULT_FILE_PATH = 'vault.enc.json';

const SAFE_SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;
const SAFE_BRANCH_RE = /^[A-Za-z0-9._/-]+$/;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export function isLoopbackHostname(hostname) {
  const clean = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1';
}

export function validateApiBaseUrl(raw = DEFAULT_GITHUB_API_BASE) {
  const trimmed = String(raw || DEFAULT_GITHUB_API_BASE).trim().replace(/\/+$/, '');
  if (!trimmed) return DEFAULT_GITHUB_API_BASE;
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `无效的 GitHub API 地址: ${trimmed}`);
  }
  if (u.username || u.password || u.search || u.hash) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', 'GitHub API 地址不得包含凭证、查询参数或片段');
  }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopbackHostname(u.hostname))) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', 'GitHub API 地址必须使用 HTTPS（仅本机回环地址允许 HTTP）');
  }
  return u.href.replace(/\/+$/, '');
}

export function validateProxyUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^(direct|none)$/i.test(s)) return 'direct';
  if (/[\r\n\0]/.test(s) || !/^(https?|socks5h?):\/\//i.test(s)) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', '代理地址格式无效，请使用 http://、https://、socks5://，或填写 direct 强制直连');
  }
  return s;
}

export function detectEnvProxy() {
  const raw = process.env.HTTPS_PROXY
    || process.env.https_proxy
    || process.env.HTTP_PROXY
    || process.env.http_proxy
    || process.env.ALL_PROXY
    || process.env.all_proxy
    || '';
  return String(raw).trim();
}

export function isNoProxyHost(hostname) {
  const clean = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (isLoopbackHostname(clean)) return true;
  const raw = process.env.NO_PROXY || process.env.no_proxy || '';
  if (!raw) return false;
  for (const part of String(raw).split(',')) {
    const entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    const hostOnly = entry.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    if (!hostOnly) continue;
    if (hostOnly.startsWith('.')) {
      if (clean.endsWith(hostOnly) || clean === hostOnly.slice(1)) return true;
    } else if (clean === hostOnly || clean.endsWith(`.${hostOnly}`)) {
      return true;
    }
  }
  return false;
}

export function validateBranchName(raw = DEFAULT_VAULT_BRANCH) {
  const s = String(raw || DEFAULT_VAULT_BRANCH).trim();
  if (!s || s.length > 120 || s.startsWith('/') || s.endsWith('/') || s.includes('..') || !SAFE_BRANCH_RE.test(s)) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `无效的 Git 分支名: ${raw}`);
  }
  return s;
}

export function validateVaultFilePath(raw = DEFAULT_VAULT_FILE_PATH) {
  const s = String(raw || DEFAULT_VAULT_FILE_PATH).trim().replace(/^\/+/, '');
  if (!s || s.length > 240 || s.includes('..') || /[\r\n\0\\]/.test(s)) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `无效的仓库文件路径: ${raw}`);
  }
  const parts = s.split('/').filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `无效的仓库文件路径: ${raw}`);
  }
  return parts.join('/');
}

/**
 * Parse Magpie-style `github://owner/repo[/path]`, shorthand `owner/repo`,
 * or full `https://github.com/owner/repo[.git]` into normalized fields.
 */
export function parseGitHubRepoInput(raw) {
  const input = String(raw || '').trim();
  if (!input) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', '请填写 GitHub 私有仓库地址（例如 github://owner/repo 或 owner/repo）');
  }
  if (/[\r\n\0]/.test(input)) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', '仓库地址包含非法字符');
  }

  let owner = '';
  let repo = '';
  let inlineFilePath = '';
  let inferredApiBase = '';

  if (/^github:\/\//i.test(input)) {
    const rest = input.replace(/^github:\/\//i, '').replace(/^\/+|\/+$/g, '');
    const parts = rest.split('/').filter(Boolean);
    if (parts.length < 2) {
      throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', 'Magpie 格式应为 github://owner/repo');
    }
    owner = parts[0];
    repo = parts[1].replace(/\.git$/i, '');
    if (parts.length > 2) {
      inlineFilePath = validateVaultFilePath(parts.slice(2).join('/'));
    }
  } else if (/^https?:\/\//i.test(input)) {
    let u;
    try {
      u = new URL(input);
    } catch {
      throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `无法解析仓库 URL: ${input}`);
    }
    const parts = u.pathname.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
    if (parts.length < 2) {
      throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', 'GitHub 仓库 URL 须包含 owner/repo');
    }
    owner = parts[0];
    repo = parts[1].replace(/\.git$/i, '');
    if (u.hostname.toLowerCase() !== 'github.com' && u.hostname.toLowerCase() !== 'www.github.com') {
      inferredApiBase = `${u.origin}/api/v3`;
    }
  } else {
    const clean = input.replace(/^\/+|\/+$/g, '');
    const parts = clean.split('/').filter(Boolean);
    if (parts.length !== 2) {
      throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', '仓库格式请使用 github://owner/repo 或 owner/repo');
    }
    owner = parts[0];
    repo = parts[1].replace(/\.git$/i, '');
  }

  if (!owner || !repo || owner === '.' || owner === '..' || repo === '.' || repo === '..' || !SAFE_SEGMENT_RE.test(owner) || !SAFE_SEGMENT_RE.test(repo)) {
    throw createAuthError('AUTH_GITHUB_INVALID_CONFIG', `非法的 GitHub 仓库名: ${owner}/${repo}`);
  }

  return {
    owner,
    repo,
    repoUrl: `github://${owner}/${repo}`,
    fullName: `${owner}/${repo}`,
    inlineFilePath,
    inferredApiBase,
  };
}

function encodeContentPath(filePath) {
  return filePath.split('/').map((seg) => encodeURIComponent(seg)).join('/');
}

function openHttpConnectTunnel(proxyUrl, targetHost, targetPort, timeoutMs) {
  const p = new URL(proxyUrl);
  const proxyTransport = p.protocol === 'https:' ? https : http;
  const proxyPort = Number(p.port || (p.protocol === 'https:' ? 443 : 80));
  const headers = { Host: `${targetHost}:${targetPort}` };
  if (p.username || p.password) {
    const cred = Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64');
    headers['Proxy-Authorization'] = `Basic ${cred}`;
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, sock) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(sock);
    };
    const req = proxyTransport.request({
      hostname: p.hostname,
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      headers,
      agent: false,
      timeout: timeoutMs,
    });
    req.on('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        finish(new Error(`代理 CONNECT 失败: HTTP ${res.statusCode}`));
        return;
      }
      if (head && head.length > 0) {
        socket.unshift(head);
      }
      finish(null, socket);
    });
    req.on('error', (err) => finish(new Error(`无法连接代理: ${err.message}`)));
    req.on('timeout', () => req.destroy(new Error('连接代理超时')));
    req.end();
  });
}

class TunnelHttpsAgent extends https.Agent {
  constructor(tunnelSocket, servername) {
    super({ keepAlive: false });
    this._tunnelSocket = tunnelSocket;
    this._servername = servername;
  }

  createConnection(_options, callback) {
    const tunnel = this._tunnelSocket;
    const tlsSocket = tls.connect({
      socket: tunnel,
      servername: this._servername,
      ALPNProtocols: ['http/1.1'],
    });
    tlsSocket.once('close', () => {
      if (tunnel && !tunnel.destroyed) tunnel.destroy();
    });
    if (typeof callback === 'function') {
      callback(null, tlsSocket);
      return undefined;
    }
    return tlsSocket;
  }
}

const TRANSIENT_ERROR_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'ECONNABORTED',
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EAI_AGAIN',
  'ERR_SOCKET_CLOSED',
  'ERR_TLS_HANDSHAKE_TIMEOUT',
  'UND_ERR_CONNECT_TIMEOUT',
]);

export function isTransientNetworkError(err) {
  if (!err) return false;
  if (err.code && TRANSIENT_ERROR_CODES.has(String(err.code))) return true;
  const msg = String(err.message || err);
  return (
    /socket disconnected before secure tls/i.test(msg)
    || /socket hang up/i.test(msg)
    || /tls connect error/i.test(msg)
    || /unexpected eof/i.test(msg)
    || /econnreset|etimedout|epipe|econnaborted|econnrefused|ehostunreach|enetunreach|eai_again/i.test(msg)
    || /代理 CONNECT 失败|无法连接代理|连接代理超时|连接 GitHub API 超时/.test(msg)
  );
}

const ENV_PROXY_DEGRADED_TTL_MS = 5 * 60 * 1000;
const _degradedEnvProxies = new Map(); // proxyUrl -> expiryMs

export function resetProxyFallbackCache() {
  _degradedEnvProxies.clear();
}

function isEnvProxyDegraded(proxyUrl) {
  const until = _degradedEnvProxies.get(proxyUrl);
  if (!until) return false;
  if (Date.now() >= until) {
    _degradedEnvProxies.delete(proxyUrl);
    return false;
  }
  return true;
}

function markEnvProxyDegraded(proxyUrl) {
  if (!proxyUrl) return;
  _degradedEnvProxies.set(proxyUrl, Date.now() + ENV_PROXY_DEGRADED_TTL_MS);
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function escapeCurlConfigValue(val) {
  return String(val ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, '');
}

/**
 * Execute SOCKS5 request via curl using stdin `--config -` so tokens NEVER appear in process argv.
 */
function requestViaSocksCurl({ url, method, headers, bodyText, proxy, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const configLines = [
      `url = "${escapeCurlConfigValue(url)}"`,
      `request = "${escapeCurlConfigValue(method)}"`,
      `proxy = "${escapeCurlConfigValue(proxy)}"`,
      `max-time = ${Math.max(5, Math.ceil(timeoutMs / 1000))}`,
      'silent',
      'show-error',
      'include',
    ];
    for (const [k, v] of Object.entries(headers)) {
      configLines.push(`header = "${escapeCurlConfigValue(`${k}: ${v}`)}"`);
    }
    if (bodyText !== undefined && bodyText !== '') {
      configLines.push(`data-raw = "${escapeCurlConfigValue(bodyText)}"`);
    }

    const child = execFile(
      'curl',
      ['--config', '-'],
      { encoding: 'utf8', timeout: timeoutMs + 3000, maxBuffer: MAX_RESPONSE_BYTES },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(String(stderr || err.message || 'SOCKS5 请求失败').trim()));
          return;
        }
        // Parse final HTTP response block (curl --include may emit proxy headers first)
        const raw = String(stdout || '');
        const sepIdx = raw.lastIndexOf('\r\n\r\n');
        const altIdx = sepIdx >= 0 ? sepIdx : raw.lastIndexOf('\n\n');
        const headPart = altIdx >= 0 ? raw.slice(0, altIdx) : '';
        const bodyPart = altIdx >= 0 ? raw.slice(altIdx + (sepIdx >= 0 ? 4 : 2)) : raw;
        const headBlocks = headPart.split(/\r?\n\r?\n/).filter((b) => /^HTTP\//i.test(b.trim()));
        const lastBlock = headBlocks[headBlocks.length - 1] || headPart;
        const lines = lastBlock.split(/\r?\n/);
        const statusMatch = (lines[0] || '').match(/^HTTP\/\S+\s+(\d{3})/i);
        const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
        const resHeaders = {};
        for (const line of lines.slice(1)) {
          const idx = line.indexOf(':');
          if (idx > 0) {
            resHeaders[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
          }
        }
        let json = null;
        try { json = bodyPart.trim() ? JSON.parse(bodyPart) : null; } catch {}
        resolve({ statusCode, headers: resHeaders, text: bodyPart, json });
      },
    );
    if (child.stdin) {
      child.stdin.write(`${configLines.join('\n')}\n`);
      child.stdin.end();
    }
  });
}

async function executeSingleGitHubRequest({
  u,
  fullUrl,
  method,
  headers,
  bodyText,
  proxyUrl,
  timeoutMs,
  forceFreshSocket = false,
}) {
  if (proxyUrl && /^socks5/i.test(proxyUrl)) {
    return requestViaSocksCurl({
      url: fullUrl,
      method,
      headers,
      bodyText,
      proxy: proxyUrl,
      timeoutMs,
    });
  }

  let tunnelSocket = null;
  const reqOpts = {
    protocol: u.protocol,
    hostname: u.hostname,
    port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)),
    path: `${u.pathname}${u.search}`,
    method,
    headers: { ...headers },
    timeout: timeoutMs,
  };
  if (bodyText !== undefined) {
    reqOpts.headers['Content-Length'] = Buffer.byteLength(bodyText, 'utf8');
  }

  if (proxyUrl && /^https?:\/\//i.test(proxyUrl)) {
    if (u.protocol === 'https:') {
      tunnelSocket = await openHttpConnectTunnel(proxyUrl, u.hostname, reqOpts.port, timeoutMs);
      reqOpts.agent = new TunnelHttpsAgent(tunnelSocket, u.hostname);
      reqOpts.headers.Connection = 'close';
    } else {
      const p = new URL(proxyUrl);
      reqOpts.hostname = p.hostname;
      reqOpts.port = Number(p.port || 80);
      reqOpts.path = u.href;
      reqOpts.headers.Host = u.host;
      if (forceFreshSocket) reqOpts.agent = false;
    }
  } else if (forceFreshSocket) {
    reqOpts.agent = false;
  }

  const transport = u.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = transport.request(reqOpts, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_RESPONSE_BYTES) {
          res.destroy(new Error('GitHub 响应体积超出限制'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text.trim() ? JSON.parse(text) : null; } catch {}
        resolve({
          statusCode: res.statusCode || 0,
          headers: res.headers || {},
          text,
          json,
        });
      });
    });
    req.on('error', (err) => {
      if (tunnelSocket && !tunnelSocket.destroyed) tunnelSocket.destroy();
      reject(err);
    });
    req.on('timeout', () => {
      req.destroy(new Error(`连接 GitHub API 超时 (${u.hostname})`));
    });
    if (bodyText !== undefined) req.write(bodyText);
    req.end();
  });
}

async function runWithTransientRetry(fn, { maxAttempts = 2, baseDelayMs = 250 } = {}) {
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn(attempt);
    } catch (err) {
      lastErr = err;
      if (attempt >= maxAttempts || !isTransientNetworkError(err)) {
        throw err;
      }
      await sleepMs(baseDelayMs * attempt);
    }
  }
  throw lastErr;
}

export async function githubApiRequest({
  apiBaseUrl = DEFAULT_GITHUB_API_BASE,
  pathname,
  method = 'GET',
  token,
  body = undefined,
  proxy = '',
  timeoutMs = 20000,
  retryDelayMs = 250,
}) {
  const cleanToken = String(token || '').trim();
  if (!cleanToken || /[\r\n\0]/.test(cleanToken)) {
    throw createAuthError('AUTH_GITHUB_TOKEN_REQUIRED', '请先配置有效的 GitHub Personal Access Token', 400);
  }
  const base = validateApiBaseUrl(apiBaseUrl);
  const fullUrl = `${base}${pathname.startsWith('/') ? pathname : `/${pathname}`}`;
  const u = new URL(fullUrl);
  const bypassEnvProxy = isNoProxyHost(u.hostname);
  const explicitProxy = validateProxyUrl(proxy);
  const envProxy = (!explicitProxy && !bypassEnvProxy) ? validateProxyUrl(detectEnvProxy()) : '';

  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'wgq-dsh-auth/0.3',
    Authorization: `Bearer ${cleanToken}`,
  };
  const bodyText = body !== undefined ? JSON.stringify(body) : undefined;
  if (bodyText !== undefined) {
    headers['Content-Type'] = 'application/json; charset=utf-8';
  }

  const doAttempt = (proxyUrl, attempt) => executeSingleGitHubRequest({
    u,
    fullUrl,
    method,
    headers,
    bodyText,
    proxyUrl,
    timeoutMs,
    forceFreshSocket: attempt > 1,
  });

  try {
    // 1. Explicit 'direct' or NO_PROXY / loopback -> direct only with retry
    if (explicitProxy === 'direct' || (!explicitProxy && !envProxy)) {
      return await runWithTransientRetry((attempt) => doAttempt('', attempt), {
        maxAttempts: 3,
        baseDelayMs: retryDelayMs,
      });
    }

    // 2. User explicitly configured a proxy -> honor it with transient retries
    if (explicitProxy) {
      return await runWithTransientRetry((attempt) => doAttempt(explicitProxy, attempt), {
        maxAttempts: 3,
        baseDelayMs: retryDelayMs,
      });
    }

    // 3. Environment-inherited proxy -> adaptive retry + automatic direct fallback on TLS/CONNECT failure
    const preferDirectFirst = isEnvProxyDegraded(envProxy);
    if (preferDirectFirst) {
      try {
        return await runWithTransientRetry((attempt) => doAttempt('', attempt), {
          maxAttempts: 2,
          baseDelayMs: retryDelayMs,
        });
      } catch (directErr) {
        if (!isTransientNetworkError(directErr)) throw directErr;
        _degradedEnvProxies.delete(envProxy);
        return await runWithTransientRetry((attempt) => doAttempt(envProxy, attempt), {
          maxAttempts: 2,
          baseDelayMs: retryDelayMs,
        });
      }
    }

    try {
      return await runWithTransientRetry((attempt) => doAttempt(envProxy, attempt), {
        maxAttempts: 2,
        baseDelayMs: retryDelayMs,
      });
    } catch (proxyErr) {
      if (!isTransientNetworkError(proxyErr)) throw proxyErr;
      try {
        const res = await runWithTransientRetry((attempt) => doAttempt('', attempt), {
          maxAttempts: 2,
          baseDelayMs: retryDelayMs,
        });
        markEnvProxyDegraded(envProxy);
        return res;
      } catch {
        throw proxyErr;
      }
    }
  } catch (err) {
    const rawMsg = redactSecretText(err?.message || 'GitHub 网络请求失败', [cleanToken]);
    const hint = explicitProxy && explicitProxy !== 'direct' && isTransientNetworkError(err)
      ? `${rawMsg}（请检查代理 ${explicitProxy} 是否稳定，或在高级选项中留空 / 填写 direct 直连）`
      : rawMsg;
    throw createAuthError('AUTH_GITHUB_NETWORK', hint, 502);
  }
}

function classifyTokenType(token, scopesHeader) {
  const t = String(token || '');
  if (t.startsWith('github_pat_')) return 'fine-grained';
  if (t.startsWith('ghp_') || t.startsWith('gho_') || scopesHeader) return 'classic';
  return 'pat';
}

function mapGitHubError(res, fallbackMsg, token) {
  const apiMsg = res?.json?.message ? String(res.json.message) : '';
  const cleanMsg = redactSecretText(apiMsg || fallbackMsg, [token]);
  if (res.statusCode === 401) {
    return createAuthError('AUTH_GITHUB_UNAUTHORIZED', `GitHub Token 鉴权失败（401）：${cleanMsg}`, 401);
  }
  if (res.statusCode === 403) {
    return createAuthError('AUTH_GITHUB_FORBIDDEN', `GitHub Token 权限不足或触发限流（403）：${cleanMsg}`, 403);
  }
  if (res.statusCode === 404) {
    return createAuthError('AUTH_GITHUB_NOT_FOUND', `GitHub 仓库或路径不存在（404）：${cleanMsg}`, 404);
  }
  if (res.statusCode === 409) {
    return createAuthError('AUTH_GITHUB_CONFLICT', '远端私有仓库已有较新提交（SHA 冲突），请先拉取合并或选择覆盖策略', 409);
  }
  return createAuthError('AUTH_GITHUB_ERROR', `GitHub API 错误 (${res.statusCode})：${cleanMsg}`, res.statusCode >= 400 && res.statusCode < 600 ? res.statusCode : 502);
}

function summarizeRemoteEnvelopeHeader(envelope) {
  if (!envelope || typeof envelope !== 'object') return null;
  return {
    format: String(envelope.format || ''),
    version: Number(envelope.version) || 0,
    cipher: String(envelope.cipher || ''),
    kdf: envelope.kdf ? { name: envelope.kdf.name, N: envelope.kdf.N } : null,
    revision: Number(envelope.aadMeta?.revision || 0) || 0,
    updatedAt: envelope.updatedAt || null,
  };
}

/**
 * Verify GitHub Token, target repository existence, private visibility (fail-closed!),
 * push permissions, and existing remote vault envelope header.
 */
export async function inspectGitHubTarget({
  repoUrl,
  token,
  branch = DEFAULT_VAULT_BRANCH,
  filePath = DEFAULT_VAULT_FILE_PATH,
  apiBaseUrl = DEFAULT_GITHUB_API_BASE,
  proxy = '',
}) {
  const parsed = parseGitHubRepoInput(repoUrl);
  const effectiveApi = validateApiBaseUrl(apiBaseUrl || parsed.inferredApiBase || DEFAULT_GITHUB_API_BASE);
  const cleanBranch = validateBranchName(branch || DEFAULT_VAULT_BRANCH);
  const cleanPath = validateVaultFilePath(filePath || parsed.inlineFilePath || DEFAULT_VAULT_FILE_PATH);

  // 1. Validate Token via GET /user
  const userRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: '/user',
    method: 'GET',
    token,
    proxy,
  });
  if (userRes.statusCode !== 200 || !userRes.json?.login) {
    throw mapGitHubError(userRes, 'Token 无效或已过期', token);
  }

  const githubLogin = String(userRes.json.login);
  const scopesRaw = String(userRes.headers?.['x-oauth-scopes'] || '').trim();
  const scopes = scopesRaw ? scopesRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const tokenType = classifyTokenType(token, scopesRaw);

  // 2. Inspect target repository
  const repoRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}`,
    method: 'GET',
    token,
    proxy,
  });

  if (repoRes.statusCode === 404) {
    return {
      ok: true,
      ready: false,
      tokenValid: true,
      githubLogin,
      tokenType,
      scopes,
      owner: parsed.owner,
      repo: parsed.repo,
      repoUrl: parsed.repoUrl,
      branch: cleanBranch,
      filePath: cleanPath,
      repoExists: false,
      isPrivate: null,
      canPush: false,
      canCreateRepo: true,
      remoteFileExists: false,
      remoteSha: '',
      remoteHeader: null,
      message: `Token 授权有效（@${githubLogin}），私有仓库 ${parsed.fullName} 尚未创建，可直接点击「一键创建私有仓库」。`,
    };
  }

  if (repoRes.statusCode !== 200 || !repoRes.json) {
    throw mapGitHubError(repoRes, '无法访问目标仓库', token);
  }

  const repoObj = repoRes.json;
  const isPrivate = repoObj.private === true;
  const canPush = repoObj.permissions ? Boolean(repoObj.permissions.push || repoObj.permissions.admin || repoObj.permissions.maintain) : true;
  const defaultBranch = String(repoObj.default_branch || cleanBranch);

  // HARD SECURITY GUARD: NEVER allow public repos!
  if (!isPrivate) {
    return {
      ok: false,
      ready: false,
      errorCode: 'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
      error: `安全拦截：仓库 ${parsed.fullName} 当前为公开仓库（Public）。为防凭据暴露，仅允许使用私有仓库（Private Repo）！`,
      tokenValid: true,
      githubLogin,
      tokenType,
      scopes,
      owner: parsed.owner,
      repo: parsed.repo,
      repoUrl: parsed.repoUrl,
      branch: cleanBranch,
      defaultBranch,
      filePath: cleanPath,
      repoExists: true,
      isPrivate: false,
      canPush,
      canCreateRepo: false,
      remoteFileExists: false,
      remoteSha: '',
      remoteHeader: null,
    };
  }

  // 3. Probe vault file on target branch (only metadata header, never secrets)
  const effectiveBranch = branch ? cleanBranch : defaultBranch;
  const fileRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/contents/${encodeContentPath(cleanPath)}?ref=${encodeURIComponent(effectiveBranch)}`,
    method: 'GET',
    token,
    proxy,
  });

  let remoteFileExists = false;
  let remoteSha = '';
  let remoteHeader = null;
  if (fileRes.statusCode === 200 && fileRes.json?.sha) {
    remoteFileExists = true;
    remoteSha = String(fileRes.json.sha);
    if (fileRes.json.content) {
      try {
        const decoded = Buffer.from(String(fileRes.json.content).replace(/\n/g, ''), 'base64').toString('utf8');
        remoteHeader = summarizeRemoteEnvelopeHeader(JSON.parse(decoded));
      } catch {
        remoteHeader = null;
      }
    }
  } else if (fileRes.statusCode !== 404) {
    throw mapGitHubError(fileRes, '读取远端凭据文件状态失败', token);
  }

  return {
    ok: canPush,
    ready: isPrivate && canPush,
    errorCode: canPush ? '' : 'AUTH_GITHUB_NO_WRITE_PERMISSION',
    error: canPush ? '' : `当前 Token 对私有仓库 ${parsed.fullName} 没有写入（Contents: Read & Write）权限`,
    tokenValid: true,
    githubLogin,
    tokenType,
    scopes,
    owner: parsed.owner,
    repo: parsed.repo,
    repoUrl: parsed.repoUrl,
    branch: effectiveBranch,
    defaultBranch,
    filePath: cleanPath,
    repoExists: true,
    isPrivate: true,
    canPush,
    canCreateRepo: false,
    remoteFileExists,
    remoteSha,
    remoteHeader,
    message: canPush
      ? (remoteFileExists
          ? `私有仓库校验通过（@${githubLogin} · ${parsed.fullName}），检测到远端已存在加密凭据库（v${remoteHeader?.version || '?'}，rev ${remoteHeader?.revision ?? '?'}）。`
          : `私有仓库校验通过（@${githubLogin} · ${parsed.fullName}），远端尚无凭据文件，可直接加密推送初始化。`)
      : '',
  };
}

/**
 * Create a brand-new PRIVATE GitHub repository for storing the encrypted vault.
 */
export async function createPrivateRepo({
  repoUrl,
  token,
  apiBaseUrl = DEFAULT_GITHUB_API_BASE,
  proxy = '',
}) {
  const parsed = parseGitHubRepoInput(repoUrl);
  const effectiveApi = validateApiBaseUrl(apiBaseUrl || parsed.inferredApiBase || DEFAULT_GITHUB_API_BASE);

  const userRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: '/user',
    method: 'GET',
    token,
    proxy,
  });
  if (userRes.statusCode !== 200 || !userRes.json?.login) {
    throw mapGitHubError(userRes, 'Token 无效，无法创建私有仓库', token);
  }
  const login = String(userRes.json.login);
  const isOrg = parsed.owner.toLowerCase() !== login.toLowerCase();
  const createPath = isOrg
    ? `/orgs/${encodeURIComponent(parsed.owner)}/repos`
    : '/user/repos';

  const createRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: createPath,
    method: 'POST',
    token,
    proxy,
    body: {
      name: parsed.repo,
      private: true,
      auto_init: true,
      description: 'Strongly encrypted credential vault for @wgq/dsh-auth (AES-256-GCM ciphertext only)',
    },
  });

  if (createRes.statusCode !== 201 && createRes.statusCode !== 200) {
    throw mapGitHubError(createRes, `创建私有仓库 ${parsed.fullName} 失败`, token);
  }
  if (createRes.json?.private !== true) {
    throw createAuthError('AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN', '远端返回的仓库非私有状态，已拒绝使用', 403);
  }

  return {
    ok: true,
    githubLogin: login,
    owner: createRes.json.owner?.login || parsed.owner,
    repo: createRes.json.name || parsed.repo,
    repoUrl: `github://${createRes.json.owner?.login || parsed.owner}/${createRes.json.name || parsed.repo}`,
    defaultBranch: String(createRes.json.default_branch || DEFAULT_VAULT_BRANCH),
    isPrivate: true,
    htmlUrl: String(createRes.json.html_url || ''),
  };
}

async function assertPrivateRepo({ apiBaseUrl, owner, repo, token, proxy }) {
  const repoRes = await githubApiRequest({
    apiBaseUrl,
    pathname: `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    method: 'GET',
    token,
    proxy,
  });
  if (repoRes.statusCode !== 200 || !repoRes.json) {
    throw mapGitHubError(repoRes, `无法验证仓库 ${owner}/${repo}`, token);
  }
  if (repoRes.json.private !== true) {
    throw createAuthError(
      'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
      `安全拦截：目标仓库 ${owner}/${repo} 是公开仓库，严禁存取加密凭据库！请先将其改为 Private 或更换私库。`,
      403,
    );
  }
  return repoRes.json;
}

/**
 * Pull strongly-encrypted vault envelope from the verified GitHub private repo.
 */
export async function pullEncryptedVault({
  repoUrl,
  token,
  branch = DEFAULT_VAULT_BRANCH,
  filePath = DEFAULT_VAULT_FILE_PATH,
  apiBaseUrl = DEFAULT_GITHUB_API_BASE,
  proxy = '',
}) {
  const parsed = parseGitHubRepoInput(repoUrl);
  const effectiveApi = validateApiBaseUrl(apiBaseUrl || parsed.inferredApiBase || DEFAULT_GITHUB_API_BASE);
  const cleanBranch = validateBranchName(branch || DEFAULT_VAULT_BRANCH);
  const cleanPath = validateVaultFilePath(filePath || parsed.inlineFilePath || DEFAULT_VAULT_FILE_PATH);

  const repoMeta = await assertPrivateRepo({
    apiBaseUrl: effectiveApi,
    owner: parsed.owner,
    repo: parsed.repo,
    token,
    proxy,
  });
  const targetBranch = branch ? cleanBranch : String(repoMeta.default_branch || DEFAULT_VAULT_BRANCH);

  const fileRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/contents/${encodeContentPath(cleanPath)}?ref=${encodeURIComponent(targetBranch)}`,
    method: 'GET',
    token,
    proxy,
  });

  if (fileRes.statusCode === 404) {
    return {
      exists: false,
      sha: '',
      branch: targetBranch,
      envelope: null,
    };
  }
  if (fileRes.statusCode !== 200 || !fileRes.json) {
    throw mapGitHubError(fileRes, '从 GitHub 私有仓库拉取凭据库失败', token);
  }

  let contentB64 = String(fileRes.json.content || '').replace(/\n/g, '');
  const sha = String(fileRes.json.sha || '');
  if (!contentB64 && sha) {
    // Fallback to Git Blob API for files > 1 MiB
    const blobRes = await githubApiRequest({
      apiBaseUrl: effectiveApi,
      pathname: `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/git/blobs/${encodeURIComponent(sha)}`,
      method: 'GET',
      token,
      proxy,
    });
    if (blobRes.statusCode !== 200 || !blobRes.json?.content) {
      throw mapGitHubError(blobRes, '通过 Git Blob API 读取凭据文件失败', token);
    }
    contentB64 = String(blobRes.json.content).replace(/\n/g, '');
  }

  let envelope;
  try {
    envelope = JSON.parse(Buffer.from(contentB64, 'base64').toString('utf8'));
  } catch {
    throw createAuthError('AUTH_CORRUPT_VAULT', '远端仓库中的凭据文件不是有效的 JSON 加密信封', 500);
  }
  if (!envelope || typeof envelope !== 'object' || envelope.cipher !== 'aes-256-gcm' || !envelope.ciphertext) {
    throw createAuthError('AUTH_CORRUPT_VAULT', '远端凭据文件缺少 AES-256-GCM 密文字段', 500);
  }

  return {
    exists: true,
    sha,
    branch: targetBranch,
    envelope,
    size: Number(fileRes.json.size || 0) || 0,
  };
}

/**
 * Push a strongly encrypted v2 vault envelope to the verified GitHub private repo.
 * Enforces:
 * 1) Target repo MUST be private (`private === true`).
 * 2) Envelope MUST be v2 AES-256-GCM ciphertext (zero plaintext fields).
 * 3) Optimistic concurrency via `expectedSha` (raises 409 AUTH_GITHUB_CONFLICT on remote change).
 */
export async function pushEncryptedVault({
  repoUrl,
  token,
  branch = DEFAULT_VAULT_BRANCH,
  filePath = DEFAULT_VAULT_FILE_PATH,
  apiBaseUrl = DEFAULT_GITHUB_API_BASE,
  proxy = '',
  envelope,
  expectedSha = '',
  revision = 0,
}) {
  if (
    !envelope
    || typeof envelope !== 'object'
    || envelope.format !== VAULT_FORMAT
    || envelope.version !== VAULT_ENVELOPE_VERSION
    || envelope.cipher !== 'aes-256-gcm'
    || !envelope.ciphertext
    || 'sshHosts' in envelope
    || 'accounts' in envelope
    || 'credentialRefs' in envelope
    || 'profiles' in envelope
    || 'settingsYaml' in envelope
    || 'entries' in envelope
    || 'shardFormat' in envelope
  ) {
    throw createAuthError('AUTH_INTERNAL', '安全拦截：仅允许向 GitHub 私有仓库推送强加密 v2 密文信封', 500);
  }

  const parsed = parseGitHubRepoInput(repoUrl);
  const effectiveApi = validateApiBaseUrl(apiBaseUrl || parsed.inferredApiBase || DEFAULT_GITHUB_API_BASE);
  const cleanBranch = validateBranchName(branch || DEFAULT_VAULT_BRANCH);
  const cleanPath = validateVaultFilePath(filePath || parsed.inlineFilePath || DEFAULT_VAULT_FILE_PATH);

  const repoMeta = await assertPrivateRepo({
    apiBaseUrl: effectiveApi,
    owner: parsed.owner,
    repo: parsed.repo,
    token,
    proxy,
  });
  const targetBranch = branch ? cleanBranch : String(repoMeta.default_branch || DEFAULT_VAULT_BRANCH);

  const contentJson = `${JSON.stringify(envelope, null, 2)}\n`;
  const payload = {
    message: `chore(vault): sync encrypted vault (rev ${Number(revision) || Number(envelope.aadMeta?.revision) || 0})`,
    content: Buffer.from(contentJson, 'utf8').toString('base64'),
    branch: targetBranch,
  };
  if (expectedSha) {
    payload.sha = String(expectedSha);
  }

  const putRes = await githubApiRequest({
    apiBaseUrl: effectiveApi,
    pathname: `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/contents/${encodeContentPath(cleanPath)}`,
    method: 'PUT',
    token,
    proxy,
    body: payload,
  });

  if (putRes.statusCode === 409 || (putRes.statusCode === 422 && /sha/i.test(String(putRes.json?.message || '')))) {
    throw createAuthError('AUTH_GITHUB_CONFLICT', '远端私有仓库已有较新提交（SHA 冲突），请先拉取合并或选择覆盖策略', 409);
  }
  if (putRes.statusCode !== 200 && putRes.statusCode !== 201) {
    throw mapGitHubError(putRes, '推送加密凭据库至 GitHub 私有仓库失败', token);
  }

  return {
    ok: true,
    sha: String(putRes.json?.content?.sha || ''),
    commitSha: String(putRes.json?.commit?.sha || ''),
    branch: targetBranch,
  };
}

function toTs(iso) {
  const n = Date.parse(String(iso || ''));
  return Number.isFinite(n) ? n : 0;
}

function mergeTombstones(a = {}, b = {}) {
  const out = {};
  const keys = new Set([...Object.keys(a || {}), ...Object.keys(b || {})]);
  for (const id of keys) {
    const ta = toTs(a?.[id]);
    const tb = toTs(b?.[id]);
    out[id] = ta >= tb ? a[id] : b[id];
  }
  // Keep latest 500 tombstones to avoid unbounded growth
  const entries = Object.entries(out)
    .sort((x, y) => toTs(y[1]) - toTs(x[1]))
    .slice(0, 500);
  return Object.fromEntries(entries);
}

function mergeRecordCollection(localItems = [], remoteItems = [], tombstones = {}) {
  const byId = new Map();
  for (const item of remoteItems) {
    if (item && item.id) byId.set(item.id, item);
  }
  for (const item of localItems) {
    if (!item || !item.id) continue;
    const prev = byId.get(item.id);
    if (!prev || toTs(item.updatedAt) >= toTs(prev.updatedAt)) {
      byId.set(item.id, item);
    }
  }
  const merged = [];
  for (const [id, item] of byId.entries()) {
    const delTs = toTs(tombstones[id]);
    const itemTs = toTs(item.updatedAt || item.createdAt);
    if (delTs > 0 && delTs >= itemTs) {
      continue;
    }
    merged.push({ ...item });
  }
  return merged;
}

/**
 * Deterministic item-level merge between local and remote decrypted vaults.
 * Preserves newest edits per item ID and respects deletion tombstones.
 */
export function mergeVaultData(localData, remoteData) {
  const sshTombstones = mergeTombstones(localData?.deletedIds?.ssh, remoteData?.deletedIds?.ssh);
  const accTombstones = mergeTombstones(localData?.deletedIds?.account, remoteData?.deletedIds?.account);
  const keyTombstones = mergeTombstones(localData?.deletedIds?.sshKey, remoteData?.deletedIds?.sshKey);

  const sshHosts = mergeRecordCollection(localData?.sshHosts, remoteData?.sshHosts, sshTombstones);
  const accounts = mergeRecordCollection(localData?.accounts, remoteData?.accounts, accTombstones);
  const sshKeys = mergeRecordCollection(localData?.sshKeys, remoteData?.sshKeys, keyTombstones);

  // Enforce single default SSH host (newest updatedAt wins)
  const defaultSsh = sshHosts.filter((x) => x.isDefault).sort((a, b) => toTs(b.updatedAt) - toTs(a.updatedAt));
  if (defaultSsh.length > 1) {
    const winnerId = defaultSsh[0].id;
    for (const h of sshHosts) {
      if (h.id !== winnerId) h.isDefault = false;
    }
  }

  // Enforce single default account per service
  const accBySvc = new Map();
  for (const a of accounts) {
    if (!a.isDefault) continue;
    const svc = a.service || 'generic';
    const prev = accBySvc.get(svc);
    if (!prev || toTs(a.updatedAt) > toTs(prev.updatedAt)) {
      accBySvc.set(svc, a);
    }
  }
  for (const a of accounts) {
    if (!a.isDefault) continue;
    const winner = accBySvc.get(a.service || 'generic');
    if (winner && winner.id !== a.id) a.isDefault = false;
  }

  const nextRev = Math.max(Number(localData?.revision || 0), Number(remoteData?.revision || 0)) + 1;
  return {
    schemaVersion: 2,
    revision: nextRev,
    updatedAt: new Date().toISOString(),
    sshHosts,
    accounts,
    sshKeys,
    deletedIds: {
      ssh: sshTombstones,
      account: accTombstones,
      sshKey: keyTombstones,
    },
  };
}
