import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import { decryptVaultPayload, deriveKey, encryptVaultPayload } from '../lib/crypto.js';
import {
  createPrivateRepo,
  githubApiRequest,
  inspectGitHubTarget,
  isTransientNetworkError,
  mergeVaultData,
  parseGitHubRepoInput,
  pullEncryptedVault,
  pushEncryptedVault,
  resetProxyFallbackCache,
  validateProxyUrl,
} from '../lib/github-sync.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function startMockGitHubServer({ validToken = 'github_pat_mock_token_123456', login = 'octocat' } = {}) {
  const repos = new Map(); // 'owner/repo' -> { private, default_branch, permissions, files: Map<path, { sha, contentB64 }> }

  const server = http.createServer(async (req, res) => {
    const auth = req.headers.authorization || '';
    if (auth !== `Bearer ${validToken}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'Bad credentials' }));
      return;
    }

    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText ? JSON.parse(bodyText) : {};
    const u = new URL(req.url, 'http://127.0.0.1');
    const pathname = u.pathname;

    if (req.method === 'GET' && pathname === '/user') {
      res.writeHead(200, { 'content-type': 'application/json', 'x-oauth-scopes': 'repo' });
      res.end(JSON.stringify({ login, name: 'Octo Cat' }));
      return;
    }

    if (req.method === 'POST' && pathname === '/user/repos') {
      const full = `${login}/${body.name}`;
      const rec = {
        owner: { login },
        name: body.name,
        private: Boolean(body.private),
        default_branch: 'main',
        html_url: `https://github.com/${full}`,
        permissions: { push: true, pull: true, admin: true },
        files: new Map(),
      };
      repos.set(full.toLowerCase(), rec);
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec));
      return;
    }

    const contentsMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/contents\/(.+)$/);
    if (contentsMatch) {
      const key = `${decodeURIComponent(contentsMatch[1])}/${decodeURIComponent(contentsMatch[2])}`.toLowerCase();
      const filePath = contentsMatch[3].split('/').map(decodeURIComponent).join('/');
      const repoObj = repos.get(key);
      if (!repoObj) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'Not Found' }));
        return;
      }
      if (req.method === 'GET') {
        const file = repoObj.files.get(filePath);
        if (!file) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ message: 'Not Found' }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          sha: file.sha,
          content: file.contentB64,
          encoding: 'base64',
          size: Buffer.from(file.contentB64, 'base64').length,
        }));
        return;
      }
      if (req.method === 'PUT') {
        const existing = repoObj.files.get(filePath);
        if (existing && body.sha !== existing.sha) {
          res.writeHead(409, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ message: `${filePath} does not match ${body.sha}` }));
          return;
        }
        if (!existing && body.sha) {
          res.writeHead(409, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ message: 'SHA mismatch' }));
          return;
        }
        const nextSha = crypto.createHash('sha1').update(String(body.content || '') + Date.now()).digest('hex');
        repoObj.files.set(filePath, { sha: nextSha, contentB64: String(body.content || '') });
        res.writeHead(existing ? 200 : 201, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          content: { sha: nextSha },
          commit: { sha: nextSha, html_url: `https://github.com/${key}/commit/${nextSha}` },
        }));
        return;
      }
    }

    const repoMatch = pathname.match(/^\/repos\/([^/]+)\/([^/]+)$/);
    if (req.method === 'GET' && repoMatch) {
      const key = `${decodeURIComponent(repoMatch[1])}/${decodeURIComponent(repoMatch[2])}`.toLowerCase();
      const repoObj = repos.get(key);
      if (!repoObj) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'Not Found' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        owner: repoObj.owner,
        name: repoObj.name,
        private: repoObj.private,
        default_branch: repoObj.default_branch,
        permissions: repoObj.permissions,
      }));
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ message: 'Route not mocked' }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        apiBaseUrl: `http://127.0.0.1:${addr.port}`,
        repos,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('parseGitHubRepoInput supports Magpie github://owner/repo, owner/repo, and HTTPS URLs', () => {
  const m1 = parseGitHubRepoInput('github://dongyeTOP/my-vault');
  assert.equal(m1.owner, 'dongyeTOP');
  assert.equal(m1.repo, 'my-vault');
  assert.equal(m1.repoUrl, 'github://dongyeTOP/my-vault');

  const m2 = parseGitHubRepoInput('github://alice/secrets/sub/vault.enc.json');
  assert.equal(m2.owner, 'alice');
  assert.equal(m2.repo, 'secrets');
  assert.equal(m2.inlineFilePath, 'sub/vault.enc.json');

  const m3 = parseGitHubRepoInput('bob/dsh-vault');
  assert.equal(m3.repoUrl, 'github://bob/dsh-vault');

  const m4 = parseGitHubRepoInput('https://github.com/carol/private-vault.git');
  assert.equal(m4.owner, 'carol');
  assert.equal(m4.repo, 'private-vault');
  assert.equal(m4.repoUrl, 'github://carol/private-vault');

  assert.throws(() => parseGitHubRepoInput('github://onlyowner'), (e) => e.code === 'AUTH_GITHUB_INVALID_CONFIG');
  assert.throws(() => parseGitHubRepoInput('../evil/repo'), (e) => e.code === 'AUTH_GITHUB_INVALID_CONFIG');
});

test('GitHub sync enforces PRIVATE repo only, supports creating private repo, encrypted push/pull, and 409 conflict', async () => {
  const mock = await startMockGitHubServer();
  const token = 'github_pat_mock_token_123456';

  try {
    // 1. Seed a PUBLIC repo -> must be HARD BLOCKED on inspect, push, and pull
    mock.repos.set('octocat/public-leak', {
      owner: { login: 'octocat' },
      name: 'public-leak',
      private: false,
      default_branch: 'main',
      permissions: { push: true },
      files: new Map(),
    });

    const pubInspect = await inspectGitHubTarget({
      repoUrl: 'github://octocat/public-leak',
      token,
      apiBaseUrl: mock.apiBaseUrl,
    });
    assert.equal(pubInspect.ok, false);
    assert.equal(pubInspect.errorCode, 'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN');
    assert.equal(pubInspect.isPrivate, false);

    const salt = crypto.randomBytes(32);
    const key = await deriveKey('StrongPass#2026', salt, FAST_KDF);
    const plain = { schemaVersion: 2, revision: 1, sshHosts: [{ id: 's1', host: '10.0.0.1', password: 'SuperSecretHostPassword' }], accounts: [] };
    const env = encryptVaultPayload(plain, key, { saltBuf: salt, kdf: FAST_KDF });

    await assert.rejects(
      () => pushEncryptedVault({ repoUrl: 'github://octocat/public-leak', token, apiBaseUrl: mock.apiBaseUrl, envelope: env, revision: 1 }),
      (err) => err.code === 'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
    );
    await assert.rejects(
      () => pullEncryptedVault({ repoUrl: 'github://octocat/public-leak', token, apiBaseUrl: mock.apiBaseUrl }),
      (err) => err.code === 'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
    );

    // 2. Inspect non-existent repo -> offers one-click private creation
    const missing = await inspectGitHubTarget({
      repoUrl: 'github://octocat/dsh-auth-vault',
      token,
      apiBaseUrl: mock.apiBaseUrl,
    });
    assert.equal(missing.ok, true);
    assert.equal(missing.repoExists, false);
    assert.equal(missing.canCreateRepo, true);

    // 3. Create PRIVATE repo & verify
    const created = await createPrivateRepo({
      repoUrl: 'github://octocat/dsh-auth-vault',
      token,
      apiBaseUrl: mock.apiBaseUrl,
    });
    assert.equal(created.isPrivate, true);
    assert.equal(created.repoUrl, 'github://octocat/dsh-auth-vault');

    // 4. Push encrypted vault -> GitHub stores ONLY ciphertext, ZERO plaintext
    const pushed = await pushEncryptedVault({
      repoUrl: 'github://octocat/dsh-auth-vault',
      token,
      apiBaseUrl: mock.apiBaseUrl,
      envelope: env,
      revision: 1,
    });
    assert.ok(pushed.sha);

    const storedOnGitHub = Buffer.from(
      mock.repos.get('octocat/dsh-auth-vault').files.get('vault.enc.json').contentB64,
      'base64',
    ).toString('utf8');
    assert.equal(storedOnGitHub.includes('SuperSecretHostPassword'), false);
    assert.equal(storedOnGitHub.includes('10.0.0.1'), false);

    // 5. Pull & decrypt matches original payload
    const pulled = await pullEncryptedVault({
      repoUrl: 'github://octocat/dsh-auth-vault',
      token,
      apiBaseUrl: mock.apiBaseUrl,
    });
    assert.equal(pulled.exists, true);
    assert.equal(pulled.sha, pushed.sha);
    assert.deepEqual(decryptVaultPayload(pulled.envelope, key), plain);

    // 6. Stale SHA triggers 409 AUTH_GITHUB_CONFLICT
    await assert.rejects(
      () => pushEncryptedVault({
        repoUrl: 'github://octocat/dsh-auth-vault',
        token,
        apiBaseUrl: mock.apiBaseUrl,
        envelope: env,
        expectedSha: 'stale-sha-000',
        revision: 2,
      }),
      (err) => err.code === 'AUTH_GITHUB_CONFLICT' && err.statusCode === 409,
    );

    // 7. Invalid token returns 401 without echoing token
    await assert.rejects(
      () => inspectGitHubTarget({
        repoUrl: 'github://octocat/dsh-auth-vault',
        token: 'github_pat_WRONG_SECRET_999',
        apiBaseUrl: mock.apiBaseUrl,
      }),
      (err) => err.code === 'AUTH_GITHUB_UNAUTHORIZED' && !err.message.includes('github_pat_WRONG_SECRET_999'),
    );
  } finally {
    await mock.close();
  }
});

test('mergeVaultData merges items by updatedAt and honors deletion tombstones', () => {
  const local = {
    revision: 3,
    sshHosts: [
      { id: 'h1', name: 'Local Newer', host: '1.1.1.1', updatedAt: '2026-12-27T10:00:00Z', isDefault: true },
      { id: 'h2', name: 'Local Only', host: '2.2.2.2', updatedAt: '2026-12-27T09:00:00Z', isDefault: false },
    ],
    accounts: [],
    deletedIds: { ssh: { h3: '2026-12-27T11:00:00Z' }, account: {} },
  };
  const remote = {
    revision: 4,
    sshHosts: [
      { id: 'h1', name: 'Remote Older', host: '1.1.1.1', updatedAt: '2026-12-27T08:00:00Z', isDefault: true },
      { id: 'h3', name: 'Deleted On Local', host: '3.3.3.3', updatedAt: '2026-12-27T07:00:00Z', isDefault: false },
      { id: 'h4', name: 'Remote Only', host: '4.4.4.4', updatedAt: '2026-12-27T12:00:00Z', isDefault: true },
    ],
    accounts: [],
    deletedIds: { ssh: {}, account: {} },
  };

  const merged = mergeVaultData(local, remote);
  assert.equal(merged.revision, 5);
  assert.equal(merged.sshHosts.length, 3);
  assert.equal(merged.sshHosts.find((x) => x.id === 'h1').name, 'Local Newer');
  assert.equal(merged.sshHosts.find((x) => x.id === 'h3'), undefined);
  assert.equal(merged.sshHosts.find((x) => x.id === 'h4').isDefault, true);
  assert.equal(merged.sshHosts.find((x) => x.id === 'h1').isDefault, false);
});

test('validateProxyUrl supports direct/none and isTransientNetworkError detects TLS disconnects', () => {
  assert.equal(validateProxyUrl(''), '');
  assert.equal(validateProxyUrl('direct'), 'direct');
  assert.equal(validateProxyUrl('NONE'), 'direct');
  assert.equal(validateProxyUrl('http://127.0.0.1:7890'), 'http://127.0.0.1:7890');
  assert.equal(validateProxyUrl('socks5://127.0.0.1:1080'), 'socks5://127.0.0.1:1080');
  assert.throws(() => validateProxyUrl('ftp://bad'), (e) => e.code === 'AUTH_GITHUB_INVALID_CONFIG');

  assert.equal(
    isTransientNetworkError(new Error('Client network socket disconnected before secure TLS connection was established')),
    true,
  );
  assert.equal(isTransientNetworkError(Object.assign(new Error('reset'), { code: 'ECONNRESET' })), true);
  assert.equal(isTransientNetworkError(new Error('Bad credentials')), false);
});

test('githubApiRequest retries transient socket disconnects and succeeds on retry', async () => {
  resetProxyFallbackCache();
  let attempts = 0;
  const flakyServer = http.createServer((req, res) => {
    attempts += 1;
    if (attempts === 1) {
      req.socket.destroy();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, attempts }));
  });

  await new Promise((resolve) => flakyServer.listen(0, '127.0.0.1', resolve));
  const { port } = flakyServer.address();
  try {
    const res = await githubApiRequest({
      apiBaseUrl: `http://127.0.0.1:${port}`,
      pathname: '/user',
      token: 'github_pat_retry_test_123',
      retryDelayMs: 10,
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json?.ok, true);
    assert.equal(attempts, 2);
  } finally {
    await new Promise((resolve) => flakyServer.close(resolve));
  }
});

test('githubApiRequest honors explicit direct proxy and bypasses broken env proxy', async () => {
  resetProxyFallbackCache();
  const prevHttpsProxy = process.env.HTTPS_PROXY;
  const prevLowerHttpsProxy = process.env.https_proxy;
  const mock = await startMockGitHubServer();
  try {
    process.env.HTTPS_PROXY = 'http://127.0.0.1:1';
    process.env.https_proxy = 'http://127.0.0.1:1';
    const res = await githubApiRequest({
      apiBaseUrl: mock.apiBaseUrl,
      pathname: '/user',
      token: 'github_pat_mock_token_123456',
      proxy: 'direct',
      retryDelayMs: 10,
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json?.login, 'octocat');
  } finally {
    if (prevHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
    else process.env.HTTPS_PROXY = prevHttpsProxy;
    if (prevLowerHttpsProxy === undefined) delete process.env.https_proxy;
    else process.env.https_proxy = prevLowerHttpsProxy;
    await mock.close();
  }
});
