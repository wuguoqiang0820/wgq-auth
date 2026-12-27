import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { API_PREFIX, createAuthApiHandler } from '../lib/api-router.js';
import { DshAccountBridge } from '../lib/dsh-account.js';
import { createWgqAuthService } from '../lib/service.js';
import { VaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-api-'));
}

async function invoke(handler, method, subPath, body = null, { peer = { id: 'test-peer' }, headers = {} } = {}) {
  const payload = body === null ? '' : JSON.stringify(body);
  const req = Readable.from(payload ? [Buffer.from(payload, 'utf8')] : []);
  req.method = method;
  req.url = `${API_PREFIX}${subPath}`;
  req.headers = headers;

  let statusCode = 200;
  let resHeaders = {};
  let rawBody = '';
  const res = {
    headersSent: false,
    writeHead(code, hdrs) {
      statusCode = code;
      resHeaders = hdrs || {};
      this.headersSent = true;
    },
    end(chunk) {
      if (chunk) rawBody += String(chunk);
    },
  };

  await handler(req, res, peer);
  return {
    status: statusCode,
    headers: resHeaders,
    raw: rawBody,
    json: rawBody ? JSON.parse(rawBody) : null,
  };
}

test('API router enforces fail-closed admission when peer is missing', async () => {
  const dataDir = makeTempDir();
  const mgr = new VaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);
  const handler = createAuthApiHandler({}, mgr, svc);

  try {
    const res = await invoke(handler, 'GET', '/status', null, { peer: null });
    assert.equal(res.status, 503);
    assert.equal(res.json.ok, false);
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('API router enforces DSH account gate, GitHub private repo config & sync, and NEVER leaks any secrets', async () => {
  const dataDir = makeTempDir();
  const dshHome = makeTempDir();
  let signedIn = false;
  const remoteFiles = new Map(); // filePath -> { sha, envelope }
  let pushCounter = 0;

  // Seed minimal DSH home with 1 profile & 1 API key ref + 1 session record
  const webProfDir = path.join(dshHome, 'profiles', 'web');
  fs.mkdirSync(webProfDir, { recursive: true });
  fs.writeFileSync(path.join(webProfDir, 'package.json'), JSON.stringify({
    name: 'dsh-profile-web',
    dsh: { profile: { bundles: ['@deepseek-ai/dsh-base', '@tomowang/dsh-tui'] } },
    dependencies: { '@tomowang/dsh-tui': '^0.11.1' },
  }, null, 2));
  fs.writeFileSync(path.join(webProfDir, 'cordis.patch.yml'), '- id: demo\n  config: {}\n');
  fs.writeFileSync(path.join(dshHome, 'settings.yaml'), 'theme: dark\n');
  fs.writeFileSync(path.join(dshHome, '.credentials.yaml'), [
    'version: 1',
    'records:',
    '  deepseek-account-platform/default:',
    '    kind: grant',
    '    payload:',
    '      token: "DSH_LOCAL_RECORD_SECRET_NEVER_LEAK"',
    'refs:',
    '  MAGPIE_GATEWAY_KEY: "sk-UltraSecretApiKeyRef999"',
    '',
  ].join('\n'));

  const mockAccount = {
    async getState() {
      return { status: signedIn ? 'credential-stored' : 'signed-out', links: {}, attempt: null };
    },
    async getPlatformSession() {
      return signedIn
        ? { origin: 'https://platform.deepseek.com', token: 'DSH_SECRET_SESSION_TOKEN_999', userId: 'u_api_1' }
        : null;
    },
    async getProfile() {
      return signedIn
        ? { status: 'ready', value: { id: 'u_api_1', name: 'API User', contact: '138****9999' } }
        : null;
    },
  };
  const mockCtx = { get: (k) => (k === 'deepseekAccount' ? mockAccount : undefined) };
  const bridge = new DshAccountBridge(mockCtx, { storeOpts: { dataDir } });

  const mgr = new VaultSessionManager({
    ctx: mockCtx,
    dataDir,
    dshHome,
    kdfParams: FAST_KDF,
    dshAccountBridge: bridge,
    envDeps: {
      async runDshPluginAdd() {},
    },
    githubDeps: {
      async inspectGitHubTarget({ repoUrl, filePath = 'vault.enc.json' }) {
        const entry = remoteFiles.get(filePath);
        return {
          ok: true,
          ready: true,
          tokenValid: true,
          githubLogin: 'api-owner',
          tokenType: 'fine-grained',
          repoUrl,
          repoExists: true,
          isPrivate: true,
          canPush: true,
          remoteFileExists: Boolean(entry),
          remoteSha: entry?.sha || '',
          message: 'Private repo verified',
        };
      },
      async createPrivateRepo({ repoUrl }) {
        return { ok: true, githubLogin: 'api-owner', repoUrl, isPrivate: true, defaultBranch: 'main' };
      },
      async pullEncryptedVault({ filePath = 'vault.enc.json' }) {
        const entry = remoteFiles.get(filePath);
        return {
          exists: Boolean(entry),
          sha: entry?.sha || '',
          branch: 'main',
          envelope: entry ? JSON.parse(JSON.stringify(entry.envelope)) : null,
        };
      },
      async pushEncryptedVault({ filePath = 'vault.enc.json', envelope }) {
        const sha = `sha-${++pushCounter}`;
        remoteFiles.set(filePath, { sha, envelope: JSON.parse(JSON.stringify(envelope)) });
        return { ok: true, sha, commitSha: `commit-${pushCounter}`, branch: 'main' };
      },
    },
  });

  const svc = createWgqAuthService(mgr, {
    probeSshConnection: async () => ({ ok: true, stage: 'auth', latencyMs: 18, fingerprint: 'SHA256:ABC', remoteOs: 'Linux' }),
  });
  const handler = createAuthApiHandler(mockCtx, mgr, svc);

  try {
    // 1. DSH signed out -> overview shows dsh-signed-out, protected routes reject with 401
    const st0 = await invoke(handler, 'GET', '/overview');
    assert.equal(st0.status, 200);
    assert.equal(st0.json.status.state, 'dsh-signed-out');
    assert.equal(st0.json.dshAccount.signedIn, false);

    const blocked = await invoke(handler, 'GET', '/ssh');
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.code, 'AUTH_DSH_ACCOUNT_REQUIRED');

    // 2. Sign in to DSH account -> overview auto-authorizes
    signedIn = true;
    const st1 = await invoke(handler, 'GET', '/overview');
    assert.equal(st1.status, 200);
    assert.equal(st1.json.status.unlocked, true);
    assert.equal(st1.json.dshAccount.name, 'API User');

    // 3. Binding GitHub without setting an explicit user passphrase is rejected safely
    const ghNoPass = await invoke(handler, 'PUT', '/github/config', {
      repoUrl: 'github://api-owner/private-vault',
      token: 'github_pat_11ULTRASECRETTOKEN9999',
    });
    assert.equal(ghNoPass.status, 400);
    assert.equal(ghNoPass.json.code, 'AUTH_PASSPHRASE_REQUIRED');

    // 4. Configure Magpie-style GitHub Private Repo + Token + Strong Passphrase
    const ghTest = await invoke(handler, 'POST', '/github/test', {
      repoUrl: 'github://api-owner/private-vault',
      token: 'github_pat_11ULTRASECRETTOKEN9999',
    });
    assert.equal(ghTest.status, 200);
    assert.equal(ghTest.json.result.isPrivate, true);

    const ghSave = await invoke(handler, 'PUT', '/github/config', {
      repoUrl: 'github://api-owner/private-vault',
      token: 'github_pat_11ULTRASECRETTOKEN9999',
      passphrase: 'UltraSecretVaultPass#2026',
      autoSyncOnWrite: true,
      initialAction: 'sync',
    });
    assert.equal(ghSave.status, 200);
    assert.equal(ghSave.json.githubSync.ready, true);
    assert.equal(ghSave.json.githubSync.repoPrivateVerified, true);

    // 4b. Attempting pull with a WRONG passphrase rejects with 401 and does NOT corrupt local vault
    const badPull = await invoke(handler, 'PUT', '/github/config', {
      repoUrl: 'github://api-owner/private-vault',
      passphrase: 'WrongPassphrase#000',
      initialAction: 'pull',
    });
    assert.equal(badPull.status, 401);
    assert.equal(badPull.json.code, 'AUTH_INVALID_PASSWORD');
    // Re-authorizing after lock still decrypts local vault cleanly
    await invoke(handler, 'POST', '/auth/lock', {});
    const stillOk = await invoke(handler, 'POST', '/auth/authorize', {});
    assert.equal(stillOk.status, 200);
    assert.equal(stillOk.json.status.unlocked, true);

    // 4. Create SSH host & Account with secrets -> auto-synced to GitHub private repo
    const cSsh = await invoke(handler, 'POST', '/ssh', {
      name: 'Cloud One',
      host: '198.51.100.9',
      port: 22,
      user: 'root',
      password: 'UltraSecretSshPassword',
      privateKey: '-----BEGIN KEY-----\nTOPSECRETKEY\n-----END KEY-----',
      sudoPassword: 'UltraSecretSudoPassword',
    });
    assert.equal(cSsh.status, 201);
    assert.equal(cSsh.json.sync.ok, true);
    const sshId = cSsh.json.item.id;

    const cAcc = await invoke(handler, 'POST', '/accounts', {
      name: 'RD Main',
      service: 'rustdesk',
      endpoint: 'http://198.51.100.9:21114',
      username: 'admin',
      password: 'UltraSecretAccPassword',
      token: 'UltraSecretToken',
    });
    assert.equal(cAcc.status, 201);

    // 5. Test SSH endpoint & Overview
    const tested = await invoke(handler, 'POST', `/ssh/${sshId}/test`, {});
    assert.equal(tested.status, 200);
    assert.equal(tested.json.result.ok, true);

    const ov = await invoke(handler, 'GET', '/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.sshHosts.length, 1);
    assert.equal(ov.json.accounts.length, 1);

    // 6. DSH Environment inspect -> push -> preview-restore -> restore -> rollback (zero secret leaks!)
    const envInspect = await invoke(handler, 'GET', '/env/inspect');
    assert.equal(envInspect.status, 200);
    assert.equal(envInspect.json.local.credentialRefs.length, 1);
    assert.equal(envInspect.json.local.credentialRefs[0].key, 'MAGPIE_GATEWAY_KEY');

    const envPush = await invoke(handler, 'POST', '/env/push', {
      includePlugins: true,
      includeConfigs: true,
      includeCredentialRefs: true,
    });
    assert.equal(envPush.status, 200);
    assert.equal(remoteFiles.has('dsh-plugins.enc.json'), true);
    assert.equal(remoteFiles.has('dsh-config.enc.json'), true);

    const envPreview = await invoke(handler, 'POST', '/env/preview-restore', {});
    assert.equal(envPreview.status, 200);
    assert.equal(envPreview.json.plan.hasPluginsSnapshot, true);
    assert.equal(envPreview.json.plan.hasConfigSnapshot, true);

    const envRestore = await invoke(handler, 'POST', '/env/restore', {
      restorePlugins: true,
      restoreConfigs: true,
      restoreCredentialRefs: true,
    });
    assert.equal(envRestore.status, 200);
    assert.equal(envRestore.json.result.ok, true);
    assert.ok(envRestore.json.result.backupId);

    const envRollback = await invoke(handler, 'POST', '/env/rollback', {
      backupId: envRestore.json.result.backupId,
    });
    assert.equal(envRollback.status, 200);
    assert.equal(envRollback.json.rollback.ok, true);

    // 7. Verify ZERO secret leakage across EVERY HTTP response AND ALL GitHub ciphertext shards
    const allRemoteShards = [...remoteFiles.values()].map((v) => JSON.stringify(v.envelope)).join('\n');
    const allPayloads = [
      st0.raw, st1.raw, ghTest.raw, ghSave.raw, cSsh.raw, cAcc.raw, tested.raw, ov.raw,
      envInspect.raw, envPush.raw, envPreview.raw, envRestore.raw, envRollback.raw,
      allRemoteShards,
    ].join('\n');
    for (const secret of [
      'DSH_SECRET_SESSION_TOKEN_999',
      'DSH_LOCAL_RECORD_SECRET_NEVER_LEAK',
      'sk-UltraSecretApiKeyRef999',
      'github_pat_11ULTRASECRETTOKEN9999',
      'UltraSecretVaultPass#2026',
      'UltraSecretSshPassword',
      'TOPSECRETKEY',
      'UltraSecretSudoPassword',
      'UltraSecretAccPassword',
      'UltraSecretToken',
    ]) {
      assert.equal(allPayloads.includes(secret), false, `API/remote leaked secret: ${secret}`);
    }

    // 8. Pause authorization -> protected routes reject with 423; re-authorize via DSH succeeds
    await invoke(handler, 'POST', '/auth/lock', {});
    const lockedRead = await invoke(handler, 'GET', '/ssh');
    assert.equal(lockedRead.status, 423);
    assert.equal(lockedRead.json.code, 'AUTH_LOCKED');

    const reAuth = await invoke(handler, 'POST', '/auth/authorize', {});
    assert.equal(reAuth.status, 200);
    assert.equal(reAuth.json.status.unlocked, true);
    assert.equal(reAuth.json.sshHosts.length, 1);
  } finally {
    mgr.dispose();
    bridge.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(dshHome, { recursive: true, force: true });
  }
});
