import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { API_PREFIX, createAuthApiHandler } from '../lib/api-router.js';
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

test('API router CRUD lifecycle never leaks plaintext secrets in any response', async () => {
  const dataDir = makeTempDir();
  const mgr = new VaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr, {
    probeSshConnection: async () => ({ ok: true, stage: 'auth', latencyMs: 18, fingerprint: 'SHA256:ABC', remoteOs: 'Linux' }),
  });
  const handler = createAuthApiHandler({}, mgr, svc);

  try {
    // 1. Uninitialized
    const st0 = await invoke(handler, 'GET', '/status');
    assert.equal(st0.status, 200);
    assert.equal(st0.json.status.state, 'uninitialized');

    // 2. Init
    const init = await invoke(handler, 'POST', '/vault/init', { masterPassword: 'MasterKey#2026' });
    assert.equal(init.status, 200);
    assert.equal(init.json.status.unlocked, true);

    // 3. Create SSH host & Account with secrets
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

    // 4. Test SSH endpoint
    const tested = await invoke(handler, 'POST', `/ssh/${sshId}/test`, {});
    assert.equal(tested.status, 200);
    assert.equal(tested.json.result.ok, true);
    assert.equal(tested.json.item.lastTestOk, true);

    // 5. Overview must never contain any secret string
    const ov = await invoke(handler, 'GET', '/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.sshHosts.length, 1);
    assert.equal(ov.json.accounts.length, 1);

    const allResponses = [cSsh.raw, cAcc.raw, tested.raw, ov.raw].join('\n');
    for (const secret of [
      'MasterKey#2026',
      'UltraSecretSshPassword',
      'TOPSECRETKEY',
      'UltraSecretSudoPassword',
      'UltraSecretAccPassword',
      'UltraSecretToken',
    ]) {
      assert.equal(allResponses.includes(secret), false, `API leaked secret: ${secret}`);
    }

    // 6. Lock & verify protected routes reject with 423
    await invoke(handler, 'POST', '/vault/lock', {});
    const lockedRead = await invoke(handler, 'GET', '/ssh');
    assert.equal(lockedRead.status, 423);
    assert.equal(lockedRead.json.code, 'AUTH_LOCKED');

    // 7. Unlock restores access
    const unlocked = await invoke(handler, 'POST', '/vault/unlock', { masterPassword: 'MasterKey#2026' });
    assert.equal(unlocked.status, 200);
    assert.equal(unlocked.json.sshHosts.length, 1);
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
