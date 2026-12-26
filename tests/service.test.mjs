import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { apply } from '../index.js';
import { readAuditEntries } from '../lib/audit-log.js';
import { createWgqAuthService } from '../lib/service.js';
import { VaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-svc-'));
}

test('WgqAuthService enforces lock state, origin policy, consumer whitelist, and audit logging', async () => {
  const dataDir = makeTempDir();
  const mgr = new VaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const service = createWgqAuthService(mgr, {
    probeSshConnection: async (resolved) => ({
      ok: true,
      stage: 'auth',
      latencyMs: 42,
      banner: 'SSH-2.0-OpenSSH_9.6',
      fingerprint: 'SHA256:TESTFP',
      remoteOs: 'Linux 6.8 x86_64',
      remoteHostname: resolved.host,
      authMethodUsed: 'password',
      error: '',
    }),
  });

  try {
    // Uninitialized
    assert.equal(service.getStatus().state, 'uninitialized');
    assert.deepEqual(service.listSshHosts(), []);
    await assert.rejects(
      () => service.resolveSshHost('abc', { consumer: '@wgq/dsh-rustdesk', purpose: 'ssh.deploy' }),
      (err) => err.code === 'AUTH_UNINITIALIZED',
    );

    await mgr.initVault('VaultPass#123');
    const ssh = mgr.upsertSshHost({
      name: 'Cloud A',
      host: '198.51.100.5',
      port: 22,
      user: 'root',
      password: 'SecretSshPassword',
      allowedConsumers: ['@wgq/dsh-rustdesk'],
    });
    const acc = mgr.upsertAccount({
      name: 'Generic Login',
      service: 'generic',
      endpoint: 'http://198.51.100.5:21114',
      username: 'admin',
      password: 'SecretAccPassword',
    });

    // Allowed UI consumer succeeds
    const resolvedSsh = await service.resolveSshHost(ssh.id, {
      consumer: '@wgq/dsh-rustdesk',
      purpose: 'ssh.deploy',
      origin: 'ui',
    });
    assert.equal(resolvedSsh.password, 'SecretSshPassword');

    // Disallowed consumer rejected
    await assert.rejects(
      () => service.resolveSshHost(ssh.id, { consumer: 'other-plugin', purpose: 'ssh.deploy', origin: 'ui' }),
      (err) => err.code === 'AUTH_FORBIDDEN_CONSUMER',
    );

    // Agent origin denied by default
    await assert.rejects(
      () => service.resolveAccount(acc.id, { consumer: '@wgq/dsh-rustdesk', purpose: 'login', origin: 'agent' }),
      (err) => err.code === 'AUTH_FORBIDDEN_ORIGIN',
    );

    // Explicitly enabling allowAgentResolve allows agent resolution
    mgr.updatePolicy({ allowAgentResolve: true });
    const resolvedAcc = await service.resolveAccount(acc.id, {
      consumer: '@wgq/dsh-rustdesk',
      purpose: 'login',
      origin: 'agent',
    });
    assert.equal(resolvedAcc.password, 'SecretAccPassword');

    // Test SSH records lastTestOk & fingerprint
    const probe = await service.testSshHost(ssh.id, { consumer: '@wgq/dsh-rustdesk', origin: 'ui' });
    assert.equal(probe.ok, true);
    const listed = service.listSshHosts({ consumer: '@wgq/dsh-rustdesk' });
    assert.equal(listed[0].lastTestOk, true);
    assert.equal(listed[0].knownHostFingerprint, 'SHA256:TESTFP');

    // Locking blocks resolve and returns empty lists
    mgr.lock('manual');
    assert.deepEqual(service.listSshHosts(), []);
    await assert.rejects(
      () => service.resolveSshHost(ssh.id, { consumer: '@wgq/dsh-rustdesk', origin: 'ui' }),
      (err) => err.code === 'AUTH_LOCKED',
    );

    // Audit log recorded allowed & denied actions without any secret string
    const audit = readAuditEntries(50, { dataDir });
    assert.ok(audit.length >= 5);
    const auditJson = JSON.stringify(audit);
    assert.equal(auditJson.includes('SecretSshPassword'), false);
    assert.equal(auditJson.includes('SecretAccPassword'), false);
    assert.ok(audit.some((e) => e.errorCode === 'AUTH_FORBIDDEN_CONSUMER'));
    assert.ok(audit.some((e) => e.errorCode === 'AUTH_FORBIDDEN_ORIGIN'));
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('Cordis plugin apply(ctx) provides wgqAuth lazily and disposes cleanly', () => {
  const dataDir = makeTempDir();
  const provided = new Map();
  const cleanups = [];
  const routes = [];

  const mockWebServer = {
    register(entry) {
      routes.push(entry);
      return () => {};
    },
  };

  const mockCtx = {
    provide(name, value) {
      provided.set(name, value);
      return () => provided.delete(name);
    },
    get(name) {
      if (name === 'webServer') return mockWebServer;
      return provided.get(name);
    },
    inject(deps, cb) {
      if (deps.includes('webServer')) cb(mockCtx);
    },
    effect(fn) {
      const cleanup = fn();
      if (typeof cleanup === 'function') cleanups.push(cleanup);
    },
    emit() {},
  };

  try {
    apply(mockCtx, { dataDir });
    const svc = mockCtx.get('wgqAuth');
    assert.ok(svc);
    assert.equal(svc.version, 1);
    assert.equal(svc.getStatus().state, 'uninitialized');
    assert.equal(routes.length, 1);
    assert.equal(routes[0].path, '/auth/api');
    assert.equal(routes[0].auth, 'required');

    for (const c of cleanups) c();
    assert.equal(mockCtx.get('wgqAuth'), undefined);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
