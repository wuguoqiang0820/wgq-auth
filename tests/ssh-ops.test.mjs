import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createAuthApiHandler } from '../lib/api-router.js';
import { createWgqAuthService } from '../lib/service.js';
import { VaultSessionManager } from '../lib/session-manager.js';
import { applySshConfigSync, deriveSshAlias, hasConfigDIncludeDirective, planSshConfigSync } from '../lib/ssh-ops.js';
import { isSafeSshToken, probeSshConnection } from '../lib/ssh-probe.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir(prefix = 'wgq-auth-sshops-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function invokeApi(handler, method, urlPath, body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    const req = Readable.from(payload ? [payload] : []);
    req.method = method;
    req.url = `/auth/api${urlPath}`;
    req.headers = payload
      ? { 'content-type': 'application/json', 'content-length': String(payload.length) }
      : {};
    let statusCode = 200;
    const chunks = [];
    const res = {
      headersSent: false,
      writeHead(code) { statusCode = code; this.headersSent = true; },
      write(chunk) { chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))); },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ statusCode, text, json });
      },
      on() {},
    };
    handler(req, res, { admitted: true }).catch(reject);
  });
}

test('hasConfigDIncludeDirective and deriveSshAlias handle edge cases cleanly', () => {
  assert.equal(hasConfigDIncludeDirective('Include ~/.ssh/config.d/*.conf\nHost *\n'), true);
  assert.equal(hasConfigDIncludeDirective('  include config.d/*.conf\n'), true);
  assert.equal(hasConfigDIncludeDirective('# Include ~/.ssh/config.d/*.conf\nHost foo\n'), false);

  const used = new Set();
  assert.equal(deriveSshAlias({ alias: 'aliyun-jump', name: '阿里云跳板' }, used), 'aliyun-jump');
  assert.equal(deriveSshAlias({ alias: 'aliyun-jump', name: '阿里云跳板2' }, used), 'aliyun-jump-2');
  assert.equal(deriveSshAlias({ name: '中文主机名', host: '10.0.0.8' }, used), '10.0.0.8');
});

test('POST /ssh-keys/generate creates ed25519 keypair, writes 0600 local key, links to SSH host and resolves transparently for plugins', async () => {
  const home = makeTempDir('wgq-auth-gen-');
  const dataDir = path.join(home, '.dsh-auth');
  const mgr = new VaultSessionManager({ dataDir, homeDir: home, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);
  const api = createAuthApiHandler({}, mgr, svc);

  try {
    await mgr.ensureReady();

    // 1. Generate new Ed25519 keypair & write to local ~/.ssh/
    const genRes = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_ops',
      name: '运维专用 Ed25519',
      comment: 'ops@wgq-auth',
      writeToLocal: true,
    });
    assert.equal(genRes.statusCode, 201);
    assert.equal(genRes.json.ok, true);
    assert.equal(genRes.json.item.filename, 'id_ed25519_ops');
    assert.equal(genRes.json.item.keyType, 'ED25519');
    assert.ok(genRes.json.item.publicKey.startsWith('ssh-ed25519 '));
    assert.ok(genRes.json.item.fingerprint.startsWith('SHA256:'));
    assert.equal(genRes.json.localRestore.status, 'restored');
    // Private key MUST NOT leak in HTTP response
    assert.ok(!genRes.text.includes('BEGIN OPENSSH PRIVATE KEY'));

    // Verify 0600 permissions on disk
    const privPath = path.join(home, '.ssh', 'id_ed25519_ops');
    const pubPath = `${privPath}.pub`;
    assert.equal(fs.existsSync(privPath), true);
    assert.equal(fs.existsSync(pubPath), true);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(privPath).mode & 0o777, 0o600);
    }

    const keyId = genRes.json.item.id;

    // 2. Create SSH host referencing sshKeyId + alias + proxyJump + hostKeyAlias
    const hostRes = await invokeApi(api, 'POST', '/ssh', {
      name: '内网测试机',
      alias: 'intranet-box',
      host: '10.126.126.9',
      port: 2222,
      user: 'ops',
      proxyJump: 'aliyun-jump',
      hostKeyAlias: 'intranet-box-hk',
      sshKeyId: keyId,
      tags: ['intranet'],
    });
    assert.equal(hostRes.statusCode, 201);
    assert.equal(hostRes.json.item.alias, 'intranet-box');
    assert.equal(hostRes.json.item.proxyJump, 'aliyun-jump');
    assert.equal(hostRes.json.item.hostKeyAlias, 'intranet-box-hk');
    assert.equal(hostRes.json.item.sshKeyId, keyId);
    assert.equal(hostRes.json.item.linkedKeyFilename, 'id_ed25519_ops');
    assert.equal(hostRes.json.item.hasPrivateKey, true);
    assert.equal(hostRes.json.item.hasInlinePrivateKey, false);
    assert.ok(hostRes.json.item.authMethods.includes('key'));

    // 3. Cross-plugin wgqAuth.resolveSshHost transparently supplies linked key's privateKey
    const resolved = await svc.resolveSshHost(hostRes.json.item.id, {
      consumer: '@wgq/dsh-easytier',
      purpose: 'unit-test',
      origin: 'ui',
    });
    assert.equal(resolved.alias, 'intranet-box');
    assert.equal(resolved.proxyJump, 'aliyun-jump');
    assert.equal(resolved.hostKeyAlias, 'intranet-box-hk');
    assert.equal(resolved.sshKeyId, keyId);
    assert.match(resolved.privateKey, /BEGIN OPENSSH PRIVATE KEY/);
    assert.equal(resolved.keyPath, '~/.ssh/id_ed25519_ops');

    // 4. Deleting linked sshKey clears dangling sshKeyId on the SSH host
    const delRes = await invokeApi(api, 'DELETE', `/ssh-keys/${keyId}`);
    assert.equal(delRes.statusCode, 200);
    const listRes = await invokeApi(api, 'GET', '/ssh');
    const updatedHost = listRes.json.sshHosts.find((h) => h.id === hostRes.json.item.id);
    assert.equal(updatedHost.sshKeyId, '');
    assert.equal(updatedHost.linkedKeyFilename, '');
    assert.equal(updatedHost.hasPrivateKey, false);
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Reverse sync to ~/.ssh/config.d/90-wgq-auth.conf: Dry-Run, backup, Include insertion, empty selection, and symlink refusal', async () => {
  const home = makeTempDir('wgq-auth-sync-');
  const dataDir = path.join(home, '.dsh-auth');
  const mgr = new VaultSessionManager({ dataDir, homeDir: home, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);
  const api = createAuthApiHandler({}, mgr, svc);

  try {
    await mgr.ensureReady();
    // Seed a pre-existing ~/.ssh/config without Include
    const sshDir = path.join(home, '.ssh');
    fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(sshDir, 'config'), 'Host legacy-box\n  HostName 192.0.2.10\n  User admin\n', { mode: 0o600 });

    const gen = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_sync',
      writeToLocal: true,
    });
    const keyId = gen.json.item.id;

    const h1 = await invokeApi(api, 'POST', '/ssh', {
      name: '阿里云跳板',
      alias: 'aliyun-jump',
      host: '120.24.179.52',
      port: 22,
      user: 'root',
      sshKeyId: keyId,
      note: '主跳板',
    });
    const h2 = await invokeApi(api, 'POST', '/ssh', {
      name: 'RedmiBook 隧道',
      alias: 'et-redmibook',
      host: '127.0.0.1',
      port: 22011,
      user: 'wuguoqiang',
      proxyJump: 'aliyun-jump',
      hostKeyAlias: 'et-redmibook',
      keyPath: '~/.ssh/missing_key',
    });

    // Empty selectedIds renders 0 entries instead of unexpectedly syncing all hosts
    const emptyPlan = await invokeApi(api, 'POST', '/ssh/config-sync/preview', { selectedIds: [] });
    assert.equal(emptyPlan.statusCode, 200);
    assert.equal(emptyPlan.json.plan.entries.length, 0);

    // Full Dry-Run preview does NOT mutate disk
    const previewRes = await invokeApi(api, 'POST', '/ssh/config-sync/preview', {});
    assert.equal(previewRes.statusCode, 200);
    const { plan } = previewRes.json;
    assert.equal(plan.entries.length, 2);
    assert.equal(plan.hasInclude, false);
    assert.equal(plan.willUpdateMainConfig, true);
    assert.match(plan.renderedContent, /Host aliyun-jump/);
    assert.match(plan.renderedContent, /IdentityFile ~\/\.ssh\/id_ed25519_sync/);
    assert.match(plan.renderedContent, /IdentitiesOnly yes/);
    assert.match(plan.renderedContent, /GSSAPIAuthentication no/);
    assert.match(plan.renderedContent, /ProxyJump aliyun-jump/);
    assert.match(plan.renderedContent, /HostKeyAlias et-redmibook/);
    assert.ok(plan.warnings.some((w) => w.includes('missing_key')));
    assert.equal(fs.existsSync(plan.targetPath), false);

    // Apply writes 90-wgq-auth.conf (0600), backs up ~/.ssh/config, and prepends Include
    const applyRes = await invokeApi(api, 'POST', '/ssh/config-sync/apply', {
      selectedIds: [h1.json.item.id, h2.json.item.id],
    });
    assert.equal(applyRes.statusCode, 200);
    const applied = applyRes.json.result;
    assert.equal(applied.applied, true);
    assert.equal(applied.updatedMainConfig, true);
    assert.ok(applied.mainConfigBackupPath && fs.existsSync(applied.mainConfigBackupPath));
    assert.equal(fs.existsSync(applied.targetPath), true);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(applied.targetPath).mode & 0o777, 0o600);
    }
    const newMain = fs.readFileSync(path.join(sshDir, 'config'), 'utf8');
    assert.ok(newMain.includes('Include ~/.ssh/config.d/*.conf'));
    assert.ok(newMain.includes('Host legacy-box'));

    // Re-preview now shows hasInclude: true and changed: false
    const preview2 = planSshConfigSync({
      sshHosts: mgr.getVaultDataSnapshot().sshHosts,
      sshKeys: mgr.getVaultDataSnapshot().sshKeys,
      homeDir: home,
    });
    assert.equal(preview2.hasInclude, true);
    assert.equal(preview2.changed, false);

    // Symlink refusal on targetPath
    const decoy = path.join(home, 'decoy.conf');
    fs.writeFileSync(decoy, 'do-not-overwrite\n');
    fs.unlinkSync(applied.targetPath);
    fs.symlinkSync(decoy, applied.targetPath);
    assert.throws(() => applySshConfigSync({
      sshHosts: mgr.getVaultDataSnapshot().sshHosts,
      sshKeys: mgr.getVaultDataSnapshot().sshKeys,
      homeDir: home,
    }), /符号链接/);
    assert.equal(fs.readFileSync(decoy, 'utf8'), 'do-not-overwrite\n');
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Batch probe, pin/clear fingerprint, and push public key (with verify & auto-bind)', async () => {
  const home = makeTempDir('wgq-auth-ops-');
  const dataDir = path.join(home, '.dsh-auth');
  const mgr = new VaultSessionManager({ dataDir, homeDir: home, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);

  const probeCalls = [];
  const pushCalls = [];
  const api = createAuthApiHandler({}, mgr, svc, {
    probeSshConnection: async (hostObj) => {
      probeCalls.push({ host: hostObj.host, hasPrivateKey: Boolean(hostObj.privateKey) });
      if (hostObj.host === '198.51.100.1') {
        return {
          ok: true,
          stage: 'auth',
          latencyMs: 42,
          authMethodUsed: hostObj.privateKey ? 'privateKey' : 'password',
          fingerprint: 'SHA256:MockHostFp111111111111111111111111111111111',
          remoteOs: 'Linux 6.8',
          remoteHostname: 'node-alpha',
        };
      }
      return { ok: false, stage: 'tcp', latencyMs: 120, error: 'Connection refused' };
    },
    authorizePublicKeyOnHost: async (hostObj, pubKey) => {
      pushCalls.push({ host: hostObj.host, pubKey });
      return { ok: true, status: 'installed', authMethodUsed: 'password' };
    },
  });

  try {
    await mgr.ensureReady();
    const gen = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_push',
      writeToLocal: false,
    });
    const keyId = gen.json.item.id;

    const h1 = await invokeApi(api, 'POST', '/ssh', {
      name: 'Node Alpha',
      alias: 'node-alpha',
      host: '198.51.100.1',
      port: 22,
      user: 'root',
      password: 'init-password',
    });
    const h2 = await invokeApi(api, 'POST', '/ssh', {
      name: 'Node Offline',
      alias: 'node-offline',
      host: '198.51.100.2',
      port: 22,
      user: 'root',
      password: 'init-password',
    });

    // 1. Batch probe both hosts
    const batchRes = await invokeApi(api, 'POST', '/ssh/test-batch', { concurrency: 2 });
    assert.equal(batchRes.statusCode, 200);
    assert.equal(batchRes.json.okCount, 1);
    assert.equal(batchRes.json.failCount, 1);
    assert.equal(batchRes.json.results.length, 2);
    assert.equal(batchRes.json.sshHosts.find((x) => x.id === h1.json.item.id).lastTestOk, true);
    assert.equal(batchRes.json.sshHosts.find((x) => x.id === h2.json.item.id).lastTestOk, false);

    // 2. Pin and clear SHA256 fingerprint
    const pinRes = await invokeApi(api, 'POST', `/ssh/${h1.json.item.id}/pin-fingerprint`, {
      fingerprint: 'SHA256:MockHostFp111111111111111111111111111111111',
    });
    assert.equal(pinRes.statusCode, 200);
    assert.equal(pinRes.json.item.knownHostFingerprint, 'SHA256:MockHostFp111111111111111111111111111111111');

    const unpinRes = await invokeApi(api, 'POST', `/ssh/${h1.json.item.id}/pin-fingerprint`, { clear: true });
    assert.equal(unpinRes.statusCode, 200);
    assert.equal(unpinRes.json.item.knownHostFingerprint, '');

    // 3. Push vault key's public key -> auto verify + auto bind sshKeyId
    const pushRes = await invokeApi(api, 'POST', `/ssh/${h1.json.item.id}/push-key`, {
      sshKeyId: keyId,
      verifyAfterPush: true,
      bindKeyAfterPush: true,
    });
    assert.equal(pushRes.statusCode, 200);
    assert.equal(pushRes.json.result.ok, true);
    assert.equal(pushRes.json.result.status, 'installed');
    assert.equal(pushRes.json.result.verifiedPublicKeyLogin, true);
    assert.equal(pushRes.json.result.boundSshKeyId, keyId);
    assert.equal(pushRes.json.item.sshKeyId, keyId);
    assert.equal(pushCalls.length, 1);
    assert.ok(pushCalls[0].pubKey.startsWith('ssh-ed25519 '));

    // 4. Reject invalid multiline custom public key
    const badPush = await invokeApi(api, 'POST', `/ssh/${h1.json.item.id}/push-key`, {
      publicKey: 'ssh-ed25519 AAAA\nrm -rf /',
    });
    assert.equal(badPush.statusCode, 400);
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('POST /ssh/bootstrap-local restores keys at 0600 and generates ~/.ssh/config.d/90-wgq-auth.conf on a fresh machine', async () => {
  const home = makeTempDir('wgq-auth-boot-');
  const dataDir = path.join(home, '.dsh-auth');
  const mgr = new VaultSessionManager({ dataDir, homeDir: home, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);
  const api = createAuthApiHandler({}, mgr, svc);

  try {
    await mgr.ensureReady();

    // Generate two keys WITHOUT writing locally (simulating a freshly synced new laptop)
    const k1 = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_main',
      writeToLocal: false,
    });
    const k2 = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_secondary',
      writeToLocal: false,
    });

    await invokeApi(api, 'POST', '/ssh', {
      name: 'Cloud Jump',
      alias: 'cloud-jump',
      host: '203.0.113.99',
      port: 22,
      user: 'root',
      sshKeyId: k1.json.item.id,
    });

    // Execute one-click new-machine SSH bootstrap
    const bootRes = await invokeApi(api, 'POST', '/ssh/bootstrap-local', {
      restoreKeys: true,
      keyRestoreMode: 'safe',
      syncConfig: true,
    });
    assert.equal(bootRes.statusCode, 200);
    const { keyResults, configSync } = bootRes.json.result;
    assert.equal(keyResults.length, 2);
    assert.equal(keyResults.every((r) => r.ok && r.status === 'restored'), true);
    assert.equal(configSync.entries.length, 1);
    assert.equal(configSync.entries[0].keyExistsOnDisk, true);
    assert.equal(configSync.updatedMainConfig, true);

    const k1Path = path.join(home, '.ssh', 'id_ed25519_main');
    const k2Path = path.join(home, '.ssh', 'id_ed25519_secondary');
    const confPath = path.join(home, '.ssh', 'config.d', '90-wgq-auth.conf');
    assert.equal(fs.existsSync(k1Path), true);
    assert.equal(fs.existsSync(k2Path), true);
    assert.equal(fs.existsSync(confPath), true);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(k1Path).mode & 0o777, 0o600);
      assert.equal(fs.statSync(confPath).mode & 0o777, 0o600);
    }

    // Mutate k2 on disk to verify safe mode skips conflict while backup-overwrite backs up and restores
    fs.writeFileSync(k2Path, '-----BEGIN OPENSSH PRIVATE KEY-----\ndifferent\n-----END OPENSSH PRIVATE KEY-----\n', { mode: 0o600 });
    const safeAgain = await invokeApi(api, 'POST', '/ssh/bootstrap-local', {
      restoreKeys: true,
      restoreKeyIds: [k2.json.item.id],
      keyRestoreMode: 'safe',
      syncConfig: false,
    });
    assert.equal(safeAgain.statusCode, 200);
    assert.equal(safeAgain.json.result.keyResults[0].ok, false);
    assert.equal(safeAgain.json.result.keyResults[0].status, 'conflict');

    const overwriteAgain = await invokeApi(api, 'POST', '/ssh/bootstrap-local', {
      restoreKeys: true,
      restoreKeyIds: [k2.json.item.id],
      keyRestoreMode: 'backup-overwrite',
      syncConfig: false,
    });
    assert.equal(overwriteAgain.statusCode, 200);
    assert.equal(overwriteAgain.json.result.keyResults[0].ok, true);
    assert.ok(overwriteAgain.json.result.keyResults[0].backupPath);
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Review regressions: option-injection rejection, sshKeyId precedence, failed-verify no-bind, proxyJump dedup, failed-probe no-pin, shadow warnings, and authorized_keys trailing newline guard', async () => {
  const home = makeTempDir('wgq-auth-rev-');
  const dataDir = path.join(home, '.dsh-auth');
  const mgr = new VaultSessionManager({ dataDir, homeDir: home, kdfParams: FAST_KDF });
  const svc = createWgqAuthService(mgr);

  const api = createAuthApiHandler({}, mgr, svc, {
    probeSshConnection: async (hostObj) => {
      // Simulate failed auth with a returned host fingerprint
      if (hostObj.host === '198.51.100.77') {
        return {
          ok: false,
          stage: 'auth',
          latencyMs: 30,
          fingerprint: 'SHA256:UntrustedFingerprintShouldNotPin1234567890',
          error: 'Permission denied',
        };
      }
      return { ok: false, stage: 'auth', latencyMs: 10, error: 'verify failed' };
    },
    authorizePublicKeyOnHost: async () => ({ ok: true, status: 'installed', authMethodUsed: 'password' }),
  });

  try {
    await mgr.ensureReady();

    // 1. P1-1: Reject leading '-' and whitespace in host/user (SSH option injection guard)
    assert.equal(isSafeSshToken('-oProxyCommand=id'), false);
    assert.equal(isSafeSshToken('root user'), false);
    assert.equal(isSafeSshToken('120.24.179.52'), true);

    const badHost = await invokeApi(api, 'POST', '/ssh', {
      name: 'bad',
      host: '-oProxyCommand=id',
      user: 'root',
    });
    assert.equal(badHost.statusCode, 400);

    const badUser = await invokeApi(api, 'POST', '/ssh', {
      name: 'bad2',
      host: '198.51.100.1',
      user: '-oProxyCommand=id',
    });
    assert.equal(badUser.statusCode, 400);

    const badProbe = await probeSshConnection({ host: '-oProxyCommand=id', user: 'root', port: 22 });
    assert.equal(badProbe.ok, false);
    assert.equal(badProbe.stage, 'input');

    // 2. P1-2: Linked sshKeyId takes precedence over legacy inline privateKey / keyPath
    const genNew = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_new',
      writeToLocal: true,
    });
    const newKeyId = genNew.json.item.id;
    const oldPem = '-----BEGIN OPENSSH PRIVATE KEY-----\nOLD-INLINE-KEY\n-----END OPENSSH PRIVATE KEY-----\n';

    const hLinked = await invokeApi(api, 'POST', '/ssh', {
      name: 'Legacy Host',
      alias: 'legacy-host',
      host: '198.51.100.77',
      port: 22,
      user: 'root',
      keyPath: '~/.ssh/id_old',
      privateKey: oldPem,
      sshKeyId: newKeyId,
    });
    assert.equal(hLinked.statusCode, 201);
    const resolved = await svc.resolveSshHost(hLinked.json.item.id, {
      consumer: '@wgq/dsh-easytier',
      purpose: 'precedence-test',
      origin: 'ui',
    });
    assert.equal(resolved.keyPath, '~/.ssh/id_ed25519_new');
    assert.ok(!resolved.privateKey.includes('OLD-INLINE-KEY'));

    // 3. P2-5: Failed probe must NOT silently pin knownHostFingerprint
    const batchFail = await invokeApi(api, 'POST', '/ssh/test-batch', { ids: [hLinked.json.item.id] });
    assert.equal(batchFail.statusCode, 200);
    const afterFail = batchFail.json.sshHosts.find((x) => x.id === hLinked.json.item.id);
    assert.equal(afterFail.lastTestOk, false);
    assert.equal(afterFail.knownHostFingerprint, '');

    // 4. P1-2b: push-key MUST NOT auto-bind sshKeyId when post-push verify fails
    const genOther = await invokeApi(api, 'POST', '/ssh-keys/generate', {
      type: 'ed25519',
      filename: 'id_ed25519_other',
      writeToLocal: false,
    });
    const hPwd = await invokeApi(api, 'POST', '/ssh', {
      name: 'Pwd Only',
      alias: 'pwd-only',
      host: '198.51.100.88',
      port: 22,
      user: 'root',
      password: 'secret',
    });
    const pushFailVerify = await invokeApi(api, 'POST', `/ssh/${hPwd.json.item.id}/push-key`, {
      sshKeyId: genOther.json.item.id,
      verifyAfterPush: true,
      bindKeyAfterPush: true,
    });
    assert.equal(pushFailVerify.statusCode, 200);
    assert.equal(pushFailVerify.json.result.verifiedPublicKeyLogin, false);
    assert.equal(pushFailVerify.json.result.boundSshKeyId, '');
    assert.equal(pushFailVerify.json.item.sshKeyId, '');

    // 5. P2-4: Dedup distinguishes different proxyJump AND different sshKeyId
    const j1 = await invokeApi(api, 'POST', '/ssh', {
      name: 'lan-a',
      host: '192.168.1.10',
      port: 22,
      user: 'root',
      proxyJump: 'bastion-a',
    });
    const j2 = await invokeApi(api, 'POST', '/ssh', {
      name: 'lan-b',
      host: '192.168.1.10',
      port: 22,
      user: 'root',
      proxyJump: 'bastion-b',
    });
    assert.equal(j1.statusCode, 201);
    assert.equal(j2.statusCode, 201);

    const kId1 = await invokeApi(api, 'POST', '/ssh', {
      name: 'gh-key-a',
      host: 'github.com',
      port: 22,
      user: 'git',
      sshKeyId: newKeyId,
    });
    const kId2 = await invokeApi(api, 'POST', '/ssh', {
      name: 'gh-key-b',
      host: 'github.com',
      port: 22,
      user: 'git',
      sshKeyId: genOther.json.item.id,
    });
    assert.equal(kId1.statusCode, 201);
    assert.equal(kId2.statusCode, 201);

    // 6. P2-7: Shadow warning when an earlier ~/.ssh/config.d/*.conf already defines the same alias
    const confD = path.join(home, '.ssh', 'config.d');
    fs.mkdirSync(confD, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(home, '.ssh', 'config'), 'Include ~/.ssh/config.d/*.conf\n', { mode: 0o600 });
    fs.writeFileSync(path.join(confD, '10-manual.conf'), 'Host legacy-host\n  HostName 10.0.0.1\n  User root\n', { mode: 0o600 });

    const planRes = await invokeApi(api, 'POST', '/ssh/config-sync/preview', { selectedIds: [hLinked.json.item.id] });
    assert.equal(planRes.statusCode, 200);
    assert.equal(planRes.json.plan.shadowedAliases.length, 1);
    assert.equal(planRes.json.plan.shadowedAliases[0].source, '~/.ssh/config.d/10-manual.conf');
    assert.ok(planRes.json.plan.warnings.some((w) => w.includes('10-manual.conf') && w.includes('legacy-host')));

    // 7. P2-3: Verify POSIX authorized_keys snippet handles existing file missing trailing newline
    if (process.platform !== 'win32') {
      const fakeHome = makeTempDir('wgq-auth-ak-');
      try {
        const akDir = path.join(fakeHome, '.ssh');
        const akFile = path.join(akDir, 'authorized_keys');
        fs.mkdirSync(akDir, { recursive: true, mode: 0o700 });
        const existingKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingKeyWithoutTrailingNewline111111 old@host';
        const newKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewKeyAppendedSafely222222222222222222222 new@host';
        fs.writeFileSync(akFile, existingKey, { mode: 0o600 }); // NO trailing newline!

        const snippet = 'umask 077 && mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && ak="$HOME/.ssh/authorized_keys" && touch "$ak" && chmod 600 "$ak" && key="$(cat)" && [ -n "$key" ] && if grep -qxF -- "$key" "$ak"; then echo WGQ_KEY_ALREADY_PRESENT; else { [ ! -s "$ak" ] || [ -z "$(tail -c 1 "$ak")" ] || printf "\\n" >> "$ak"; } && printf "%s\\n" "$key" >> "$ak" && echo WGQ_KEY_INSTALLED; fi';
        const out1 = execFileSync('sh', ['-c', snippet], {
          env: { ...process.env, HOME: fakeHome },
          input: `${newKey}\n`,
          encoding: 'utf8',
        });
        assert.match(out1, /WGQ_KEY_INSTALLED/);
        const lines = fs.readFileSync(akFile, 'utf8').trimEnd().split('\n');
        assert.deepEqual(lines, [existingKey, newKey]);

        // Re-running with same key is idempotent
        const out2 = execFileSync('sh', ['-c', snippet], {
          env: { ...process.env, HOME: fakeHome },
          input: `${newKey}\n`,
          encoding: 'utf8',
        });
        assert.match(out2, /WGQ_KEY_ALREADY_PRESENT/);
      } finally {
        fs.rmSync(fakeHome, { recursive: true, force: true });
      }
    }

    // 8. Round-trip dedup: renamed sshKeyId-bound host synced to 90-wgq-auth.conf MUST be recognized as alreadyImported
    const hRoundTrip = await invokeApi(api, 'POST', '/ssh', {
      name: '阿里云重命名主机',
      alias: 'rt-cloud',
      host: '198.51.100.98',
      port: 22,
      user: 'ops',
      sshKeyId: newKeyId,
    });
    assert.equal(hRoundTrip.statusCode, 201);
    const syncApply = await invokeApi(api, 'POST', '/ssh/config-sync/apply', { selectedIds: [hRoundTrip.json.item.id] });
    assert.equal(syncApply.statusCode, 200);
    const importPreview = await invokeApi(api, 'GET', '/ssh/import-config');
    assert.equal(importPreview.statusCode, 200);
    const syncedCand = importPreview.json.candidates.find((c) => c.host === '198.51.100.98');
    assert.ok(syncedCand, 'Synced host should be discovered via Include config.d/*.conf');
    assert.equal(syncedCand.alreadyImported, true);
    assert.equal(syncedCand.existingId, hRoundTrip.json.item.id);

    // Even a different-alias host with NO alias match but same resolved sshKeyId -> keyPath must be deduped
    const hCustomName = await invokeApi(api, 'POST', '/ssh', {
      name: '中文重命名主机',
      host: '198.51.100.99',
      port: 22,
      user: 'ops',
      sshKeyId: newKeyId,
    });
    assert.equal(hCustomName.statusCode, 201);
    const dupByKeyPath = await invokeApi(api, 'POST', '/ssh', {
      name: 'different-alias-name',
      host: '198.51.100.99',
      port: 22,
      user: 'ops',
      keyPath: '~/.ssh/id_ed25519_new',
    });
    assert.equal(dupByKeyPath.statusCode, 409);
    assert.equal(dupByKeyPath.json.code, 'AUTH_SSH_DUPLICATE');

    // 9. Exotic OpenSSH config aliases (e.g. leading '_') and `ProxyJump none` import cleanly without 400
    fs.writeFileSync(
      path.join(confD, '30-exotic.conf'),
      [
        'Host _legacy_internal',
        '  HostName 198.51.100.120',
        '  User ops',
        '  ProxyJump none',
      ].join('\n'),
      { mode: 0o600 },
    );
    const exoticDisc = await invokeApi(api, 'GET', '/ssh/import-config');
    const exoticCand = exoticDisc.json.candidates.find((c) => c.name === '_legacy_internal');
    assert.ok(exoticCand);
    assert.equal(exoticCand.proxyJump, '');
    const exoticImp = await invokeApi(api, 'POST', '/ssh/import-config', { items: [exoticCand] });
    assert.equal(exoticImp.statusCode, 200);
    assert.equal(exoticImp.json.imported.length, 1);
    assert.equal(exoticImp.json.imported[0].name, '_legacy_internal');
    assert.equal(exoticImp.json.imported[0].alias, '');

    // 10. Conditional Include under a specific Host block MUST NOT be treated as unconditional global Include
    assert.equal(
      hasConfigDIncludeDirective('Host only-one\n  HostName 1.2.3.4\n  Include ~/.ssh/config.d/*.conf\n'),
      false,
    );
    assert.equal(
      hasConfigDIncludeDirective('Host *\n  Include ~/.ssh/config.d/*.conf\n'),
      true,
    );

    // 11. IdentityFile containing double quotes is safely skipped with warning in planSshConfigSync
    const quotedPlan = planSshConfigSync({
      sshHosts: [{ id: 'q1', name: 'bad-quote', alias: 'bad-quote', host: '198.51.100.5', port: 22, user: 'root', keyPath: '/tmp/bad"key' }],
      sshKeys: [],
      homeDir: home,
    });
    assert.ok(!quotedPlan.renderedContent.includes('IdentityFile'));
    assert.ok(quotedPlan.warnings.some((w) => w.includes('引号')));

    // 12. Symlinked ~/.ssh/config.d directory MUST be refused by applySshConfigSync
    const symHome = makeTempDir('wgq-auth-symdir-');
    const outsideTarget = makeTempDir('wgq-auth-outside-');
    try {
      fs.mkdirSync(path.join(symHome, '.ssh'), { recursive: true, mode: 0o700 });
      fs.symlinkSync(outsideTarget, path.join(symHome, '.ssh', 'config.d'));
      const warnPlan = planSshConfigSync({
        sshHosts: [{ id: 's1', name: 's1', alias: 's1', host: '198.51.100.6', port: 22, user: 'root' }],
        sshKeys: [],
        homeDir: symHome,
      });
      assert.ok(warnPlan.warnings.some((w) => w.includes('符号链接')));
      assert.throws(() => applySshConfigSync({
        sshHosts: [{ id: 's1', name: 's1', alias: 's1', host: '198.51.100.6', port: 22, user: 'root' }],
        sshKeys: [],
        homeDir: symHome,
      }), /符号链接/);
      assert.equal(fs.existsSync(path.join(outsideTarget, '90-wgq-auth.conf')), false);
    } finally {
      fs.rmSync(symHome, { recursive: true, force: true });
      fs.rmSync(outsideTarget, { recursive: true, force: true });
    }
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
  }
});
