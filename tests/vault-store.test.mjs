import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveVaultPath } from '../lib/paths.js';
import { VaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-test-'));
}

test('Vault lifecycle: init, encrypted persistence, secret-preserving edits, password rotation, TTL lock & backoff', async () => {
  const dataDir = makeTempDir();
  let fakeNow = 1_700_000_000_000;
  const events = [];

  const mgr = new VaultSessionManager({
    dataDir,
    kdfParams: FAST_KDF,
    now: () => fakeNow,
    onStateChange: (s) => events.push(['state', s.state]),
    onInventoryChange: (d) => events.push(['inv', d.kind]),
  });

  try {
    assert.equal(mgr.getStatus().state, 'uninitialized');
    assert.equal(mgr.getStatus().unlocked, false);

    // Init vault
    const initSt = await mgr.initVault('MasterPass#2026');
    assert.equal(initSt.state, 'unlocked');
    assert.equal(initSt.unlocked, true);

    // Add multiple SSH hosts & verify default exclusivity
    const ssh1 = mgr.upsertSshHost({
      name: 'Aliyun Prod',
      host: '203.0.113.10',
      port: 2222,
      user: 'ubuntu',
      password: 'SshPassword#1',
      sudoPassword: 'SudoSecret#1',
      tags: ['prod', 'aliyun'],
      isDefault: true,
    });
    const ssh2 = mgr.upsertSshHost({
      name: 'Tencent HK',
      host: '203.0.113.20',
      port: 22,
      user: 'root',
      privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----',
      isDefault: true,
    });

    const snapAfterAdd = mgr.getVaultDataSnapshot();
    assert.equal(snapAfterAdd.sshHosts.find((x) => x.id === ssh1.id).isDefault, false);
    assert.equal(snapAfterAdd.sshHosts.find((x) => x.id === ssh2.id).isDefault, true);

    // Edit SSH host without sending password -> must preserve existing password
    const ssh1Edited = mgr.upsertSshHost({ name: 'Aliyun Prod Renamed', password: '' }, ssh1.id);
    assert.equal(ssh1Edited.name, 'Aliyun Prod Renamed');
    assert.equal(ssh1Edited.password, 'SshPassword#1');
    assert.equal(ssh1Edited.sudoPassword, 'SudoSecret#1');

    // Clear password explicitly
    const ssh1Cleared = mgr.upsertSshHost({ clearPassword: true }, ssh1.id);
    assert.equal(ssh1Cleared.password, '');
    assert.equal(ssh1Cleared.sudoPassword, 'SudoSecret#1');

    // Add multiple accounts (default exclusivity scoped per service)
    const acc1 = mgr.upsertAccount({
      name: 'RustDesk Main',
      service: 'rustdesk',
      endpoint: 'http://203.0.113.10:21114',
      username: 'admin',
      password: 'RdPassword#1',
      isDefault: true,
    });
    const acc2 = mgr.upsertAccount({
      name: 'Generic Shared',
      service: 'generic',
      endpoint: 'http://203.0.113.20:21114',
      username: 'ops',
      password: 'GenPassword#2',
      isDefault: true,
    });
    assert.equal(mgr.getVaultDataSnapshot().accounts.find((x) => x.id === acc1.id).isDefault, true);
    assert.equal(mgr.getVaultDataSnapshot().accounts.find((x) => x.id === acc2.id).isDefault, true);

    // Verify encrypted file on disk contains ZERO plaintext secrets or server IPs
    const rawOnDisk = fs.readFileSync(resolveVaultPath(dataDir), 'utf8');
    for (const secret of ['203.0.113.10', '203.0.113.20', 'SudoSecret#1', 'SECRET_KEY_BODY', 'RdPassword#1', 'GenPassword#2']) {
      assert.equal(rawOnDisk.includes(secret), false, `disk file leaked: ${secret}`);
    }

    // Rotate master password
    await mgr.changeMasterPassword('MasterPass#2026', 'NewMasterPass#999');
    mgr.lock('manual');
    assert.equal(mgr.getStatus().state, 'locked');

    // Old password fails + 5 failures trigger backoff
    for (let i = 0; i < 5; i += 1) {
      await assert.rejects(() => mgr.unlock('MasterPass#2026'), (err) => err.code === 'AUTH_INVALID_PASSWORD');
    }
    await assert.rejects(() => mgr.unlock('NewMasterPass#999'), (err) => err.code === 'AUTH_RATE_LIMITED');

    // Advance past 30s backoff -> unlock with new master password succeeds
    fakeNow += 31_000;
    const unlockedSt = await mgr.unlock('NewMasterPass#999');
    assert.equal(unlockedSt.unlocked, true);
    assert.equal(unlockedSt.counts.ssh, 2);
    assert.equal(unlockedSt.counts.account, 2);

    // Advance past default 30 min TTL -> auto-locked
    fakeNow += 31 * 60 * 1000;
    assert.equal(mgr.getStatus().state, 'locked');
    assert.equal(mgr.getStatus().unlocked, false);
    assert.ok(events.some(([t, v]) => t === 'state' && v === 'unlocked'));
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
