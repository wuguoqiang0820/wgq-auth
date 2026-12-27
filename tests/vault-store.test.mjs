import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { deriveKey } from '../lib/crypto.js';
import { DshAccountBridge } from '../lib/dsh-account.js';
import { resolveAccountSecretsPath, resolveAccountVaultPath, resolveLegacyVaultPath } from '../lib/paths.js';
import { VaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-test-'));
}

function makeMockDshAccount(initial = { signedIn: true, userId: 'u_alice', name: 'Alice', token: 'tok_alice' }) {
  const state = { ...initial };
  const handlers = new Map();
  const accountService = {
    async getState() {
      return { status: state.signedIn ? 'credential-stored' : 'signed-out', links: {}, attempt: null };
    },
    async getPlatformSession() {
      if (!state.signedIn) return null;
      return { origin: 'https://platform.deepseek.com', token: state.token, userId: state.userId };
    },
    async getProfile() {
      if (!state.signedIn) return null;
      return {
        status: 'ready',
        value: { id: state.userId, name: state.name, contact: '138****1111', avatarUrl: null },
      };
    },
  };
  const ctx = {
    get: (k) => (k === 'deepseekAccount' ? accountService : undefined),
    on: (ev, fn) => {
      if (!handlers.has(ev)) handlers.set(ev, new Set());
      handlers.get(ev).add(fn);
      return () => handlers.get(ev).delete(fn);
    },
  };
  const emit = (ev) => {
    for (const fn of handlers.get(ev) || []) fn();
  };
  return { state, accountService, ctx, emit };
}

function makeInMemoryGitHubDeps() {
  const remoteState = {
    isPrivate: true,
    exists: false,
    sha: '',
    envelope: null,
    pushCount: 0,
  };
  return {
    remoteState,
    githubDeps: {
      async inspectGitHubTarget({ repoUrl }) {
        if (!remoteState.isPrivate) {
          return {
            ok: false,
            errorCode: 'AUTH_GITHUB_PUBLIC_REPO_FORBIDDEN',
            error: 'Public repo forbidden',
            repoExists: true,
            isPrivate: false,
            canPush: true,
          };
        }
        return {
          ok: true,
          ready: true,
          tokenValid: true,
          githubLogin: 'alice-gh',
          tokenType: 'fine-grained',
          repoUrl,
          repoExists: true,
          isPrivate: true,
          canPush: true,
          remoteFileExists: remoteState.exists,
          remoteSha: remoteState.sha,
        };
      },
      async createPrivateRepo({ repoUrl }) {
        remoteState.isPrivate = true;
        return { ok: true, githubLogin: 'alice-gh', repoUrl, isPrivate: true, defaultBranch: 'main' };
      },
      async pullEncryptedVault() {
        return {
          exists: remoteState.exists,
          sha: remoteState.sha,
          branch: 'main',
          envelope: remoteState.envelope ? JSON.parse(JSON.stringify(remoteState.envelope)) : null,
        };
      },
      async pushEncryptedVault({ envelope, expectedSha }) {
        if (remoteState.exists && expectedSha !== remoteState.sha) {
          const err = new Error('conflict');
          err.code = 'AUTH_GITHUB_CONFLICT';
          err.statusCode = 409;
          throw err;
        }
        remoteState.exists = true;
        remoteState.sha = `sha-${++remoteState.pushCount}`;
        remoteState.envelope = JSON.parse(JSON.stringify(envelope));
        return { ok: true, sha: remoteState.sha, commitSha: `commit-${remoteState.pushCount}`, branch: 'main' };
      },
    },
  };
}

test('DSH-account vault lifecycle: gate, CRUD, strong encryption, GitHub auto-sync, cross-device pull, account isolation & legacy v1 import', async () => {
  const dataDir = makeTempDir();
  const dataDirDevice2 = makeTempDir();
  let fakeNow = 1_700_000_000_000;
  const dsh = makeMockDshAccount({ signedIn: false, userId: 'u_alice', name: 'Alice', token: 'tok_alice' });
  const gh = makeInMemoryGitHubDeps();

  const bridge = new DshAccountBridge(dsh.ctx, { storeOpts: { dataDir } });
  const mgr = new VaultSessionManager({
    ctx: dsh.ctx,
    dataDir,
    kdfParams: FAST_KDF,
    now: () => fakeNow,
    dshAccountBridge: bridge,
    githubDeps: gh.githubDeps,
  });

  try {
    // 1. Signed out -> fail-closed
    await mgr.refreshDshAccount({ fetchProfile: true });
    assert.equal(mgr.getStatus().state, 'dsh-signed-out');
    assert.equal(mgr.getStatus().unlocked, false);
    await assert.rejects(() => mgr.authorizeWithDshAccount(), (e) => e.code === 'AUTH_DSH_ACCOUNT_REQUIRED');

    // 2. Sign in to DSH account -> automatically enters & authorizes
    dsh.state.signedIn = true;
    await mgr.refreshDshAccount({ fetchProfile: true });
    assert.equal(mgr.getStatus().state, 'unlocked');
    assert.equal(mgr.getStatus().unlocked, true);
    assert.equal(mgr.getStatus().dshAccount.name, 'Alice');

    // 3. Configure Magpie-style GitHub private repo + token + strong encryption passphrase
    await mgr.configureGitHub({
      repoUrl: 'github://alice-gh/my-private-vault',
      token: 'github_pat_11SUPERSECRETTOKEN9999',
      passphrase: 'StrongVaultPass#2026',
      autoSyncOnWrite: true,
    });
    assert.equal(mgr.getGitHubSyncSummary().ready, true);
    assert.equal(mgr.getGitHubSyncSummary().repoUrl, 'github://alice-gh/my-private-vault');

    // 4. Add SSH hosts & generic accounts -> auto-pushes strongly encrypted ciphertext to GitHub private repo
    const { record: ssh1, sync: sync1 } = await mgr.upsertSshHost({
      name: 'Aliyun Prod',
      host: '203.0.113.10',
      port: 2222,
      user: 'ubuntu',
      password: 'SshPassword#1',
      sudoPassword: 'SudoSecret#1',
      tags: ['prod'],
      isDefault: true,
    });
    assert.equal(sync1.attempted, true);
    assert.equal(sync1.ok, true);
    assert.equal(gh.remoteState.exists, true);

    const { record: acc1 } = await mgr.upsertAccount({
      name: 'RustDesk Main',
      service: 'rustdesk',
      endpoint: 'http://203.0.113.10:21114',
      username: 'admin',
      password: 'RdPassword#1',
      isDefault: true,
    });
    assert.ok(acc1.id);

    // Edit SSH without sending password -> preserves existing password
    const { record: ssh1Edited } = await mgr.upsertSshHost({ name: 'Aliyun Prod Renamed', password: '' }, ssh1.id);
    assert.equal(ssh1Edited.password, 'SshPassword#1');

    // Verify ZERO plaintext secrets on local disk AND in GitHub remote envelope
    const accountKey = 'dsh:https://platform.deepseek.com:u_alice';
    const rawVaultDisk = fs.readFileSync(resolveAccountVaultPath(dataDir, accountKey), 'utf8');
    const rawSecretsDisk = fs.readFileSync(resolveAccountSecretsPath(dataDir, accountKey), 'utf8');
    const rawRemote = JSON.stringify(gh.remoteState.envelope);
    for (const secret of [
      '203.0.113.10',
      'SshPassword#1',
      'SudoSecret#1',
      'RdPassword#1',
      'github_pat_11SUPERSECRETTOKEN9999',
      'StrongVaultPass#2026',
    ]) {
      assert.equal(rawVaultDisk.includes(secret), false, `local vault leaked: ${secret}`);
      assert.equal(rawSecretsDisk.includes(secret), false, `local secrets leaked: ${secret}`);
      assert.equal(rawRemote.includes(secret), false, `GitHub remote leaked: ${secret}`);
    }

    // 5. Second device with same DSH account pulls & decrypts from GitHub private repo using same passphrase
    const bridge2 = new DshAccountBridge(dsh.ctx, { storeOpts: { dataDir: dataDirDevice2 } });
    const mgr2 = new VaultSessionManager({
      ctx: dsh.ctx,
      dataDir: dataDirDevice2,
      kdfParams: FAST_KDF,
      dshAccountBridge: bridge2,
      githubDeps: gh.githubDeps,
    });
    try {
      await mgr2.refreshDshAccount({ fetchProfile: true });
      await mgr2.configureGitHub({
        repoUrl: 'github://alice-gh/my-private-vault',
        token: 'github_pat_11SUPERSECRETTOKEN9999',
        passphrase: 'StrongVaultPass#2026',
        skipLocalReencrypt: true,
      });
      await mgr2.syncWithGitHub({ mode: 'pull' });
      const pulledData = mgr2.getVaultDataSnapshot();
      assert.equal(pulledData.sshHosts.length, 1);
      assert.equal(pulledData.sshHosts[0].password, 'SshPassword#1');
      assert.equal(pulledData.accounts.length, 1);
      assert.equal(pulledData.accounts[0].password, 'RdPassword#1');
    } finally {
      mgr2.dispose();
      bridge2.dispose();
    }

    // 6. Rotate encryption passphrase -> re-encrypts & pushes to GitHub
    const rot = await mgr.rotateVaultPassphrase('RotatedStrongPass#999');
    assert.equal(rot.sync.ok, true);

    // 7. Legacy v1 vault import works seamlessly
    const legacySalt = crypto.randomBytes(32);
    const legacyKey = await deriveKey('OldMaster#2025', legacySalt, FAST_KDF);
    const legacyIv = crypto.randomBytes(12);
    const legacyAad = Buffer.from(JSON.stringify({
      version: 1,
      cipher: 'aes-256-gcm',
      kdf: FAST_KDF,
      salt: legacySalt.toString('base64'),
    }), 'utf8');
    const legacyCipher = crypto.createCipheriv('aes-256-gcm', legacyKey, legacyIv);
    legacyCipher.setAAD(legacyAad);
    const legacyPlain = {
      schemaVersion: 1,
      sshHosts: [{ id: 'leg1', name: 'Legacy VPS', host: '198.51.100.77', port: 22, user: 'root', password: 'LegacyPassword', updatedAt: '2026-12-01T00:00:00Z' }],
      accounts: [],
    };
    const legacyCt = Buffer.concat([legacyCipher.update(Buffer.from(JSON.stringify(legacyPlain), 'utf8')), legacyCipher.final()]);
    fs.writeFileSync(resolveLegacyVaultPath(dataDir), JSON.stringify({
      version: 1,
      cipher: 'aes-256-gcm',
      kdf: FAST_KDF,
      salt: legacySalt.toString('base64'),
      iv: legacyIv.toString('base64'),
      tag: legacyCipher.getAuthTag().toString('base64'),
      ciphertext: legacyCt.toString('base64'),
    }));

    const imp = await mgr.importLegacyV1Vault('OldMaster#2025');
    assert.equal(imp.importedSsh, 1);
    assert.equal(mgr.getVaultDataSnapshot().sshHosts.length, 2);

    // 8. Pause authorization & resume with 1 click via DSH account (no master password!)
    mgr.lock('manual');
    assert.equal(mgr.getStatus().state, 'locked');
    await mgr.authorizeWithDshAccount();
    assert.equal(mgr.getStatus().state, 'unlocked');
    assert.equal(mgr.getVaultDataSnapshot().sshHosts.length, 2);

    // 9. Switch to a different DSH account -> completely isolated (cannot see Alice's SSH hosts or GitHub config!)
    dsh.state.userId = 'u_bob';
    dsh.state.name = 'Bob';
    dsh.state.token = 'tok_bob';
    await mgr.refreshDshAccount({ fetchProfile: true });
    assert.equal(mgr.getStatus().dshAccount.name, 'Bob');
    assert.equal(mgr.getVaultDataSnapshot().sshHosts.length, 0);
    assert.equal(mgr.getGitHubSyncSummary().configured, false);

    // 10. Sign out of DSH -> immediately locks & clears memory
    dsh.state.signedIn = false;
    dsh.emit('deepseek-account/signed-out');
    assert.equal(mgr.getStatus().state, 'dsh-signed-out');
    assert.equal(mgr.getStatus().unlocked, false);

    // 11. Idle auto-lock policy when autoLockMinutes > 0
    dsh.state.signedIn = true;
    await mgr.refreshDshAccount({ fetchProfile: true });
    mgr.updatePolicy({ autoLockMinutes: 5 });
    fakeNow += 6 * 60 * 1000;
    assert.equal(mgr.getStatus().state, 'locked');
  } finally {
    mgr.dispose();
    bridge.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(dataDirDevice2, { recursive: true, force: true });
  }
});
