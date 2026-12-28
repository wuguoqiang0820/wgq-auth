import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { deriveKey, encryptVaultPayload } from '../lib/crypto.js';
import {
  resolveAccountSecretsPath,
  resolveAccountVaultPath,
  resolveIdentityCachePath,
  resolveLegacyVaultPath,
} from '../lib/paths.js';
import { VaultSessionManager } from '../lib/session-manager.js';
import {
  LOCAL_WORKSPACE_KEY,
  resolveSealRootKey,
  writeAccountSecretsSealed,
  writeAccountSyncConfig,
  writeAccountVaultEnvelope,
} from '../lib/vault-store.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-test-'));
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

test('Login-free vault lifecycle: direct ready, GitHub private repo config & auto-sync, cross-device pull, passphrase rotation & legacy v1 import', async () => {
  const dataDir = makeTempDir();
  const dataDirDevice2 = makeTempDir();
  let fakeNow = 1_700_000_000_000;
  const gh = makeInMemoryGitHubDeps();

  const mgr = new VaultSessionManager({
    dataDir,
    kdfParams: FAST_KDF,
    now: () => fakeNow,
    githubDeps: gh.githubDeps,
  });

  try {
    // 1. Immediately ready with ZERO login required
    const st = await mgr.ensureReady();
    assert.equal(st.authMode, 'github-direct');
    assert.equal(st.state, 'unlocked');
    assert.equal(st.unlocked, true);

    // 2. Configure Magpie-style GitHub private repo + token + strong encryption passphrase
    await mgr.configureGitHub({
      repoUrl: 'github://alice-gh/my-private-vault',
      token: 'github_pat_11SUPERSECRETTOKEN9999',
      passphrase: 'StrongVaultPass#2026',
      autoSyncOnWrite: true,
    });
    assert.equal(mgr.getGitHubSyncSummary().ready, true);
    assert.equal(mgr.getGitHubSyncSummary().repoUrl, 'github://alice-gh/my-private-vault');

    // 3. Add SSH hosts & generic accounts -> auto-pushes strongly encrypted ciphertext to GitHub private repo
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
    const rawVaultDisk = fs.readFileSync(resolveAccountVaultPath(dataDir, LOCAL_WORKSPACE_KEY), 'utf8');
    const rawSecretsDisk = fs.readFileSync(resolveAccountSecretsPath(dataDir, LOCAL_WORKSPACE_KEY), 'utf8');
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

    // 4. Second device (login-free!) configures same GitHub private repo + passphrase -> pulls & decrypts
    const mgr2 = new VaultSessionManager({
      dataDir: dataDirDevice2,
      kdfParams: FAST_KDF,
      githubDeps: gh.githubDeps,
    });
    try {
      await mgr2.ensureReady();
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
    }

    // 5. Rotate encryption passphrase -> re-encrypts & pushes to GitHub
    const rot = await mgr.rotateVaultPassphrase('RotatedStrongPass#999');
    assert.equal(rot.sync.ok, true);

    // 6. Legacy v1 vault import works seamlessly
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

    // 7. Pause & resume without any login or password
    mgr.lock('manual');
    assert.equal(mgr.getStatus().state, 'locked');
    await mgr.authorize();
    assert.equal(mgr.getStatus().state, 'unlocked');
    assert.equal(mgr.getVaultDataSnapshot().sshHosts.length, 2);

    // 8. Optional idle auto-pause policy when autoLockMinutes > 0
    mgr.updatePolicy({ autoLockMinutes: 5 });
    fakeNow += 6 * 60 * 1000;
    assert.equal(mgr.getStatus().state, 'locked');
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(dataDirDevice2, { recursive: true, force: true });
  }
});

test('Seamless one-time migration preserves existing DSH-account-scoped GitHub config and vault into local-default', async () => {
  const dataDir = makeTempDir();
  try {
    const oldAccountKey = 'dsh:https://platform.deepseek.com:u_old_123';
    const sealRoot = await resolveSealRootKey({}, { dataDir });

    // Seed previous DSH-account-scoped files & identity cache
    fs.writeFileSync(resolveIdentityCachePath(dataDir), JSON.stringify({
      fp1: {
        userId: 'u_old_123',
        origin: 'https://platform.deepseek.com',
        updatedAt: '2026-12-27T10:00:00Z',
      },
    }));
    writeAccountSecretsSealed(oldAccountKey, {
      githubToken: 'github_pat_11MIGRATEDTOKEN9999',
      vaultPassphrase: 'MigratedPass#2026',
      passphraseMode: 'user',
    }, sealRoot, { dataDir });
    writeAccountSyncConfig(oldAccountKey, {
      repoUrl: 'github://dongyeTOP/dsh-auth-vault',
      owner: 'dongyeTOP',
      repo: 'dsh-auth-vault',
      hasToken: true,
      hasPassphrase: true,
      passphraseMode: 'user',
      repoPrivateVerified: true,
    }, { dataDir });

    const salt = crypto.randomBytes(32);
    const key = await deriveKey('MigratedPass#2026', salt, FAST_KDF);
    const env = encryptVaultPayload({
      schemaVersion: 2,
      revision: 3,
      sshHosts: [{ id: 'm1', name: 'Migrated Server', host: '198.51.100.88', port: 22, user: 'root', password: 'MigratedSshPw' }],
      accounts: [],
      deletedIds: { ssh: {}, account: {} },
    }, key, { saltBuf: salt, kdf: FAST_KDF });
    writeAccountVaultEnvelope(oldAccountKey, env, { dataDir });

    const mgr = new VaultSessionManager({ dataDir, kdfParams: FAST_KDF });
    try {
      await mgr.ensureReady();
      assert.equal(mgr.getGitHubSyncSummary().repoUrl, 'github://dongyeTOP/dsh-auth-vault');
      assert.equal(mgr.getGitHubSyncSummary().ready, true);
      const data = mgr.getVaultDataSnapshot();
      assert.equal(data.sshHosts.length, 1);
      assert.equal(data.sshHosts[0].password, 'MigratedSshPw');
    } finally {
      mgr.dispose();
    }
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
