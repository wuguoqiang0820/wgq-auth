import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createAuthError } from '../lib/crypto.js';
import { createWgqAuthService } from '../lib/service.js';
import { VaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-shard-'));
}

function makeMockGitHubDeps(remoteFiles) {
  let seq = 0;
  return {
    async inspectGitHubTarget({ repoUrl, filePath = 'vault.enc.json' }) {
      const entry = remoteFiles.get(filePath);
      return {
        ok: true,
        ready: true,
        tokenValid: true,
        githubLogin: 'shard-owner',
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
    async pullEncryptedVault({ filePath = 'vault.enc.json' }) {
      const entry = remoteFiles.get(filePath);
      if (!entry) return { exists: false, sha: '', branch: 'main', envelope: null };
      return { exists: true, sha: entry.sha, branch: 'main', envelope: structuredClone(entry.envelope) };
    },
    async pushEncryptedVault({ filePath = 'vault.enc.json', envelope, expectedSha = '' }) {
      const existing = remoteFiles.get(filePath);
      if (existing && expectedSha !== existing.sha) {
        throw createAuthError('AUTH_GITHUB_CONFLICT', 'SHA 冲突', 409);
      }
      seq += 1;
      const sha = `sha-${seq}`;
      remoteFiles.set(filePath, { sha, envelope: structuredClone(envelope) });
      return { ok: true, sha, commitSha: `commit-${seq}`, branch: 'main' };
    },
  };
}

test('wgqAuth plugin shard channel encrypts/decrypts sibling shards, isolates namespaces, and enforces policies', async () => {
  const dataDir = makeTempDir();
  const remoteFiles = new Map();
  const mgr = new VaultSessionManager({
    dataDir,
    kdfParams: FAST_KDF,
    githubDeps: makeMockGitHubDeps(remoteFiles),
  });
  const svc = createWgqAuthService(mgr);

  try {
    await mgr.ensureReady();
    assert.equal(svc.getShardChannelStatus().ready, false);

    await mgr.configureGitHub({
      repoUrl: 'github://alice/dsh-vault',
      token: 'github_pat_TestToken1234567890',
      passphrase: 'VaultStrongPass#2026',
      filePath: 'dsh/vault.enc.json',
      branch: 'main',
    });

    const ch = svc.getShardChannelStatus();
    assert.equal(ch.ready, true);
    assert.equal(ch.repoUrl, 'github://alice/dsh-vault');

    // Empty remote shard returns exists:false
    const initial = await svc.pullPluginShard('2fa', { consumer: '@wgq/dsh-2fa' });
    assert.equal(initial.exists, false);
    assert.equal(initial.filePath, 'dsh/dsh-2fa.enc.json');

    // Push encrypted shard
    const secretPayload = { format: 'wgq-dsh-2fa-cloud-shard', entries: [{ secret: 'SUPERSECRETBASE32KEY' }] };
    const pushed = await svc.pushPluginShard('2fa', secretPayload, { revision: 1 }, { consumer: '@wgq/dsh-2fa' });
    assert.equal(pushed.ok, true);
    assert.equal(pushed.filePath, 'dsh/dsh-2fa.enc.json');

    // Stored envelope in GitHub must be AES-256-GCM ciphertext with zero plaintext
    const stored = remoteFiles.get('dsh/dsh-2fa.enc.json');
    assert.ok(stored);
    assert.equal(stored.envelope.cipher, 'aes-256-gcm');
    assert.equal(stored.envelope.aadMeta.accountTag, 'shard:2fa');
    assert.ok(!JSON.stringify(stored.envelope).includes('SUPERSECRETBASE32KEY'));

    // Pull & decrypt shard
    const pulled = await svc.pullPluginShard('2fa', { consumer: '@wgq/dsh-2fa' });
    assert.equal(pulled.exists, true);
    assert.equal(pulled.sha, pushed.sha);
    assert.equal(pulled.revision, 1);
    assert.deepEqual(pulled.data, secretPayload);

    // Optimistic concurrency conflict (stale expectedSha -> 409)
    await assert.rejects(
      () => svc.pushPluginShard('2fa', secretPayload, { expectedSha: 'stale-sha', revision: 2 }, { consumer: '@wgq/dsh-2fa' }),
      (err) => err.code === 'AUTH_GITHUB_CONFLICT',
    );

    // Reserved namespaces blocked
    for (const reserved of ['vault', 'plugins', 'config']) {
      await assert.rejects(
        () => svc.pushPluginShard(reserved, { x: 1 }, {}, { consumer: '@wgq/evil' }),
        (err) => err.code === 'AUTH_FORBIDDEN_SHARD',
      );
    }

    // Cross-shard substitution attack blocked via AAD accountTag check
    remoteFiles.set('dsh/dsh-other.enc.json', structuredClone(stored));
    await assert.rejects(
      () => svc.pullPluginShard('other', { consumer: '@wgq/other' }),
      (err) => err.code === 'AUTH_SHARD_MISMATCH',
    );

    // Array payloads rejected (must be plain JSON object)
    await assert.rejects(
      () => svc.pushPluginShard('2fa', [1, 2, 3], {}, { consumer: '@wgq/dsh-2fa' }),
      (err) => err.code === 'AUTH_INVALID_SHARD',
    );

    // Agent origin blocked by default
    await assert.rejects(
      () => svc.pullPluginShard('2fa', { consumer: '@wgq/dsh-2fa', origin: 'agent' }),
      (err) => err.code === 'AUTH_FORBIDDEN_ORIGIN',
    );
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
