import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createAuthApiHandler } from '../lib/api-router.js';
import { createAuthError } from '../lib/crypto.js';
import { mergeVaultData } from '../lib/github-sync.js';
import { createWgqAuthService } from '../lib/service.js';
import { VaultSessionManager } from '../lib/session-manager.js';
import { validateKeyFilename } from '../lib/ssh-keys.js';
import { discoverLocalSshConfigHosts } from '../lib/ssh-probe.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

function makeTempDir(prefix = 'wgq-auth-sshkey-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function generateTestEd25519Key(dir, filename = 'id_ed25519') {
  const sshDir = path.join(dir, '.ssh');
  fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(sshDir, filename);
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'test@wgq-auth', '-f', keyPath]);
  return {
    sshDir,
    keyPath,
    pubPath: `${keyPath}.pub`,
    privateKey: fs.readFileSync(keyPath, 'utf8'),
    publicKey: fs.readFileSync(`${keyPath}.pub`, 'utf8').trim(),
  };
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
        githubLogin: 'key-owner',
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

test('validateKeyFilename rejects path traversal and protected ~/.ssh filenames', () => {
  assert.equal(validateKeyFilename('id_ed25519'), 'id_ed25519');
  assert.equal(validateKeyFilename('aliyun_jump.pem'), 'aliyun_jump.pem');
  for (const bad of ['../id_rsa', '/etc/passwd', 'sub/key', 'config', 'known_hosts', 'authorized_keys', 'id_ed25519.pub', '']) {
    assert.throws(() => validateKeyFilename(bad));
  }
});

test('discoverLocalSshConfigHosts expands Include ~/.ssh/config.d/*.conf and reports keyExists', () => {
  const home = makeTempDir('wgq-auth-inc-');
  try {
    const key = generateTestEd25519Key(home, 'id_ed25519');
    const confDir = path.join(key.sshDir, 'config.d');
    fs.mkdirSync(confDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(key.sshDir, 'config'), 'Include ~/.ssh/config.d/*.conf\n\nHost *\n  GSSAPIAuthentication no\n');
    fs.writeFileSync(path.join(confDir, '10-manual.conf'), 'Host aliyun-jump\n  HostName 120.24.179.52\n  User root\n  IdentityFile ~/.ssh/id_ed25519\n');
    fs.writeFileSync(path.join(confDir, '20-easytier.conf'), 'Host et-redmibook\n  HostName 127.0.0.1\n  Port 22011\n  User wuguoqiang\n  IdentityFile ~/.ssh/missing_key\n');

    const res = discoverLocalSshConfigHosts({ homeDir: home });
    assert.equal(res.exists, true);
    assert.equal(res.candidates.length, 2);
    const jump = res.candidates.find((c) => c.name === 'aliyun-jump');
    const redmi = res.candidates.find((c) => c.name === 'et-redmibook');
    assert.ok(jump);
    assert.equal(jump.host, '120.24.179.52');
    assert.equal(jump.keyExists, true);
    assert.equal(jump.keyFilename, 'id_ed25519');
    assert.ok(redmi);
    assert.equal(redmi.port, 22011);
    assert.equal(redmi.keyExists, false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('mergeVaultData merges sshKeys by updatedAt and honors deletedIds.sshKey tombstones', () => {
  const local = {
    revision: 2,
    sshHosts: [],
    accounts: [],
    sshKeys: [
      { id: 'k1', name: 'New Local Key', filename: 'id_ed25519', privateKey: 'PEM1', updatedAt: '2026-12-31T12:00:00Z' },
    ],
    deletedIds: { ssh: {}, account: {}, sshKey: { k2: '2026-12-31T11:00:00Z' } },
  };
  const remote = {
    revision: 2,
    sshHosts: [],
    accounts: [],
    sshKeys: [
      { id: 'k1', name: 'Old Remote Key', filename: 'id_ed25519', privateKey: 'PEM1', updatedAt: '2026-12-31T09:00:00Z' },
      { id: 'k2', name: 'Deleted Key', filename: 'id_old', privateKey: 'PEM2', updatedAt: '2026-12-31T10:00:00Z' },
      { id: 'k3', name: 'Remote Added', filename: 'id_work', privateKey: 'PEM3', updatedAt: '2026-12-31T12:30:00Z' },
    ],
    deletedIds: { ssh: {}, account: {}, sshKey: {} },
  };
  const merged = mergeVaultData(local, remote);
  assert.equal(merged.sshKeys.length, 2);
  assert.equal(merged.sshKeys.find((k) => k.id === 'k1').name, 'New Local Key');
  assert.equal(merged.sshKeys.find((k) => k.id === 'k2'), undefined);
  assert.equal(merged.sshKeys.find((k) => k.id === 'k3').name, 'Remote Added');
});

test('End-to-end SSH private key scan, encrypted GitHub backup, cross-machine 0600 restore, and overwrite protection', async () => {
  const homeA = makeTempDir('wgq-auth-home-a-');
  const homeB = makeTempDir('wgq-auth-home-b-');
  const dataA = path.join(homeA, '.dsh-auth');
  const dataB = path.join(homeB, '.dsh-auth');
  const remoteFiles = new Map();

  const keyA = generateTestEd25519Key(homeA, 'id_ed25519');
  const secretMarker = keyA.privateKey.split('\n')[2]; // middle base64 line of private key

  const mgrA = new VaultSessionManager({
    dataDir: dataA,
    homeDir: homeA,
    kdfParams: FAST_KDF,
    githubDeps: makeMockGitHubDeps(remoteFiles),
  });
  const svcA = createWgqAuthService(mgrA);
  const apiA = createAuthApiHandler({}, mgrA, svcA);

  const mgrB = new VaultSessionManager({
    dataDir: dataB,
    homeDir: homeB,
    kdfParams: FAST_KDF,
    githubDeps: makeMockGitHubDeps(remoteFiles),
  });
  const svcB = createWgqAuthService(mgrB);
  const apiB = createAuthApiHandler({}, mgrB, svcB);

  try {
    // Configure GitHub private repo on Machine A
    await mgrA.ensureReady();
    await mgrA.configureGitHub({
      repoUrl: 'github://alice/dsh-vault',
      token: 'github_pat_TestToken1234567890',
      passphrase: 'VaultStrongPass#2026',
      branch: 'main',
    });

    // 1. Discover local ~/.ssh keys on Machine A (NEVER leaks private key!)
    const disc1 = await invokeApi(apiA, 'GET', '/ssh-keys/discover');
    assert.equal(disc1.statusCode, 200);
    assert.equal(disc1.json.keys.length, 1);
    assert.equal(disc1.json.keys[0].filename, 'id_ed25519');
    assert.equal(disc1.json.keys[0].keyType, 'ED25519');
    assert.ok(disc1.json.keys[0].fingerprint.startsWith('SHA256:'));
    assert.equal(disc1.json.keys[0].alreadyBackedUp, false);
    assert.ok(!disc1.text.includes(secretMarker));

    // 2. Import & encrypt local key into vault + sync to private GitHub repo
    const imp = await invokeApi(apiA, 'POST', '/ssh-keys/import-local', {
      items: [{ filename: 'id_ed25519', name: '主力机 Ed25519' }],
    });
    assert.equal(imp.statusCode, 200);
    assert.equal(imp.json.imported.length, 1);
    assert.equal(imp.json.sync.ok, true);
    assert.ok(!imp.text.includes(secretMarker));

    // Remote ciphertext must NOT contain private key plaintext
    const remoteCipher = JSON.stringify(remoteFiles.get('vault.enc.json').envelope);
    assert.ok(!remoteCipher.includes(secretMarker));

    // Re-discover shows alreadyBackedUp: true
    const disc2 = await invokeApi(apiA, 'GET', '/ssh-keys/discover');
    assert.equal(disc2.json.keys[0].alreadyBackedUp, true);

    // 3. Machine B pulls encrypted vault from GitHub
    await mgrB.ensureReady();
    await mgrB.configureGitHub({
      repoUrl: 'github://alice/dsh-vault',
      token: 'github_pat_TestToken1234567890',
      passphrase: 'VaultStrongPass#2026',
      branch: 'main',
      skipLocalReencrypt: true,
      deferPassphraseToPull: true,
    });
    await mgrB.syncWithGitHub({ mode: 'pull', passphraseOverride: 'VaultStrongPass#2026' });

    const ovB = await invokeApi(apiB, 'GET', '/overview');
    assert.equal(ovB.statusCode, 200);
    assert.equal(ovB.json.sshKeys.length, 1);
    assert.ok(!ovB.text.includes(secretMarker));
    const keyId = ovB.json.sshKeys[0].id;

    // 4. Machine B restores key to ~/.ssh/id_ed25519 (strict 0600 + .pub)
    const rest1 = await invokeApi(apiB, 'POST', `/ssh-keys/${keyId}/restore`, {
      filename: 'id_ed25519',
      writePublicKey: true,
    });
    assert.equal(rest1.statusCode, 200);
    assert.equal(rest1.json.result.status, 'restored');
    const restoredPath = path.join(homeB, '.ssh', 'id_ed25519');
    assert.equal(fs.readFileSync(restoredPath, 'utf8'), keyA.privateKey);
    assert.equal(fs.statSync(restoredPath).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(`${restoredPath}.pub`, 'utf8').trim(), keyA.publicKey);

    // 5. Re-restoring identical key reports 'unchanged'
    const restSame = await invokeApi(apiB, 'POST', `/ssh-keys/${keyId}/restore`, { filename: 'id_ed25519' });
    assert.equal(restSame.statusCode, 200);
    assert.equal(restSame.json.result.status, 'unchanged');

    // 6. Conflict protection: overwrite with different key blocked in safe mode (409)
    const otherKey = generateTestEd25519Key(homeB, 'id_other_tmp');
    fs.writeFileSync(restoredPath, otherKey.privateKey, { mode: 0o600 });

    const restConflict = await invokeApi(apiB, 'POST', `/ssh-keys/${keyId}/restore`, {
      filename: 'id_ed25519',
      mode: 'safe',
    });
    assert.equal(restConflict.statusCode, 409);
    assert.equal(restConflict.json.code, 'AUTH_KEY_EXISTS');
    // Original different key untouched
    assert.equal(fs.readFileSync(restoredPath, 'utf8'), otherKey.privateKey);

    // 7. backup-overwrite creates timestamped .bak.* (0600) and restores new key
    const restOverwrite = await invokeApi(apiB, 'POST', `/ssh-keys/${keyId}/restore`, {
      filename: 'id_ed25519',
      mode: 'backup-overwrite',
    });
    assert.equal(restOverwrite.statusCode, 200);
    assert.equal(restOverwrite.json.result.status, 'overwritten-with-backup');
    assert.ok(fs.existsSync(restOverwrite.json.result.backupPath));
    assert.equal(fs.readFileSync(restOverwrite.json.result.backupPath, 'utf8'), otherKey.privateKey);
    assert.equal(fs.readFileSync(restoredPath, 'utf8'), keyA.privateKey);

    // 8. ~/.ssh/config import with importKeyContent: true captures PEM into sshHost AND sshKeys
    fs.writeFileSync(
      path.join(homeA, '.ssh', 'config'),
      'Host aliyun-test\n  HostName 120.24.179.52\n  User root\n  IdentityFile ~/.ssh/id_ed25519\n',
    );
    const cfgDisc = await invokeApi(apiA, 'GET', '/ssh/import-config');
    assert.equal(cfgDisc.json.candidates[0].keyExists, true);
    const cfgImp = await invokeApi(apiA, 'POST', '/ssh/import-config', {
      items: cfgDisc.json.candidates,
      importKeyContent: true,
      backupKeysToKeyring: true,
    });
    assert.equal(cfgImp.statusCode, 200);
    assert.equal(cfgImp.json.imported[0].hasPrivateKey, true);
    assert.ok(!cfgImp.text.includes(secretMarker));

    // Also test host-level restore-key to a new filename
    const hostId = cfgImp.json.imported[0].id;
    const hostRest = await invokeApi(apiA, 'POST', `/ssh/${hostId}/restore-key`, {
      filename: 'id_restored_from_host',
    });
    assert.equal(hostRest.statusCode, 200);
    assert.equal(fs.readFileSync(path.join(homeA, '.ssh', 'id_restored_from_host'), 'utf8'), keyA.privateKey);
  } finally {
    mgrA.dispose();
    mgrB.dispose();
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('Security & batch regression: blocks arbitrary path bypass, rejects symlinks, preserves old .pub backup, single-push batch import, and refreshes fingerprint on publicKey update', async () => {
  const home = makeTempDir('wgq-auth-sec-');
  const outsideDir = makeTempDir('wgq-auth-outside-');
  const dataDir = path.join(home, '.dsh-auth');
  const remoteFiles = new Map();
  let pushCount = 0;

  const baseGh = makeMockGitHubDeps(remoteFiles);
  const countingGh = {
    ...baseGh,
    async pushEncryptedVault(args) {
      pushCount += 1;
      return baseGh.pushEncryptedVault(args);
    },
  };

  const validKey = generateTestEd25519Key(home, 'id_ed25519');
  const outsideKey = generateTestEd25519Key(outsideDir, 'outside_secret');

  // Create a symlink inside ~/.ssh pointing outside ~/.ssh
  const evilLink = path.join(validKey.sshDir, 'evil_link');
  fs.symlinkSync(outsideKey.keyPath, evilLink);

  // Create a passphrase-encrypted key so PEM alone cannot derive .pub without passphrase
  const encKeyPath = path.join(outsideDir, 'id_enc_ed25519');
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', 'KeyPass#2026', '-C', 'enc@test', '-f', encKeyPath]);
  const encPem = fs.readFileSync(encKeyPath, 'utf8');
  const encPub = fs.readFileSync(`${encKeyPath}.pub`, 'utf8').trim();

  const mgr = new VaultSessionManager({
    dataDir,
    homeDir: home,
    kdfParams: FAST_KDF,
    githubDeps: countingGh,
  });
  const svc = createWgqAuthService(mgr);
  const api = createAuthApiHandler({}, mgr, svc);

  try {
    await mgr.ensureReady();
    await mgr.configureGitHub({
      repoUrl: 'github://alice/dsh-vault',
      token: 'github_pat_TestToken1234567890',
      passphrase: 'VaultStrongPass#2026',
      branch: 'main',
    });

    // 1. Arbitrary file read bypass via restrictToSshDir: false in POST /ssh-keys/import-local MUST fail
    const bypassRes = await invokeApi(api, 'POST', '/ssh-keys/import-local', {
      items: [{ filePath: outsideKey.keyPath, restrictToSshDir: false }],
    });
    assert.equal(bypassRes.statusCode, 400);

    // 2. Discover ignores symlinks; import-local & restore reject symlinks with 403
    const disc = await invokeApi(api, 'GET', '/ssh-keys/discover');
    assert.equal(disc.statusCode, 200);
    assert.equal(disc.json.keys.find((k) => k.filename === 'evil_link'), undefined);

    const impLink = await invokeApi(api, 'POST', '/ssh-keys/import-local', {
      items: [{ filename: 'evil_link' }],
    });
    assert.equal(impLink.statusCode, 403);
    assert.equal(impLink.json.code, 'AUTH_FORBIDDEN_PATH');

    // Import the real key and verify restore rejects overwriting a symlink AND backs up old .pub on overwrite
    const impValid = await invokeApi(api, 'POST', '/ssh-keys/import-local', {
      items: [{ filename: 'id_ed25519' }],
    });
    assert.equal(impValid.statusCode, 200);
    const validKeyId = impValid.json.imported[0].id;

    const restLink = await invokeApi(api, 'POST', `/ssh-keys/${validKeyId}/restore`, {
      filename: 'evil_link',
      mode: 'backup-overwrite',
    });
    assert.equal(restLink.statusCode, 403);
    assert.equal(restLink.json.code, 'AUTH_FORBIDDEN_PATH');

    const altKey = generateTestEd25519Key(home, 'id_target');
    const restOver = await invokeApi(api, 'POST', `/ssh-keys/${validKeyId}/restore`, {
      filename: 'id_target',
      mode: 'backup-overwrite',
      writePublicKey: true,
    });
    assert.equal(restOver.statusCode, 200);
    assert.ok(restOver.json.result.backupPath);
    assert.ok(restOver.json.result.publicKeyBackupPath);
    assert.equal(fs.readFileSync(restOver.json.result.publicKeyBackupPath, 'utf8').trim(), altKey.publicKey);

    // 3. Batch POST /ssh/import-config: single GitHub push AND valid key still backed up even when another host's keyPath is missing
    fs.writeFileSync(
      path.join(validKey.sshDir, 'config'),
      [
        'Host good-host',
        '  HostName 198.51.100.10',
        '  User root',
        '  IdentityFile ~/.ssh/id_ed25519',
        'Host missing-key-host',
        '  HostName 198.51.100.11',
        '  User ops',
        '  IdentityFile ~/.ssh/nonexistent_key',
      ].join('\n'),
    );
    const discoveredCfg = await invokeApi(api, 'GET', '/ssh/import-config');
    const pushesBefore = pushCount;
    const batchImp = await invokeApi(api, 'POST', '/ssh/import-config', {
      items: discoveredCfg.json.candidates,
      importKeyContent: true,
      backupKeysToKeyring: true,
    });
    assert.equal(batchImp.statusCode, 200);
    assert.equal(batchImp.json.imported.length, 2);
    assert.equal(batchImp.json.imported.find((h) => h.name === 'good-host').hasPrivateKey, true);
    assert.equal(batchImp.json.imported.find((h) => h.name === 'missing-key-host').hasPrivateKey, false);
    assert.equal(batchImp.json.backedUpKeys.length, 1);
    assert.equal(pushCount - pushesBefore, 1, 'Batch import must perform exactly ONE GitHub push');

    // 4. Editing encrypted sshKey to add publicKey refreshes SHA256 fingerprint & keyType
    const createdEnc = await invokeApi(api, 'POST', '/ssh-keys', {
      name: 'Encrypted Key',
      filename: 'id_enc_ed25519',
      privateKey: encPem,
    });
    assert.equal(createdEnc.statusCode, 201);
    const encId = createdEnc.json.item.id;

    const patchedEnc = await invokeApi(api, 'PATCH', `/ssh-keys/${encId}`, {
      publicKey: encPub,
    });
    assert.equal(patchedEnc.statusCode, 200);
    assert.equal(patchedEnc.json.item.keyType, 'ED25519');
    assert.ok(patchedEnc.json.item.fingerprint.startsWith('SHA256:'));
  } finally {
    mgr.dispose();
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});
