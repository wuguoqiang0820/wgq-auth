/**
 * Lazy HTTP router mounted on DSH `ctx.webServer` at prefix `/auth/api`.
 * Every request is fail-closed gated by official DSH Web admission (`ctx.connection.admit`).
 * No extra plugin login gate is required — just configure your GitHub private repository.
 *
 * Security invariant: NO endpoint under `/auth/api` ever returns saved plaintext passwords,
 * private keys, passphrases, tokens, GitHub PATs, or vault encryption passphrases.
 */
import { admitRequest, resolveConnectionHandle } from './admission.js';
import { clearAuditEntries, readAuditEntries } from './audit-log.js';
import { generateStrongPassphrase } from './crypto.js';
import { discoverLocalSshConfigHosts, probeSshConnection } from './ssh-probe.js';
import {
  findDuplicateSshHost,
  resolveEffectiveSshHost,
  toAccountSummary,
  toSshHostSummary,
  toSshKeySummary,
} from './vault-store.js';

export const API_PREFIX = '/auth/api';

function sendJson(res, status, body) {
  if (res.headersSent) return;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('请求体过大'), { statusCode: 413, code: 'AUTH_BODY_TOO_LARGE' });
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    throw Object.assign(new Error('无效的 JSON 请求体'), { statusCode: 400, code: 'AUTH_INVALID_JSON' });
  }
}

function getSubPath(reqUrl) {
  const u = new URL(reqUrl || '/', 'http://127.0.0.1');
  const pathname = u.pathname.startsWith(API_PREFIX)
    ? u.pathname.slice(API_PREFIX.length) || '/'
    : u.pathname;
  return { pathname, searchParams: u.searchParams };
}

export function createAuthApiHandler(ctx, sessionManager, authService, deps = {}) {
  const admitFn = deps.admitRequest || admitRequest;
  const resolveHandleFn = deps.resolveConnectionHandle || resolveConnectionHandle;
  const probeImpl = deps.probeSshConnection || probeSshConnection;
  const authorizeKeyImpl = deps.authorizePublicKeyOnHost;
  const generateKeyImpl = deps.generateSshKeyPair;
  const discoverConfigImpl = deps.discoverLocalSshConfigHosts || discoverLocalSshConfigHosts;
  const storeOpts = sessionManager.storeOpts;

  function summarizeHost(rec, dataSnapshot = null) {
    const data = dataSnapshot || sessionManager.getVaultDataSnapshot();
    return toSshHostSummary(rec, data?.sshKeys || []);
  }

  function buildOverviewPayload() {
    const status = sessionManager.getStatus();
    const unlocked = status.unlocked;
    const data = unlocked ? sessionManager.getVaultDataSnapshot() : null;
    const audit = readAuditEntries(60, storeOpts);
    const sshKeys = data?.sshKeys || [];
    return {
      ok: true,
      status,
      githubSync: sessionManager.getGitHubSyncSummary(),
      sshHosts: data ? data.sshHosts.map((x) => toSshHostSummary(x, sshKeys)) : [],
      accounts: data ? data.accounts.map(toAccountSummary) : [],
      sshKeys: data ? sshKeys.map(toSshKeySummary) : [],
      audit,
      legacyVault: sessionManager.getLegacyVaultInfo(),
    };
  }

  return async function handleAuthApi(req, res, peer) {
    // 1. Official DSH fail-closed Web admission gate
    if (!peer || typeof peer !== 'object') {
      const admission = admitFn(resolveHandleFn(ctx), req.headers);
      if (!admission.ok) {
        const status = 'rejected' in admission ? admission.rejected : 503;
        const msg = 'rejected' in admission
          ? (status === 401 ? 'unauthorized' : 'forbidden')
          : 'admission-unavailable';
        sendJson(res, status, { ok: false, code: status, error: msg });
        return;
      }
    }

    const method = String(req.method || 'GET').toUpperCase();
    const { pathname, searchParams } = getSubPath(req.url);

    try {
      // GET /health
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          ok: true,
          plugin: '@wgq/dsh-auth',
          service: 'wgqAuth',
          contractVersion: 1,
          authMode: 'github-direct',
        });
        return;
      }

      // GET /status (or /overview) — automatically initializes local workspace (no login wall!)
      if (method === 'GET' && (pathname === '/status' || pathname === '/overview')) {
        await sessionManager.ensureReady();
        sendJson(res, 200, buildOverviewPayload());
        return;
      }

      // POST /auth/authorize (alias /vault/unlock) — resume cross-plugin injection if manually paused
      if (method === 'POST' && (pathname === '/auth/authorize' || pathname === '/vault/unlock')) {
        const body = await readJsonBody(req);
        await sessionManager.authorize();
        let sync = null;
        if (body.autoPull === true) {
          const gh = sessionManager.getGitHubSyncSummary();
          if (gh.configured && gh.repoPrivateVerified) {
            try {
              sync = await sessionManager.syncWithGitHub({ mode: 'pull-if-newer' });
            } catch (err) {
              sync = { ok: false, code: err?.code, error: err?.message || String(err) };
            }
          }
        }
        sendJson(res, 200, { ...buildOverviewPayload(), sync });
        return;
      }

      // POST /auth/lock (alias POST /vault/lock) — pause cross-plugin injection & zero in-memory keys
      if (method === 'POST' && (pathname === '/auth/lock' || pathname === '/vault/lock')) {
        const status = sessionManager.lock('manual');
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // GET /github/config
      if (method === 'GET' && pathname === '/github/config') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        sendJson(res, 200, {
          ok: true,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // PUT|POST /github/config — save GitHub Private Repo + PAT Token + Strong Passphrase
      if ((method === 'PUT' || method === 'POST') && pathname === '/github/config') {
        const body = await readJsonBody(req);
        const initialAction = typeof body.initialAction === 'string' ? body.initialAction : '';
        const candidatePassphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
        const pullFirst = initialAction === 'pull' || initialAction === 'force-pull';

        const deferPassphraseToPull = pullFirst && Boolean(candidatePassphrase);
        const configured = await sessionManager.configureGitHub({
          ...body,
          passphrase: deferPassphraseToPull ? '' : candidatePassphrase,
          skipLocalReencrypt: pullFirst,
          deferPassphraseToPull,
        });

        let syncResult = null;
        if (['sync', 'pull', 'push', 'force-pull', 'force-push'].includes(initialAction)) {
          syncResult = await sessionManager.syncWithGitHub({
            mode: initialAction,
            passphraseOverride: deferPassphraseToPull ? candidatePassphrase : '',
          });
        }

        sendJson(res, 200, {
          ...buildOverviewPayload(),
          verification: configured.verification,
          sync: syncResult,
        });
        return;
      }

      // POST /github/test — test GitHub Token + private repository check (supports unsaved drafts)
      if (method === 'POST' && pathname === '/github/test') {
        const body = await readJsonBody(req);
        const result = await sessionManager.testGitHubConnection(body);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // POST /github/create-repo — one-click create PRIVATE repository on GitHub
      if (method === 'POST' && pathname === '/github/create-repo') {
        const body = await readJsonBody(req);
        const created = await sessionManager.createGitHubPrivateRepo(body);
        sendJson(res, 201, { ok: true, created });
        return;
      }

      // POST /github/sync — pull / push / smart bidirectional sync
      if (method === 'POST' && pathname === '/github/sync') {
        const body = await readJsonBody(req);
        const allowedModes = new Set(['sync', 'pull', 'pull-if-newer', 'push', 'force-pull', 'force-push']);
        const mode = allowedModes.has(body.mode) ? body.mode : 'sync';
        const sync = await sessionManager.syncWithGitHub({
          mode,
          passphraseOverride: typeof body.passphrase === 'string' ? body.passphrase : '',
        });
        sendJson(res, 200, {
          ...buildOverviewPayload(),
          sync,
        });
        return;
      }

      // POST /github/generate-passphrase — generate CSPRNG candidate strong passphrase
      if (method === 'POST' && pathname === '/github/generate-passphrase') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        sendJson(res, 200, {
          ok: true,
          passphrase: generateStrongPassphrase(),
        });
        return;
      }

      // POST /vault/rotate-passphrase — rotate strong vault encryption passphrase & re-sync
      if (method === 'POST' && pathname === '/vault/rotate-passphrase') {
        const body = await readJsonBody(req);
        const result = await sessionManager.rotateVaultPassphrase(body.newPassphrase);
        sendJson(res, 200, {
          ok: true,
          ...result,
        });
        return;
      }

      // POST /vault/import-legacy — migrate old v1 master-password vault into current GitHub vault
      if (method === 'POST' && pathname === '/vault/import-legacy') {
        const body = await readJsonBody(req);
        const result = await sessionManager.importLegacyV1Vault(body.masterPassword);
        sendJson(res, 200, {
          ...buildOverviewPayload(),
          imported: result,
        });
        return;
      }

      // GET /env/inspect — inspect local DSH profiles, plugins, configs & masked API Key refs
      if (method === 'GET' && pathname === '/env/inspect') {
        const data = await sessionManager.inspectDshEnvironment();
        sendJson(res, 200, { ok: true, ...data });
        return;
      }

      // POST /env/push — encrypt & push local DSH environment shards to GitHub private repo
      if (method === 'POST' && pathname === '/env/push') {
        const body = await readJsonBody(req);
        const data = await sessionManager.pushDshEnvironment(body);
        sendJson(res, 200, data);
        return;
      }

      // POST /env/preview-restore — pull & decrypt remote DSH environment shards and compute Dry-Run diff
      if (method === 'POST' && pathname === '/env/preview-restore') {
        const data = await sessionManager.previewDshEnvironmentRestore();
        sendJson(res, 200, data);
        return;
      }

      // POST /env/restore — automatic backup + one-click modular restore (plugins + configs + API Key refs)
      if (method === 'POST' && pathname === '/env/restore') {
        const body = await readJsonBody(req);
        const data = await sessionManager.applyDshEnvironmentRestore(body);
        sendJson(res, 200, data);
        return;
      }

      // POST /env/rollback — rollback a previous pre-restore backup
      if (method === 'POST' && pathname === '/env/rollback') {
        const body = await readJsonBody(req);
        const data = await sessionManager.rollbackDshEnvironment(body.backupId);
        sendJson(res, 200, data);
        return;
      }

      // PATCH|POST /policy
      if ((method === 'PATCH' || method === 'POST') && pathname === '/policy') {
        const body = await readJsonBody(req);
        const policy = sessionManager.updatePolicy(body);
        sendJson(res, 200, { ok: true, policy, status: sessionManager.getStatus() });
        return;
      }

      // GET /ssh
      if (method === 'GET' && pathname === '/ssh') {
        await sessionManager.ensureReady();
        const data = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, { ok: true, sshHosts: data.sshHosts.map((x) => summarizeHost(x, data)) });
        return;
      }

      // POST /ssh (create)
      if (method === 'POST' && pathname === '/ssh') {
        const body = await readJsonBody(req);
        const { record, sync } = await sessionManager.upsertSshHost(body, null);
        sendJson(res, 201, {
          ok: true,
          item: summarizeHost(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // GET /ssh/import-config (preview local ~/.ssh/config with duplicate annotations)
      if (method === 'GET' && pathname === '/ssh/import-config') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const discovered = discoverConfigImpl({ homeDir: storeOpts.homeDir });
        const snap = sessionManager.getVaultDataSnapshot();
        const existingHosts = snap.sshHosts || [];
        const existingKeys = snap.sshKeys || [];
        const seenInBatch = [];
        const candidates = (discovered.candidates || []).map((c) => {
          const existingDup = findDuplicateSshHost(existingHosts, c, {
            homeDir: storeOpts.homeDir,
            sshKeys: existingKeys,
          });
          const batchDup = existingDup
            ? null
            : findDuplicateSshHost(seenInBatch, c, {
              homeDir: storeOpts.homeDir,
              sshKeys: existingKeys,
            });
          if (!existingDup && !batchDup) {
            seenInBatch.push(c);
          }
          return {
            ...c,
            alreadyImported: Boolean(existingDup),
            existingId: existingDup ? existingDup.id : '',
            existingName: existingDup ? existingDup.name : '',
            duplicateInConfig: Boolean(batchDup),
            duplicateOfName: batchDup ? batchDup.name : '',
          };
        });
        sendJson(res, 200, { ok: true, ...discovered, candidates });
        return;
      }

      // POST /ssh/import-config (batch import selected candidates with deduplication & single GitHub sync)
      if (method === 'POST' && pathname === '/ssh/import-config') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const body = await readJsonBody(req);
        const items = Array.isArray(body.items) ? body.items : [];
        const importKeyContent = Boolean(body.importKeyContent);
        const backupKeysToKeyring = body.backupKeysToKeyring !== false;

        // Only allow capturing local keyPath files that actually exist in locally discovered ~/.ssh/config
        const discovered = discoverConfigImpl({ homeDir: storeOpts.homeDir });
        const allowedKeyPaths = new Set(
          (discovered.candidates || []).filter((c) => c.keyPath && c.keyExists).map((c) => String(c.keyPath).trim()),
        );

        const imported = [];
        const skippedDuplicates = [];
        const capturedKeyPaths = new Set();
        const skippedKeyCaptures = [];
        const RECOVERABLE_KEY_ERRORS = new Set([
          'AUTH_NOT_FOUND',
          'AUTH_INVALID_KEY',
          'AUTH_FORBIDDEN_PATH',
          'AUTH_INVALID_INPUT',
        ]);

        for (const cand of items) {
          if (!cand || !cand.host) continue;
          const snap = sessionManager.getVaultDataSnapshot();
          const currentHosts = snap.sshHosts || [];
          const dup = findDuplicateSshHost(currentHosts, cand, {
            homeDir: storeOpts.homeDir,
            sshKeys: snap.sshKeys || [],
          });
          if (dup) {
            skippedDuplicates.push({
              name: String(cand.name || `${cand.user || 'root'}@${cand.host}`),
              host: String(cand.host),
              port: Number(cand.port) || 22,
              user: String(cand.user || 'root'),
              existingId: dup.id,
              existingName: dup.name,
              reason: `已存在相同 SSH 配置「${dup.name}」`,
            });
            continue;
          }

          const rawAlias = String(cand.alias || cand.name || '').trim();
          const safeAlias = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(rawAlias) ? rawAlias : '';
          const rawKeyPath = cand.keyPath ? String(cand.keyPath).trim() : '';
          const canCapture = Boolean(importKeyContent && rawKeyPath && allowedKeyPaths.has(rawKeyPath));
          let upsertRes;
          try {
            upsertRes = await sessionManager.upsertSshHost({
              name: cand.name,
              alias: safeAlias,
              host: cand.host,
              port: cand.port,
              user: cand.user,
              proxyJump: cand.proxyJump || '',
              hostKeyAlias: cand.hostKeyAlias || '',
              keyPath: cand.keyPath,
              captureKeyFromPath: canCapture,
              useAgent: cand.useAgent,
              tags: ['ssh-config'],
              note: '从 ~/.ssh/config 导入',
            }, null, { skipAutoSync: true });
            if (canCapture && upsertRes.record?.privateKey) {
              capturedKeyPaths.add(rawKeyPath);
            }
          } catch (err) {
            if (err?.code === 'AUTH_SSH_DUPLICATE') {
              skippedDuplicates.push({
                name: String(cand.name || `${cand.user || 'root'}@${cand.host}`),
                host: String(cand.host),
                port: Number(cand.port) || 22,
                user: String(cand.user || 'root'),
                reason: err.message,
              });
              continue;
            }
            if (!canCapture || !RECOVERABLE_KEY_ERRORS.has(err?.code)) {
              throw err;
            }
            skippedKeyCaptures.push({ name: cand.name, keyPath: rawKeyPath, error: err?.message || String(err) });
            upsertRes = await sessionManager.upsertSshHost({
              name: cand.name,
              alias: safeAlias,
              host: cand.host,
              port: cand.port,
              user: cand.user,
              proxyJump: cand.proxyJump || '',
              hostKeyAlias: cand.hostKeyAlias || '',
              keyPath: cand.keyPath,
              useAgent: cand.useAgent,
              tags: ['ssh-config'],
              note: '从 ~/.ssh/config 导入',
            }, null, { skipAutoSync: true });
          }
          imported.push(summarizeHost(upsertRes.record));
        }

        let backedUpKeys = [];
        if (importKeyContent && backupKeysToKeyring && capturedKeyPaths.size > 0) {
          const validItems = [...capturedKeyPaths].map((p) => ({ filePath: p }));
          const keyRes = await sessionManager.importLocalSshKeys(validItems, {
            allowExternalPaths: true,
            skipAutoSync: true,
            continueOnError: true,
          });
          backedUpKeys = (keyRes.imported || []).map(toSshKeySummary);
          for (const sk of (keyRes.skipped || [])) {
            skippedKeyCaptures.push({ keyPath: sk.ref, error: sk.error });
          }
        }

        const sync = (imported.length > 0 || backedUpKeys.length > 0)
          ? await sessionManager.syncAfterBatchWrite()
          : { attempted: false };

        sendJson(res, 200, {
          ok: true,
          imported,
          skippedDuplicates,
          backedUpKeys,
          skippedKeyCaptures,
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // POST /ssh/probe-draft (test unsaved SSH form fields before saving)
      if (method === 'POST' && pathname === '/ssh/probe-draft') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const body = await readJsonBody(req);
        const snap = sessionManager.getVaultDataSnapshot();
        const draft = resolveEffectiveSshHost({
          host: String(body.host || '').trim(),
          port: Number(body.port) || 22,
          user: String(body.user || 'root').trim() || 'root',
          proxyJump: body.proxyJump ? String(body.proxyJump).trim() : '',
          hostKeyAlias: body.hostKeyAlias ? String(body.hostKeyAlias).trim() : '',
          sshKeyId: body.sshKeyId ? String(body.sshKeyId).trim() : '',
          password: body.password ? String(body.password) : '',
          privateKey: body.privateKey ? String(body.privateKey) : '',
          keyPath: body.keyPath ? String(body.keyPath).trim() : '',
          passphrase: body.passphrase ? String(body.passphrase) : '',
          useAgent: Boolean(body.useAgent),
          insecureIgnoreHostKey: Boolean(body.insecureIgnoreHostKey),
        }, snap.sshKeys || []);
        const result = await probeImpl(draft, { homeDir: storeOpts.homeDir });
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // POST /ssh/test-batch (probe all or selected SSH hosts with bounded concurrency)
      if (method === 'POST' && pathname === '/ssh/test-batch') {
        const body = await readJsonBody(req);
        const resBatch = await sessionManager.testBatchSshHosts(body.ids, {
          probeImpl,
          concurrency: body.concurrency,
        });
        const snap = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, {
          ok: true,
          ...resBatch,
          sshHosts: snap.sshHosts.map((x) => summarizeHost(x, snap)),
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // POST /ssh/config-sync/preview (Dry-Run preview for ~/.ssh/config.d/90-wgq-auth.conf)
      if (method === 'POST' && pathname === '/ssh/config-sync/preview') {
        const body = await readJsonBody(req);
        const plan = await sessionManager.previewSshConfigSync(body);
        sendJson(res, 200, { ok: true, plan });
        return;
      }

      // POST /ssh/config-sync/apply (write ~/.ssh/config.d/90-wgq-auth.conf + Include)
      if (method === 'POST' && pathname === '/ssh/config-sync/apply') {
        const body = await readJsonBody(req);
        const result = await sessionManager.applySshConfigSync(body);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // POST /ssh/bootstrap-local (new-machine combo restore: all/selected sshKeys + config.d sync)
      if (method === 'POST' && pathname === '/ssh/bootstrap-local') {
        const body = await readJsonBody(req);
        const result = await sessionManager.bootstrapLocalSsh(body);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // SSH item routes: POST /ssh/:id/test
      const sshTestMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/test$/);
      if (method === 'POST' && sshTestMatch) {
        await sessionManager.ensureReady();
        const id = sshTestMatch[1];
        const result = await authService.testSshHost(id, {
          consumer: '@wgq/dsh-auth',
          purpose: 'ui.ssh.test',
          origin: 'ui',
        });
        const data = sessionManager.getVaultDataSnapshot();
        const updated = data.sshHosts.find((x) => x.id === id);
        sendJson(res, 200, {
          ok: true,
          result,
          item: updated ? summarizeHost(updated, data) : null,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // SSH item routes: POST /ssh/:id/pin-fingerprint
      const sshPinMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/pin-fingerprint$/);
      if (method === 'POST' && sshPinMatch) {
        const body = await readJsonBody(req);
        const { record, sync } = await sessionManager.pinSshHostFingerprint(
          sshPinMatch[1],
          body.fingerprint,
          { clear: Boolean(body.clear) },
        );
        sendJson(res, 200, {
          ok: true,
          item: summarizeHost(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // SSH item routes: POST /ssh/:id/push-key
      const sshPushKeyMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/push-key$/);
      if (method === 'POST' && sshPushKeyMatch) {
        const body = await readJsonBody(req);
        const result = await sessionManager.pushPublicKeyToSshHost(sshPushKeyMatch[1], body, {
          authorizePublicKeyOnHost: authorizeKeyImpl,
          probeSshConnection: probeImpl,
        });
        sendJson(res, result.ok ? 200 : 502, {
          ok: result.ok,
          result: {
            ok: result.ok,
            status: result.status,
            authMethodUsed: result.authMethodUsed,
            verifiedPublicKeyLogin: result.verifiedPublicKeyLogin,
            verifyError: result.verifyError || '',
            boundSshKeyId: result.boundSshKeyId || '',
            error: result.error || '',
          },
          item: result.record ? summarizeHost(result.record) : null,
          sync: result.sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
          error: result.ok ? undefined : (result.error || '公钥推送失败'),
        });
        return;
      }

      // SSH item routes: POST /ssh/:id/capture-local-key
      const sshCaptureMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/capture-local-key$/);
      if (method === 'POST' && sshCaptureMatch) {
        const { record, sync } = await sessionManager.captureSshHostLocalKey(sshCaptureMatch[1]);
        sendJson(res, 200, {
          ok: true,
          item: summarizeHost(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // SSH item routes: POST /ssh/:id/restore-key
      const sshRestoreKeyMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/restore-key$/);
      if (method === 'POST' && sshRestoreKeyMatch) {
        const body = await readJsonBody(req);
        const result = await sessionManager.restoreSshHostKey(sshRestoreKeyMatch[1], body);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // SSH item routes: PATCH/PUT/DELETE /ssh/:id
      const sshItemMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)$/);
      if (sshItemMatch) {
        const id = sshItemMatch[1];
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const { record, sync } = await sessionManager.upsertSshHost(body, id);
          sendJson(res, 200, {
            ok: true,
            item: summarizeHost(record),
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
        if (method === 'DELETE') {
          const { sync } = await sessionManager.deleteSshHost(id);
          sendJson(res, 200, {
            ok: true,
            id,
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
      }

      // ---------- SSH Private Key Vault Backup & Restore ----------
      if (method === 'GET' && pathname === '/ssh-keys') {
        await sessionManager.ensureReady();
        const data = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, { ok: true, sshKeys: (data.sshKeys || []).map(toSshKeySummary) });
        return;
      }

      if (method === 'GET' && pathname === '/ssh-keys/discover') {
        const discovered = await sessionManager.discoverLocalSshKeys();
        sendJson(res, 200, { ok: true, ...discovered });
        return;
      }

      if (method === 'POST' && pathname === '/ssh-keys/generate') {
        const body = await readJsonBody(req);
        const { record, localRestore, sync } = await sessionManager.generateSshKey(body, {
          generateSshKeyPair: generateKeyImpl,
        });
        sendJson(res, 201, {
          ok: true,
          item: toSshKeySummary(record),
          localRestore,
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      if (method === 'POST' && pathname === '/ssh-keys/import-local') {
        const body = await readJsonBody(req);
        const { imported, sync } = await sessionManager.importLocalSshKeys(body.items, {
          allowExternalPaths: false,
        });
        sendJson(res, 200, {
          ok: true,
          imported: imported.map(toSshKeySummary),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      if (method === 'POST' && pathname === '/ssh-keys') {
        const body = await readJsonBody(req);
        const { record, sync } = await sessionManager.upsertSshKey(body, null);
        sendJson(res, 201, {
          ok: true,
          item: toSshKeySummary(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      const sshKeyRestoreMatch = pathname.match(/^\/ssh-keys\/([A-Za-z0-9_-]+)\/restore$/);
      if (method === 'POST' && sshKeyRestoreMatch) {
        const body = await readJsonBody(req);
        const result = await sessionManager.restoreSshKey(sshKeyRestoreMatch[1], body);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      const sshKeyItemMatch = pathname.match(/^\/ssh-keys\/([A-Za-z0-9_-]+)$/);
      if (sshKeyItemMatch) {
        const id = sshKeyItemMatch[1];
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const { record, sync } = await sessionManager.upsertSshKey(body, id);
          sendJson(res, 200, {
            ok: true,
            item: toSshKeySummary(record),
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
        if (method === 'DELETE') {
          const { sync } = await sessionManager.deleteSshKey(id);
          sendJson(res, 200, {
            ok: true,
            id,
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
      }

      // GET /accounts
      if (method === 'GET' && pathname === '/accounts') {
        await sessionManager.ensureReady();
        const data = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, { ok: true, accounts: data.accounts.map(toAccountSummary) });
        return;
      }

      // POST /accounts (create)
      if (method === 'POST' && pathname === '/accounts') {
        const body = await readJsonBody(req);
        const { record, sync } = await sessionManager.upsertAccount(body, null);
        sendJson(res, 201, {
          ok: true,
          item: toAccountSummary(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // PATCH/PUT/DELETE /accounts/:id
      const accItemMatch = pathname.match(/^\/accounts\/([A-Za-z0-9_-]+)$/);
      if (accItemMatch) {
        const id = accItemMatch[1];
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const { record, sync } = await sessionManager.upsertAccount(body, id);
          sendJson(res, 200, {
            ok: true,
            item: toAccountSummary(record),
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
        if (method === 'DELETE') {
          const { sync } = await sessionManager.deleteAccount(id);
          sendJson(res, 200, {
            ok: true,
            id,
            sync,
            githubSync: sessionManager.getGitHubSyncSummary(),
          });
          return;
        }
      }

      // GET /audit | DELETE /audit
      if (method === 'GET' && pathname === '/audit') {
        const limit = Number(searchParams.get('limit')) || 100;
        sendJson(res, 200, { ok: true, audit: readAuditEntries(limit, storeOpts) });
        return;
      }
      if (method === 'DELETE' && pathname === '/audit') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        clearAuditEntries(storeOpts);
        sendJson(res, 200, { ok: true });
        return;
      }

      sendJson(res, 404, { ok: false, code: 'AUTH_ROUTE_NOT_FOUND', error: `Unknown route: ${method} ${pathname}` });
    } catch (err) {
      const status = err && typeof err.statusCode === 'number' ? err.statusCode : 500;
      sendJson(res, status, {
        ok: false,
        code: err?.code || 'AUTH_ERROR',
        error: err?.message || String(err),
        conflict: err?.code === 'AUTH_GITHUB_CONFLICT',
      });
    }
  };
}
