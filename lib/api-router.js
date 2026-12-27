/**
 * Lazy HTTP router mounted on DSH `ctx.webServer` at prefix `/auth/api`.
 * Every request is fail-closed gated by official DSH Web admission (`ctx.connection.admit`),
 * and all vault/settings/GitHub routes require an active signed-in DSH account.
 *
 * Security invariant: NO endpoint under `/auth/api` ever returns saved plaintext passwords,
 * private keys, passphrases, tokens, GitHub PATs, vault encryption passphrases, or DSH auth tokens.
 */
import { admitRequest, resolveConnectionHandle } from './admission.js';
import { clearAuditEntries, readAuditEntries } from './audit-log.js';
import { generateStrongPassphrase } from './crypto.js';
import { discoverLocalSshConfigHosts, probeSshConnection } from './ssh-probe.js';
import { toAccountSummary, toSshHostSummary } from './vault-store.js';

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
  const discoverConfigImpl = deps.discoverLocalSshConfigHosts || discoverLocalSshConfigHosts;
  const storeOpts = sessionManager.storeOpts;

  function buildOverviewPayload() {
    const status = sessionManager.getStatus();
    const unlocked = status.unlocked;
    const signedIn = Boolean(status.dshAccount?.signedIn);
    const data = unlocked ? sessionManager.getVaultDataSnapshot() : null;
    const audit = signedIn ? readAuditEntries(60, storeOpts) : [];
    return {
      ok: true,
      status,
      dshAccount: sessionManager.getDshAccountInfo(),
      githubSync: signedIn ? sessionManager.getGitHubSyncSummary() : null,
      sshHosts: data ? data.sshHosts.map(toSshHostSummary) : [],
      accounts: data ? data.accounts.map(toAccountSummary) : [],
      audit,
      legacyVault: signedIn ? sessionManager.getLegacyVaultInfo() : { available: false },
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
          authMode: 'dsh-account',
        });
        return;
      }

      // GET /status (or /overview)
      if (method === 'GET' && (pathname === '/status' || pathname === '/overview')) {
        const fetchProfile = searchParams.get('profile') !== '0';
        await sessionManager.refreshDshAccount({ fetchProfile, autoAuthorize: true });
        sendJson(res, 200, buildOverviewPayload());
        return;
      }

      // POST /auth/authorize — explicit DSH account verification & vault authorization
      if (method === 'POST' && (pathname === '/auth/authorize' || pathname === '/vault/unlock')) {
        const body = await readJsonBody(req);
        await sessionManager.authorizeWithDshAccount();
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

      // POST /auth/lock (alias POST /vault/lock) — pause authorization & zero in-memory keys
      if (method === 'POST' && (pathname === '/auth/lock' || pathname === '/vault/lock')) {
        sessionManager.requireDshSignedIn();
        const status = sessionManager.lock('manual');
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // GET /github/config
      if (method === 'GET' && pathname === '/github/config') {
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

        // When pulling from an existing remote vault with a newly entered passphrase,
        // verify & decrypt remote BEFORE persisting that passphrase locally so a typo never desyncs local vault.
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

      // POST /github/generate-passphrase — generate CSPRNG candidate strong passphrase (not persisted until user saves)
      if (method === 'POST' && pathname === '/github/generate-passphrase') {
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

      // POST /vault/import-legacy — migrate old v1 master-password vault into current DSH+GitHub vault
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
        const data = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, { ok: true, sshHosts: data.sshHosts.map(toSshHostSummary) });
        return;
      }

      // POST /ssh (create)
      if (method === 'POST' && pathname === '/ssh') {
        const body = await readJsonBody(req);
        const { record, sync } = await sessionManager.upsertSshHost(body, null);
        sendJson(res, 201, {
          ok: true,
          item: toSshHostSummary(record),
          sync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // GET /ssh/import-config (preview local ~/.ssh/config)
      if (method === 'GET' && pathname === '/ssh/import-config') {
        sessionManager.requireUnlocked();
        const discovered = discoverConfigImpl({ homeDir: storeOpts.homeDir });
        sendJson(res, 200, { ok: true, ...discovered });
        return;
      }

      // POST /ssh/import-config (import selected candidates)
      if (method === 'POST' && pathname === '/ssh/import-config') {
        sessionManager.requireUnlocked();
        const body = await readJsonBody(req);
        const items = Array.isArray(body.items) ? body.items : [];
        const imported = [];
        let lastSync = null;
        for (const cand of items) {
          if (!cand || !cand.host) continue;
          const { record, sync } = await sessionManager.upsertSshHost({
            name: cand.name,
            host: cand.host,
            port: cand.port,
            user: cand.user,
            keyPath: cand.keyPath,
            useAgent: cand.useAgent,
            tags: ['ssh-config'],
            note: '从 ~/.ssh/config 导入',
          }, null);
          imported.push(toSshHostSummary(record));
          lastSync = sync;
        }
        sendJson(res, 200, {
          ok: true,
          imported,
          sync: lastSync,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
        return;
      }

      // POST /ssh/probe-draft (test unsaved SSH form fields before saving)
      if (method === 'POST' && pathname === '/ssh/probe-draft') {
        sessionManager.requireUnlocked();
        const body = await readJsonBody(req);
        const result = await probeImpl({
          host: String(body.host || '').trim(),
          port: Number(body.port) || 22,
          user: String(body.user || 'root').trim() || 'root',
          password: body.password ? String(body.password) : undefined,
          privateKey: body.privateKey ? String(body.privateKey) : undefined,
          keyPath: body.keyPath ? String(body.keyPath).trim() : undefined,
          passphrase: body.passphrase ? String(body.passphrase) : undefined,
          useAgent: Boolean(body.useAgent),
          insecureIgnoreHostKey: Boolean(body.insecureIgnoreHostKey),
        }, { homeDir: storeOpts.homeDir });
        sendJson(res, 200, { ok: true, result });
        return;
      }

      // SSH item routes: POST /ssh/:id/test
      const sshTestMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)\/test$/);
      if (method === 'POST' && sshTestMatch) {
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
          item: updated ? toSshHostSummary(updated) : null,
          githubSync: sessionManager.getGitHubSyncSummary(),
        });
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
            item: toSshHostSummary(record),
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

      // GET /accounts
      if (method === 'GET' && pathname === '/accounts') {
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
        sessionManager.requireDshSignedIn();
        const limit = Number(searchParams.get('limit')) || 100;
        sendJson(res, 200, { ok: true, audit: readAuditEntries(limit, storeOpts) });
        return;
      }
      if (method === 'DELETE' && pathname === '/audit') {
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
