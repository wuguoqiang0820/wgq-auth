/**
 * Lazy HTTP router mounted on DSH `ctx.webServer` at prefix `/auth/api`.
 * Every request is fail-closed gated by official DSH Web admission.
 *
 * Security invariant: NO endpoint under `/auth/api` ever returns plaintext passwords,
 * private keys, passphrases, tokens, or master keys.
 */
import { admitRequest, resolveConnectionHandle } from './admission.js';
import { clearAuditEntries, readAuditEntries } from './audit-log.js';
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
        });
        return;
      }

      // GET /status (or /overview)
      if (method === 'GET' && (pathname === '/status' || pathname === '/overview')) {
        const status = sessionManager.getStatus();
        const unlocked = status.unlocked;
        const data = unlocked ? sessionManager.getVaultDataSnapshot() : null;
        const audit = readAuditEntries(50, storeOpts);
        sendJson(res, 200, {
          ok: true,
          status,
          sshHosts: data ? data.sshHosts.map(toSshHostSummary) : [],
          accounts: data ? data.accounts.map(toAccountSummary) : [],
          audit,
        });
        return;
      }

      // POST /vault/init
      if (method === 'POST' && pathname === '/vault/init') {
        const body = await readJsonBody(req);
        const status = await sessionManager.initVault(body.masterPassword);
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // POST /vault/unlock
      if (method === 'POST' && pathname === '/vault/unlock') {
        const body = await readJsonBody(req);
        const status = await sessionManager.unlock(body.masterPassword);
        const data = sessionManager.getVaultDataSnapshot();
        sendJson(res, 200, {
          ok: true,
          status,
          sshHosts: data.sshHosts.map(toSshHostSummary),
          accounts: data.accounts.map(toAccountSummary),
        });
        return;
      }

      // POST /vault/lock
      if (method === 'POST' && pathname === '/vault/lock') {
        const status = sessionManager.lock('manual');
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // POST /vault/change-password
      if (method === 'POST' && pathname === '/vault/change-password') {
        const body = await readJsonBody(req);
        const status = await sessionManager.changeMasterPassword(body.currentPassword, body.newPassword);
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // PATCH /policy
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
        const created = sessionManager.upsertSshHost(body, null);
        sendJson(res, 201, { ok: true, item: toSshHostSummary(created) });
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
        for (const cand of items) {
          if (!cand || !cand.host) continue;
          const rec = sessionManager.upsertSshHost({
            name: cand.name,
            host: cand.host,
            port: cand.port,
            user: cand.user,
            keyPath: cand.keyPath,
            useAgent: cand.useAgent,
            tags: ['ssh-config'],
            note: '从 ~/.ssh/config 导入',
          }, null);
          imported.push(toSshHostSummary(rec));
        }
        sendJson(res, 200, { ok: true, imported });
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

      // SSH item routes: PATCH/DELETE /ssh/:id, POST /ssh/:id/test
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
        });
        return;
      }

      const sshItemMatch = pathname.match(/^\/ssh\/([A-Za-z0-9_-]+)$/);
      if (sshItemMatch) {
        const id = sshItemMatch[1];
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const updated = sessionManager.upsertSshHost(body, id);
          sendJson(res, 200, { ok: true, item: toSshHostSummary(updated) });
          return;
        }
        if (method === 'DELETE') {
          sessionManager.deleteSshHost(id);
          sendJson(res, 200, { ok: true, id });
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
        const created = sessionManager.upsertAccount(body, null);
        sendJson(res, 201, { ok: true, item: toAccountSummary(created) });
        return;
      }

      // PATCH/DELETE /accounts/:id
      const accItemMatch = pathname.match(/^\/accounts\/([A-Za-z0-9_-]+)$/);
      if (accItemMatch) {
        const id = accItemMatch[1];
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const updated = sessionManager.upsertAccount(body, id);
          sendJson(res, 200, { ok: true, item: toAccountSummary(updated) });
          return;
        }
        if (method === 'DELETE') {
          sessionManager.deleteAccount(id);
          sendJson(res, 200, { ok: true, id });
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
      });
    }
  };
}
