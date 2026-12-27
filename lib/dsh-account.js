/**
 * DSH Account integration bridge (`@deepseek-ai/dsh-deepseek-account`) and
 * DSH-account-scoped local seal root key management.
 *
 * ZERO-BOOT-COST:
 * - No network calls during plugin `apply(ctx)`.
 * - Resolves DSH account state lazily from `ctx.deepseekAccount` (local credential store read).
 * - Watches sign-out / session-expired / identity-change events to revoke in-memory vault keys immediately.
 * - NEVER exposes DSH session tokens to browser clients, logs, or audit entries.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hashTokenFingerprint } from './crypto.js';
import { resolveDataDir, resolveIdentityCachePath, resolveSealKeyPath } from './paths.js';

const HOST_CLIENT_META = Object.freeze({
  version: '0.3.0',
  locale: 'zh-CN',
  timezoneOffsetSeconds: -new Date().getTimezoneOffset() * 60,
});

const CREDENTIAL_SEAL_KEY = 'wgq-auth/local-seal-root';

function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function readIdentityCache(storeOpts = {}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveIdentityCachePath(dataDir);
  if (!fs.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeIdentityCache(cache, storeOpts = {}) {
  try {
    const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
    const file = resolveIdentityCachePath(dataDir);
    // Keep only the latest 8 cached session fingerprints (strictly non-secret profile metadata)
    const entries = Object.entries(cache || {})
      .filter(([, v]) => v && typeof v === 'object')
      .sort((a, b) => String(b[1].updatedAt || '').localeCompare(String(a[1].updatedAt || '')))
      .slice(0, 8);
    atomicWriteJson(file, Object.fromEntries(entries));
  } catch {
    // Non-fatal cache write failure
  }
}

export function signedOutAccountSnapshot({ available = true, reason = '' } = {}) {
  return {
    available: Boolean(available),
    signedIn: false,
    status: available ? 'signed-out' : 'unavailable',
    accountKey: '',
    userId: null,
    name: null,
    contact: null,
    avatarUrl: null,
    origin: '',
    reason: String(reason || ''),
  };
}

/**
 * Resolve or initialize the 32-byte machine seal root key used ONLY to wrap
 * DSH-account-bound local secrets (`secrets.enc.json`).
 * Prefers official DSH `ctx.credentials` when mounted; falls back to 0600 file.
 */
export async function resolveSealRootKey(ctx, storeOpts = {}) {
  const credentials = typeof ctx?.get === 'function' ? ctx.get('credentials') : ctx?.credentials;
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveSealKeyPath(dataDir);

  // 1. Try DSH credentials store first
  if (credentials && typeof credentials.readRecord === 'function') {
    try {
      const rec = await credentials.readRecord(CREDENTIAL_SEAL_KEY);
      const b64 = rec?.kind === 'grant' ? rec?.payload?.keyB64 : '';
      if (typeof b64 === 'string' && b64) {
        const buf = Buffer.from(b64, 'base64');
        if (buf.length === 32) return buf;
      }
    } catch {
      // fall through to file/generate
    }
  }

  // 2. Try local 0600 seal key file
  if (fs.existsSync(file)) {
    try {
      const raw = fs.readFileSync(file, 'utf8').trim();
      const buf = Buffer.from(raw, 'base64');
      if (buf.length === 32) {
        // Mirror into DSH credentials store if available
        if (credentials && typeof credentials.modifyRecord === 'function') {
          try {
            await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, async (cur) => (
              cur ? undefined : { kind: 'grant', payload: { version: 1, keyB64: raw } }
            ));
          } catch {
            // best effort
          }
        }
        return buf;
      }
    } catch {
      // regenerate below if unreadable
    }
  }

  // 3. Generate fresh 32-byte CSPRNG seal root key
  const fresh = crypto.randomBytes(32);
  const b64 = fresh.toString('base64');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, `${b64}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);

  if (credentials && typeof credentials.modifyRecord === 'function') {
    try {
      await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, async (cur) => (
        cur ? undefined : { kind: 'grant', payload: { version: 1, keyB64: b64 } }
      ));
    } catch {
      // best effort
    }
  }

  return fresh;
}

export class DshAccountBridge {
  constructor(ctx, options = {}) {
    this.ctx = ctx || {};
    this.storeOpts = options.storeOpts || {};
    this._injectedAccount = options.accountService || null;
    this._scopedCtx = null;
    this._disposed = false;
    this._watchAbort = null;
    this._watching = false;
    this._listeners = new Set();
    this._eventDisposers = [];
    this._lastSnapshot = signedOutAccountSnapshot({ available: Boolean(this._resolveAccountService()) });
    this._profileAttemptedFingerprints = new Set();

    this._attachHostWatchers();
  }

  _resolveAccountService() {
    if (this._injectedAccount) return this._injectedAccount;
    if (typeof this.ctx?.get === 'function') {
      const direct = this.ctx.get('deepseekAccount');
      if (direct && typeof direct.getState === 'function') return direct;
    }
    if (this.ctx?.deepseekAccount && typeof this.ctx.deepseekAccount.getState === 'function') {
      return this.ctx.deepseekAccount;
    }
    if (this._scopedCtx && typeof this._scopedCtx.get === 'function') {
      const scoped = this._scopedCtx.get('deepseekAccount');
      if (scoped && typeof scoped.getState === 'function') return scoped;
    }
    return null;
  }

  _attachHostWatchers() {
    const ctx = this.ctx;
    if (!ctx || typeof ctx !== 'object') return;

    if (typeof ctx.on === 'function') {
      const onSignedOut = () => {
        const snap = signedOutAccountSnapshot({ available: true, reason: 'signed-out' });
        this._lastSnapshot = snap;
        this._notify('signed-out', snap);
      };
      const onExpired = () => {
        const snap = signedOutAccountSnapshot({ available: true, reason: 'session-expired' });
        this._lastSnapshot = snap;
        this._notify('session-expired', snap);
      };
      try {
        const d1 = ctx.on('deepseek-account/signed-out', onSignedOut);
        if (typeof d1 === 'function') this._eventDisposers.push(d1);
        const d2 = ctx.on('deepseek-account/session-expired', onExpired);
        if (typeof d2 === 'function') this._eventDisposers.push(d2);
      } catch {
        // ignore if mock ctx doesn't implement typed events
      }
    }

    if (typeof ctx.inject === 'function') {
      try {
        ctx.inject(['deepseekAccount'], (scoped) => {
          this._scopedCtx = scoped;
          this._startAccountStream();
        });
      } catch {
        // Non-web / headless profiles may not mount deepseekAccount
      }
    } else if (this._resolveAccountService()) {
      this._startAccountStream();
    }
  }

  _startAccountStream() {
    if (this._disposed || this._watching) return;
    const svc = this._resolveAccountService();
    if (!svc || typeof svc.watch !== 'function') return;

    this._watching = true;
    this._watchAbort = new AbortController();
    const signal = this._watchAbort.signal;

    void (async () => {
      try {
        const iter = svc.watch(signal, true);
        for await (const frame of iter) {
          if (this._disposed || signal.aborted) break;
          const snap = await this.refresh({ fetchProfile: false });
          this._notify(frame?.type || 'snapshot', snap);
        }
      } catch {
        // AbortError or disposal ends the stream cleanly
      } finally {
        this._watching = false;
      }
    })();
  }

  _notify(reason, snapshot) {
    for (const fn of this._listeners) {
      try {
        fn({ reason, snapshot });
      } catch {
        // isolate subscriber errors
      }
    }
  }

  subscribe(listener) {
    if (typeof listener !== 'function') return () => {};
    this._listeners.add(listener);
    if (!this._watching && this._resolveAccountService()) {
      this._startAccountStream();
    }
    return () => {
      this._listeners.delete(listener);
    };
  }

  getCachedSnapshot() {
    return this._lastSnapshot;
  }

  /**
   * Resolve live DSH account status from `ctx.deepseekAccount`.
   * - `fetchProfile: false` (default): strictly local reads, zero network I/O.
   * - `fetchProfile: true`: lazily queries `deepseekAccount.getProfile()` when needed to populate
   *   stable `userId`, display `name`, masked `contact`, and `avatarUrl`.
   */
  async refresh({ fetchProfile = false } = {}) {
    const svc = this._resolveAccountService();
    if (!svc) {
      const snap = signedOutAccountSnapshot({ available: false, reason: 'service-unavailable' });
      this._lastSnapshot = snap;
      return snap;
    }

    let state;
    try {
      state = await svc.getState();
    } catch {
      const snap = signedOutAccountSnapshot({ available: true, reason: 'state-error' });
      this._lastSnapshot = snap;
      return snap;
    }

    if (!state || state.status !== 'credential-stored') {
      const snap = signedOutAccountSnapshot({ available: true, reason: 'signed-out' });
      this._lastSnapshot = snap;
      return snap;
    }

    let session = null;
    if (typeof svc.getPlatformSession === 'function') {
      try {
        session = await svc.getPlatformSession();
      } catch {
        session = null;
      }
    }

    const origin = String(session?.origin || 'https://platform.deepseek.com');
    const tokenFp = session?.token ? hashTokenFingerprint(session.token) : '';
    const cache = readIdentityCache(this.storeOpts);
    const cached = tokenFp && cache[tokenFp] ? cache[tokenFp] : null;

    let userId = session?.userId || cached?.userId || null;
    let name = cached?.name || null;
    let contact = cached?.contact || null;
    let avatarUrl = cached?.avatarUrl || null;

    const shouldFetchProfile = fetchProfile
      && typeof svc.getProfile === 'function'
      && (!userId || !name || !this._profileAttemptedFingerprints.has(tokenFp));

    if (shouldFetchProfile) {
      if (tokenFp) this._profileAttemptedFingerprints.add(tokenFp);
      try {
        const res = await svc.getProfile(HOST_CLIENT_META);
        if (res === null) {
          // Account signed out or expired during profile read
          const snap = signedOutAccountSnapshot({ available: true, reason: 'session-expired' });
          this._lastSnapshot = snap;
          return snap;
        }
        if (res && res.status === 'ready' && res.value) {
          userId = res.value.id || userId || null;
          name = res.value.name || null;
          contact = res.value.contact || null;
          avatarUrl = res.value.avatarUrl || null;
          if (tokenFp) {
            cache[tokenFp] = {
              userId,
              name,
              contact,
              avatarUrl,
              origin,
              fallbackKey: cached?.fallbackKey || '',
              updatedAt: new Date().toISOString(),
            };
            writeIdentityCache(cache, this.storeOpts);
          }
        }
      } catch {
        // Offline or transient Platform error: keep signed-in status using cached/fallback identity
      }
    }

    let fallbackKey = cached?.fallbackKey || '';
    let accountKey = '';
    if (userId) {
      accountKey = `dsh:${origin}:${userId}`;
    } else {
      let deviceId = '';
      if (typeof svc.getDeviceIdentity === 'function') {
        try {
          const dev = await svc.getDeviceIdentity();
          if (dev?.userId) {
            userId = dev.userId;
            accountKey = `dsh:${origin}:${userId}`;
          }
          deviceId = dev?.deviceId || '';
        } catch {
          // ignore
        }
      }
      if (!accountKey) {
        fallbackKey = fallbackKey || `dsh-local:${origin}:${deviceId || tokenFp.slice(0, 16) || 'default'}`;
        accountKey = fallbackKey;
        if (tokenFp) {
          cache[tokenFp] = {
            ...(cached || {}),
            origin,
            fallbackKey,
            updatedAt: new Date().toISOString(),
          };
          writeIdentityCache(cache, this.storeOpts);
        }
      }
    }

    const snap = {
      available: true,
      signedIn: true,
      status: 'credential-stored',
      accountKey,
      previousFallbackKey: userId && fallbackKey && fallbackKey !== accountKey ? fallbackKey : '',
      userId: userId || null,
      name: name || null,
      contact: contact || null,
      avatarUrl: avatarUrl || null,
      origin,
      reason: '',
    };
    this._lastSnapshot = snap;
    return snap;
  }

  dispose() {
    this._disposed = true;
    if (this._watchAbort) {
      try { this._watchAbort.abort(); } catch {}
      this._watchAbort = null;
    }
    for (const d of this._eventDisposers) {
      try { d(); } catch {}
    }
    this._eventDisposers = [];
    this._listeners.clear();
  }
}
