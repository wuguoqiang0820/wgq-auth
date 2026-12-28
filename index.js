/**
 * @wgq/dsh-auth — DSH Host entry (Cordis plugin).
 *
 * ZERO-BOOT-COST & LOGIN-FREE DESIGN:
 * - No subprocesses, no remote GitHub requests, no network probes during `apply(ctx)`.
 * - No extra plugin login gate: just configure your GitHub Private Repository, PAT Token,
 *   and strong encryption passphrase (Magpie-style) to enable strong-encrypted cloud storage,
 *   cross-plugin injection (`wgqAuth` v1), and one-click DSH environment restore.
 * - Synchronously registers the decoupled Cordis service `wgqAuth` (`ctx.provide('wgqAuth', service)`),
 *   so consumer plugins can lazily probe `ctx.get('wgqAuth')` with zero hard dependencies.
 * - Automatically zeros in-memory keys on plugin disposal.
 */
import { attachConnectionWatcher } from './lib/admission.js';
import { API_PREFIX, createAuthApiHandler } from './lib/api-router.js';
import { createWgqAuthService, SERVICE_NAME } from './lib/service.js';
import { VaultSessionManager } from './lib/session-manager.js';

export const name = '@wgq/dsh-auth';
export const provide = [SERVICE_NAME];

export function apply(ctx, config = {}) {
  attachConnectionWatcher(ctx);

  const safeEmit = (eventName, payload) => {
    try {
      if (typeof ctx.emit === 'function') {
        ctx.emit(eventName, payload);
      }
    } catch {
      // isolate event listener failures
    }
  };

  const sessionManager = new VaultSessionManager({
    ctx,
    dataDir: config?.dataDir || undefined,
    dshHome: config?.dshHome || undefined,
    onStateChange: (status) => {
      safeEmit('wgq-auth/state-changed', {
        state: status.state,
        unlocked: status.unlocked,
        expiresAt: status.expiresAt,
      });
    },
    onInventoryChange: (detail) => {
      safeEmit('wgq-auth/inventory-changed', detail);
    },
  });

  const authService = createWgqAuthService(sessionManager);

  // 1. Provide decoupled Cordis service (`ctx.get('wgqAuth')` / `ctx.inject(['wgqAuth'], ...)`)
  if (typeof ctx.provide === 'function') {
    const disposeProvide = ctx.provide(SERVICE_NAME, authService);
    if (typeof ctx.effect === 'function') {
      ctx.effect(() => () => {
        if (typeof disposeProvide === 'function') disposeProvide();
      }, 'wgq-auth: provide wgqAuth');
    }
  } else if (ctx && typeof ctx === 'object') {
    ctx[SERVICE_NAME] = authService;
  }

  // 2. Always zero in-memory keys when plugin unloads or reloads
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      sessionManager.dispose();
    }, 'wgq-auth: dispose vault session');
  }

  // 3. Warm local encrypted workspace asynchronously (zero network I/O) so consumer plugins see wgqAuth ready immediately
  queueMicrotask(() => {
    void sessionManager.ensureReady().catch(() => {});
  });

  // 4. Lazily attach HTTP management API on webServer (non-blocking)
  const registerWeb = (targetCtx) => {
    const webServer = typeof targetCtx.get === 'function' ? targetCtx.get('webServer') : targetCtx.webServer;
    if (!webServer || typeof webServer.register !== 'function') return;

    const handler = createAuthApiHandler(ctx, sessionManager, authService);
    targetCtx.effect(() => {
      let dispose;
      try {
        dispose = webServer.register({
          kind: 'prefix',
          path: API_PREFIX,
          auth: 'required',
          handler,
        });
      } catch (err) {
        console.warn('[wgq-auth] failed to register web route:', err?.message || err);
        return undefined;
      }
      return () => {
        if (typeof dispose === 'function') dispose();
      };
    }, 'wgq-auth: web api route');
  };

  if (typeof ctx.inject === 'function') {
    ctx.inject(['webServer'], (scoped) => {
      registerWeb(scoped);
    });
  } else {
    registerWeb(ctx);
  }
}
