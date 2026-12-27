/**
 * @wgq/dsh-auth — DSH Host entry (Cordis plugin).
 *
 * ZERO-BOOT-COST DESIGN:
 * - No subprocesses, no remote GitHub requests, no network probes during `apply(ctx)`.
 * - Authenticates entry & vault authorization via the official DSH Account (`ctx.deepseekAccount`).
 * - Stores encrypted credential vaults inside a verified PRIVATE GitHub repository using
 *   strong encryption (scrypt N=65536 + HKDF-SHA256 + AES-256-GCM + AAD), with Magpie-style
 *   in-panel GitHub repository & Token authorization settings.
 * - Synchronously registers the decoupled Cordis service `wgqAuth` (`ctx.provide('wgqAuth', service)`),
 *   so consumer plugins can lazily probe `ctx.get('wgqAuth')` with zero hard dependencies.
 * - Automatically zeros in-memory keys on DSH sign-out, expiry, account switch, or plugin disposal.
 */
import { attachConnectionWatcher } from './lib/admission.js';
import { API_PREFIX, createAuthApiHandler } from './lib/api-router.js';
import { DshAccountBridge } from './lib/dsh-account.js';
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

  const storeOpts = {
    dataDir: config?.dataDir || undefined,
  };

  const dshAccountBridge = new DshAccountBridge(ctx, {
    storeOpts,
    accountService: config?.accountService || undefined,
  });

  const sessionManager = new VaultSessionManager({
    ctx,
    dataDir: config?.dataDir || undefined,
    dshAccountBridge,
    onStateChange: (status) => {
      safeEmit('wgq-auth/state-changed', {
        state: status.state,
        unlocked: status.unlocked,
        expiresAt: status.expiresAt,
        dshSignedIn: Boolean(status.dshAccount?.signedIn),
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

  // 2. Always zero in-memory keys and stop account watchers when plugin unloads or reloads
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      sessionManager.dispose();
      dshAccountBridge.dispose();
    }, 'wgq-auth: dispose vault session');
  }

  // 3. Lazily refresh local DSH account presence (zero network I/O) once deepseekAccount mounts
  if (typeof ctx.inject === 'function') {
    try {
      ctx.inject(['deepseekAccount'], () => {
        void sessionManager.refreshDshAccount({ fetchProfile: false, autoAuthorize: true }).catch(() => {});
      });
    } catch {
      // ignore on profiles without deepseekAccount
    }
  } else if (config?.accountService || ctx?.deepseekAccount) {
    queueMicrotask(() => {
      void sessionManager.refreshDshAccount({ fetchProfile: false, autoAuthorize: true }).catch(() => {});
    });
  }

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
