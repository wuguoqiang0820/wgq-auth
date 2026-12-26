/**
 * Official DSH Web admission gate (fail-closed).
 * Mirrors `ctx.connection.admit({ headers })` so self-registered `/auth/api/*`
 * routes never bypass DSH browser session authentication or Host/Origin checks.
 */

const connectionWatchers = new WeakMap();

function asHandle(value) {
  if (!value || typeof value !== 'object') return undefined;
  return typeof value.admit === 'function' ? value : undefined;
}

export function attachConnectionWatcher(ctx) {
  if (!ctx || typeof ctx !== 'object') return;
  if (connectionWatchers.has(ctx)) return;
  const state = { scoped: undefined };
  connectionWatchers.set(ctx, state);
  if (typeof ctx.inject === 'function') {
    try {
      ctx.inject(['connection'], (scoped) => {
        state.scoped = scoped;
      });
    } catch {
      // Headless / non-web profiles may not provide `connection`.
    }
  }
}

export function resolveConnectionHandle(ctx) {
  if (!ctx || typeof ctx !== 'object') return undefined;
  if (typeof ctx.get === 'function') {
    const direct = asHandle(ctx.get('connection'));
    if (direct) return direct;
  }
  const watched = connectionWatchers.get(ctx)?.scoped;
  if (watched && typeof watched.get === 'function') {
    return asHandle(watched.get('connection'));
  }
  return undefined;
}

export function admitRequest(handle, headers) {
  if (!handle || typeof handle.admit !== 'function') {
    return { ok: false, unavailable: true };
  }
  try {
    const result = handle.admit({ headers });
    if (result && typeof result === 'object' && 'rejection' in result) {
      const code = result.rejection === 401 ? 401 : 403;
      return { ok: false, rejected: code };
    }
    if (result && typeof result === 'object' && 'peer' in result) {
      return { ok: true, peer: result.peer };
    }
    return { ok: false, unavailable: true };
  } catch {
    return { ok: false, unavailable: true };
  }
}
