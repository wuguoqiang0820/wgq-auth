import { toAccountSummary, toSshHostSummary } from './vault-store.js';

function normalizeList(input) {
  if (!input) return [];
  if (Array.isArray(input)) return input.map((v) => String(v || '').trim()).filter(Boolean);
  return [String(input).trim()].filter(Boolean);
}

export function extractEndpointHost(endpoint) {
  const raw = String(endpoint || '').trim();
  if (!raw) return '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return raw.split(':')[0].toLowerCase();
  }
}

export function isConsumerAllowed(allowedConsumers, consumer) {
  if (!Array.isArray(allowedConsumers) || allowedConsumers.length === 0) return true;
  if (!consumer) return false;
  return allowedConsumers.includes(consumer);
}

/**
 * Filter and rank multiple SSH hosts for consumer plugins.
 * Any entry meeting the caller's constraints is selectable.
 */
export function matchSshHosts(records = [], query = {}, sshKeys = []) {
  const consumer = String(query.consumer || '').trim();
  const wantTags = normalizeList(query.tags).map((t) => t.toLowerCase());
  const wantAuthMethods = normalizeList(query.authMethods);
  const wantHost = String(query.host || '').trim().toLowerCase();
  const strictHost = Boolean(query.strictHost);
  const requireSudo = Boolean(query.requireSudo);
  const includeIncompatible = Boolean(query.includeIncompatible);

  const items = [];
  for (const rec of records) {
    const summary = toSshHostSummary(rec, sshKeys);
    const reasons = [];

    if (consumer && !isConsumerAllowed(summary.allowedConsumers, consumer)) {
      reasons.push('不在允许插件白名单中');
    }

    if (wantAuthMethods.length > 0) {
      const okAuth = summary.authMethods.some((m) => wantAuthMethods.includes(m));
      if (!okAuth) {
        reasons.push(`缺少指定认证方式 (${wantAuthMethods.join('/')})`);
      }
    }

    if (requireSudo && summary.user !== 'root' && !summary.hasSudoPassword) {
      reasons.push('非 root 且未配置 sudo 密码');
    }

    if (wantTags.length > 0) {
      const recTags = new Set(summary.tags.map((t) => t.toLowerCase()));
      const missing = wantTags.filter((t) => !recTags.has(t));
      if (missing.length > 0) {
        reasons.push(`缺少标签: ${missing.join(', ')}`);
      }
    }

    const hostExact = Boolean(wantHost && summary.host.toLowerCase() === wantHost);
    if (strictHost && wantHost && !hostExact) {
      reasons.push('主机地址不匹配');
    }

    const compatible = reasons.length === 0;
    if (!compatible && !includeIncompatible) continue;

    let matchRank = 0;
    if (compatible) matchRank += 1000;
    if (hostExact) matchRank += 200;
    if (summary.isDefault) matchRank += 100;
    if (summary.lastTestOk === true) matchRank += 30;
    if (summary.authMethods.length > 0) matchRank += 10;

    items.push({
      ...summary,
      compatible,
      matchRank,
      incompatibleReason: reasons.join('；'),
    });
  }

  items.sort((a, b) => {
    if (b.matchRank !== a.matchRank) return b.matchRank - a.matchRank;
    return a.name.localeCompare(b.name);
  });
  return items;
}

/**
 * Filter and rank multiple generic/service accounts.
 * Core rule: any account (exact service, generic, or other compatible when strictService=false)
 * whose present fields satisfy `requireFields` is selectable for login.
 */
export function matchAccounts(records = [], query = {}) {
  const consumer = String(query.consumer || '').trim();
  const wantService = String(query.service || '').trim().toLowerCase();
  const strictService = Boolean(query.strictService);
  const requireFields = normalizeList(query.requireFields);
  const wantTags = normalizeList(query.tags).map((t) => t.toLowerCase());
  const wantEndpointHost = extractEndpointHost(query.endpointHost || query.endpoint || '');
  const includeIncompatible = Boolean(query.includeIncompatible);

  const items = [];
  for (const rec of records) {
    const summary = toAccountSummary(rec);
    const reasons = [];

    if (consumer && !isConsumerAllowed(summary.allowedConsumers, consumer)) {
      reasons.push('不在允许插件白名单中');
    }

    if (requireFields.length > 0) {
      const missing = requireFields.filter((f) => !summary.fieldsPresent.includes(f));
      if (missing.length > 0) {
        reasons.push(`缺少必需字段: ${missing.join(', ')}`);
      }
    }

    if (wantTags.length > 0) {
      const recTags = new Set(summary.tags.map((t) => t.toLowerCase()));
      const missing = wantTags.filter((t) => !recTags.has(t));
      if (missing.length > 0) {
        reasons.push(`缺少标签: ${missing.join(', ')}`);
      }
    }

    const recService = String(summary.service || 'generic').toLowerCase();
    let matchTier = 'generic-compatible';
    let tierRank = 200;

    if (wantService) {
      if (recService === wantService) {
        matchTier = 'exact-service';
        tierRank = 300;
      } else if (recService === 'generic') {
        matchTier = 'generic-compatible';
        tierRank = 200;
      } else if (!strictService) {
        matchTier = 'other-compatible';
        tierRank = 100;
      } else {
        reasons.push(`服务类型不匹配 (${recService} ≠ ${wantService})`);
      }
    } else if (recService !== 'generic') {
      matchTier = 'exact-service';
      tierRank = 250;
    }

    const compatible = reasons.length === 0;
    if (!compatible) {
      matchTier = 'incompatible';
      tierRank = 0;
      if (!includeIncompatible) continue;
    }

    const recHost = extractEndpointHost(summary.endpoint);
    const endpointHit = Boolean(wantEndpointHost && recHost && recHost === wantEndpointHost);

    let matchRank = compatible ? 1000 + tierRank : 0;
    if (endpointHit) matchRank += 120;
    if (summary.isDefault) matchRank += 60;

    items.push({
      ...summary,
      compatible,
      matchTier,
      matchRank,
      incompatibleReason: reasons.join('；'),
    });
  }

  items.sort((a, b) => {
    if (b.matchRank !== a.matchRank) return b.matchRank - a.matchRank;
    return a.name.localeCompare(b.name);
  });
  return items;
}
