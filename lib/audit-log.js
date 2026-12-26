import fs from 'node:fs';
import path from 'node:path';
import { resolveAuditPath, resolveDataDir } from './paths.js';

const MAX_AUDIT_BYTES = 2 * 1024 * 1024;
const KEEP_RECENT_LINES = 800;

function sanitizeStr(val, maxLen = 160) {
  return String(val ?? '').replace(/[\r\n\0]/g, ' ').trim().slice(0, maxLen);
}

/**
 * Append a strictly allowlisted audit entry (never stores secrets).
 */
export function appendAuditEntry(entry, opts = {}) {
  try {
    const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
    const file = resolveAuditPath(dataDir);
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });

    const record = {
      ts: new Date().toISOString(),
      action: sanitizeStr(entry.action, 64),
      consumer: sanitizeStr(entry.consumer || '@wgq/dsh-auth', 120),
      purpose: sanitizeStr(entry.purpose || '', 120),
      origin: entry.origin === 'agent' ? 'agent' : 'ui',
      profileKind: sanitizeStr(entry.profileKind || '', 32),
      profileId: sanitizeStr(entry.profileId || '', 64),
      profileName: sanitizeStr(entry.profileName || '', 120),
      ok: Boolean(entry.ok),
      errorCode: sanitizeStr(entry.errorCode || '', 64),
    };

    fs.appendFileSync(file, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });

    const stat = fs.statSync(file);
    if (stat.size > MAX_AUDIT_BYTES) {
      const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
      const kept = lines.slice(-KEEP_RECENT_LINES).join('\n') + '\n';
      const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
      fs.writeFileSync(tmp, kept, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, file);
    }
    return record;
  } catch {
    return null;
  }
}

export function readAuditEntries(limit = 80, opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveAuditPath(dataDir);
  if (!fs.existsSync(file)) return [];
  try {
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!raw) return [];
    const lines = raw.split('\n');
    const parsed = [];
    for (let i = lines.length - 1; i >= 0 && parsed.length < Math.min(Math.max(Number(limit) || 80, 1), 500); i -= 1) {
      try {
        const item = JSON.parse(lines[i]);
        if (item && typeof item === 'object') parsed.push(item);
      } catch {
        // skip malformed line
      }
    }
    return parsed;
  } catch {
    return [];
  }
}

export function clearAuditEntries(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const file = resolveAuditPath(dataDir);
  if (!fs.existsSync(file)) return;
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, '', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}
