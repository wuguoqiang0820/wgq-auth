import { appendAuditEntry } from './audit-log.js';
import { createAuthError, withTempKeyFile } from './crypto.js';
import { isConsumerAllowed, matchAccounts, matchSshHosts } from './matcher.js';
import { probeSshConnection } from './ssh-probe.js';
import { resolveEffectiveSshHost, toSshKeySummary } from './vault-store.js';

export const SERVICE_NAME = 'wgqAuth';
export const CONTRACT_VERSION = 1;

function normalizeConsumerMeta(meta = {}) {
  const consumer = String(meta?.consumer || 'unknown').trim().slice(0, 120) || 'unknown';
  const purpose = String(meta?.purpose || 'resolve').trim().slice(0, 120) || 'resolve';
  const origin = meta?.origin === 'agent' ? 'agent' : 'ui';
  return { consumer, purpose, origin };
}

/**
 * Create the Cordis `wgqAuth` service implementation exposed via `ctx.provide('wgqAuth', service)`.
 *
 * Security invariants:
 * - `getStatus()`, `listSshHosts()`, `listAccounts()` NEVER return secret fields.
 * - `resolveSshHost()` / `resolveAccount()` are Host-process-only, enforce active unlocked state,
 *   `origin` policy (agent denied by default), and per-entry `allowedConsumers`, and log every access.
 */
export function createWgqAuthService(sessionManager, deps = {}) {
  const probeImpl = deps.probeSshConnection || probeSshConnection;
  const storeOpts = sessionManager.storeOpts;

  function enforceOrigin(meta, profileKind, profileId, profileName = '') {
    if (meta.origin === 'agent') {
      const policy = sessionManager.getPolicy();
      if (!policy.allowAgentResolve) {
        appendAuditEntry({
          action: `${profileKind}.resolve`,
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          profileKind,
          profileId,
          profileName,
          ok: false,
          errorCode: 'AUTH_FORBIDDEN_ORIGIN',
        }, storeOpts);
        throw createAuthError('AUTH_FORBIDDEN_ORIGIN', '策略禁止 Agent 直接读取明文凭据', 403);
      }
    }
  }

  function enforceAllowedConsumer(record, meta, profileKind) {
    if (!isConsumerAllowed(record.allowedConsumers, meta.consumer)) {
      appendAuditEntry({
        action: `${profileKind}.resolve`,
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        profileKind,
        profileId: record.id,
        profileName: record.name,
        ok: false,
        errorCode: 'AUTH_FORBIDDEN_CONSUMER',
      }, storeOpts);
      throw createAuthError(
        'AUTH_FORBIDDEN_CONSUMER',
        `插件 ${meta.consumer} 不在条目 "${record.name}" 的允许消费白名单中`,
        403,
      );
    }
  }

  return Object.freeze({
    version: CONTRACT_VERSION,

    getStatus() {
      const st = sessionManager.getStatus();
      return {
        version: CONTRACT_VERSION,
        authMode: st.authMode,
        state: st.state,
        unlocked: st.unlocked,
        expiresAt: st.expiresAt,
        counts: st.counts,
        githubSync: st.githubSync,
      };
    },

    listSshHosts(query = {}) {
      const st = sessionManager.getStatus();
      if (!st.unlocked) return [];
      const data = sessionManager.getVaultDataSnapshot();
      return matchSshHosts(data.sshHosts, query, data.sshKeys || []);
    },

    listAccounts(query = {}) {
      const st = sessionManager.getStatus();
      if (!st.unlocked) return [];
      const data = sessionManager.getVaultDataSnapshot();
      return matchAccounts(data.accounts, query);
    },

    listSshKeys() {
      const st = sessionManager.getStatus();
      if (!st.unlocked) return [];
      const data = sessionManager.getVaultDataSnapshot();
      return (data.sshKeys || []).map(toSshKeySummary);
    },

    async resolveSshHost(id, rawMeta = {}) {
      const meta = normalizeConsumerMeta(rawMeta);
      const targetId = String(id || '').trim();
      try {
        sessionManager.requireUnlocked();
      } catch (err) {
        appendAuditEntry({
          action: 'ssh.resolve',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          profileKind: 'ssh',
          profileId: targetId,
          ok: false,
          errorCode: err.code || 'AUTH_LOCKED',
        }, storeOpts);
        throw err;
      }

      enforceOrigin(meta, 'ssh', targetId);
      const data = sessionManager.getVaultDataSnapshot();
      const record = data.sshHosts.find((x) => x.id === targetId);
      if (!record) {
        appendAuditEntry({
          action: 'ssh.resolve',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          profileKind: 'ssh',
          profileId: targetId,
          ok: false,
          errorCode: 'AUTH_NOT_FOUND',
        }, storeOpts);
        throw createAuthError('AUTH_NOT_FOUND', `未找到 SSH 主机条目: ${targetId}`, 404);
      }

      enforceAllowedConsumer(record, meta, 'ssh');

      appendAuditEntry({
        action: 'ssh.resolve',
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        profileKind: 'ssh',
        profileId: record.id,
        profileName: record.name,
        ok: true,
      }, storeOpts);

      const effective = resolveEffectiveSshHost(record, data.sshKeys || []);

      return {
        id: record.id,
        name: record.name,
        alias: record.alias || undefined,
        host: record.host,
        port: record.port,
        user: record.user,
        proxyJump: record.proxyJump || undefined,
        hostKeyAlias: record.hostKeyAlias || undefined,
        sshKeyId: record.sshKeyId || undefined,
        password: record.password || undefined,
        privateKey: effective.privateKey || undefined,
        keyPath: effective.keyPath || undefined,
        passphrase: effective.passphrase || undefined,
        sudoPassword: record.sudoPassword || undefined,
        useAgent: Boolean(record.useAgent),
        insecureIgnoreHostKey: Boolean(record.insecureIgnoreHostKey),
        knownHostFingerprint: record.knownHostFingerprint || undefined,
      };
    },

    async resolveAccount(id, rawMeta = {}) {
      const meta = normalizeConsumerMeta(rawMeta);
      const targetId = String(id || '').trim();
      try {
        sessionManager.requireUnlocked();
      } catch (err) {
        appendAuditEntry({
          action: 'account.resolve',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          profileKind: 'account',
          profileId: targetId,
          ok: false,
          errorCode: err.code || 'AUTH_LOCKED',
        }, storeOpts);
        throw err;
      }

      enforceOrigin(meta, 'account', targetId);
      const data = sessionManager.getVaultDataSnapshot();
      const record = data.accounts.find((x) => x.id === targetId);
      if (!record) {
        appendAuditEntry({
          action: 'account.resolve',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          profileKind: 'account',
          profileId: targetId,
          ok: false,
          errorCode: 'AUTH_NOT_FOUND',
        }, storeOpts);
        throw createAuthError('AUTH_NOT_FOUND', `未找到通用账号条目: ${targetId}`, 404);
      }

      enforceAllowedConsumer(record, meta, 'account');

      appendAuditEntry({
        action: 'account.resolve',
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        profileKind: 'account',
        profileId: record.id,
        profileName: record.name,
        ok: true,
      }, storeOpts);

      return {
        id: record.id,
        name: record.name,
        service: record.service || 'generic',
        endpoint: record.endpoint || '',
        username: record.username || '',
        password: record.password || undefined,
        token: record.token || undefined,
        extra: record.extra ? { ...record.extra } : {},
      };
    },

    async testSshHost(id, rawMeta = {}) {
      const resolved = await this.resolveSshHost(id, {
        ...rawMeta,
        purpose: rawMeta?.purpose || 'ssh.test',
      });
      const result = await probeImpl(resolved, { homeDir: storeOpts.homeDir });
      try {
        await sessionManager.recordSshTestResult(resolved.id, result);
      } catch {
        // Vault might have paused while probe was running
      }
      return result;
    },

    getShardChannelStatus() {
      return sessionManager.getShardChannelStatus();
    },

    async pullPluginShard(namespace, rawMeta = {}) {
      const meta = normalizeConsumerMeta({
        ...rawMeta,
        purpose: rawMeta?.purpose || 'shard.pull',
      });
      enforceOrigin(meta, 'shard', String(namespace || ''));
      return sessionManager.pullPluginShard(namespace, meta);
    },

    async pushPluginShard(namespace, data, options = {}, rawMeta = {}) {
      const meta = normalizeConsumerMeta({
        ...rawMeta,
        purpose: rawMeta?.purpose || 'shard.push',
      });
      enforceOrigin(meta, 'shard', String(namespace || ''));
      return sessionManager.pushPluginShard(namespace, data, options, meta);
    },

    withTempKeyFile,
  });
}
