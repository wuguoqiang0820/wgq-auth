import assert from 'node:assert/strict';
import test from 'node:test';
import { matchAccounts, matchSshHosts } from '../lib/matcher.js';
import { buildAccountRecord, buildSshHostRecord } from '../lib/vault-store.js';

test('matchSshHosts supports multiple servers, consumer whitelist, authMethods, requireSudo, and ranking', () => {
  const h1 = buildSshHostRecord({
    name: 'Prod Root',
    host: '10.0.0.1',
    user: 'root',
    password: 'pw1',
    tags: ['prod'],
    isDefault: false,
  });
  const h2 = buildSshHostRecord({
    name: 'Dev Ubuntu Key',
    host: '10.0.0.2',
    user: 'ubuntu',
    keyPath: '~/.ssh/id_ed25519',
    sudoPassword: 'sudo-pw',
    tags: ['dev'],
    isDefault: true,
  });
  const h3 = buildSshHostRecord({
    name: 'Restricted FRP Only',
    host: '10.0.0.3',
    user: 'ubuntu',
    password: 'pw3',
    allowedConsumers: ['dsh-frpdeck'],
  });
  const h4 = buildSshHostRecord({
    name: 'No Sudo User',
    host: '10.0.0.4',
    user: 'deploy',
    password: 'pw4',
  });

  const all = [h1, h2, h3, h4];

  // For rustdesk: h3 is excluded by allowedConsumers; h2 ranks first due to isDefault
  const forRd = matchSshHosts(all, { consumer: '@wgq/dsh-rustdesk' });
  assert.deepEqual(forRd.map((x) => x.name), ['Dev Ubuntu Key', 'No Sudo User', 'Prod Root']);

  // Host preference boosts matching server to top
  const hostBoost = matchSshHosts(all, { consumer: '@wgq/dsh-rustdesk', host: '10.0.0.1' });
  assert.equal(hostBoost[0].name, 'Prod Root');

  // requireSudo filters out non-root without sudoPassword (h4)
  const sudoOnly = matchSshHosts(all, { consumer: '@wgq/dsh-rustdesk', requireSudo: true });
  assert.deepEqual(sudoOnly.map((x) => x.name), ['Dev Ubuntu Key', 'Prod Root']);

  // includeIncompatible includes reason for h3 and h4
  const withIncompat = matchSshHosts(all, {
    consumer: '@wgq/dsh-rustdesk',
    requireSudo: true,
    includeIncompatible: true,
  });
  const h3Row = withIncompat.find((x) => x.name === 'Restricted FRP Only');
  const h4Row = withIncompat.find((x) => x.name === 'No Sudo User');
  assert.equal(h3Row.compatible, false);
  assert.match(h3Row.incompatibleReason, /白名单/);
  assert.equal(h4Row.compatible, false);
  assert.match(h4Row.incompatibleReason, /sudo/);

  // Ensure zero secret fields on matched summaries
  for (const row of withIncompat) {
    assert.equal('password' in row, false);
    assert.equal('sudoPassword' in row, false);
    assert.equal('privateKey' in row, false);
  }
});

test('matchAccounts allows selecting any generic or service account satisfying required login fields', () => {
  const a1 = buildAccountRecord({
    name: 'RustDesk 主服',
    service: 'rustdesk',
    endpoint: 'http://1.1.1.1:21114',
    username: 'admin',
    password: 'pw1',
  });
  const a2 = buildAccountRecord({
    name: '通用运维账号（带地址密码）',
    service: 'generic',
    endpoint: 'http://2.2.2.2:21114',
    username: 'ops',
    password: 'pw2',
  });
  const a3 = buildAccountRecord({
    name: 'FRP Hub 账号（同样满足三字段）',
    service: 'frp-hub',
    endpoint: 'http://3.3.3.3:7600',
    username: 'hubadmin',
    password: 'pw3',
  });
  const a4 = buildAccountRecord({
    name: '仅 Token 账号（缺密码）',
    service: 'generic',
    endpoint: 'https://api.example.com',
    username: 'bot',
    token: 'tok-only',
  });
  const a5 = buildAccountRecord({
    name: 'RustDesk 备用服（默认）',
    service: 'rustdesk',
    endpoint: 'http://4.4.4.4:21114',
    username: 'alice',
    password: 'pw5',
    isDefault: true,
  });

  const all = [a1, a2, a3, a4, a5];

  // RustDesk needs endpoint + username + password:
  // Exact rustdesk accounts rank first (default before non-default), then generic-compatible, then other-compatible; a4 excluded.
  const matched = matchAccounts(all, {
    consumer: '@wgq/dsh-rustdesk',
    service: 'rustdesk',
    requireFields: ['endpoint', 'username', 'password'],
  });
  assert.deepEqual(
    matched.map((x) => [x.name, x.matchTier]),
    [
      ['RustDesk 备用服（默认）', 'exact-service'],
      ['RustDesk 主服', 'exact-service'],
      ['通用运维账号（带地址密码）', 'generic-compatible'],
      ['FRP Hub 账号（同样满足三字段）', 'other-compatible'],
    ],
  );

  // strictService=true keeps exact-service + generic-compatible, rejects frp-hub
  const strict = matchAccounts(all, {
    consumer: '@wgq/dsh-rustdesk',
    service: 'rustdesk',
    strictService: true,
    requireFields: ['endpoint', 'username', 'password'],
  });
  assert.deepEqual(strict.map((x) => x.name), ['RustDesk 备用服（默认）', 'RustDesk 主服', '通用运维账号（带地址密码）']);

  // Token-only consumer matches a4
  const tokenMatched = matchAccounts(all, { requireFields: ['token'] });
  assert.deepEqual(tokenMatched.map((x) => x.name), ['仅 Token 账号（缺密码）']);

  // Ensure zero secret fields on matched summaries
  for (const row of matched) {
    assert.equal('password' in row, false);
    assert.equal('token' in row, false);
  }
});
