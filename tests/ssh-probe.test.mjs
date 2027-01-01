import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { parseOpenSshConfig, probeTcpBanner, validateOpenSshPublicKey } from '../lib/ssh-probe.js';

test('probeTcpBanner succeeds against SSH banner and rejects non-SSH servers', async () => {
  const sshServer = net.createServer((socket) => {
    socket.write('SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n');
    socket.end();
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const httpServer = net.createServer((socket) => {
    socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
    socket.end();
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const httpPort = httpServer.address().port;

  try {
    const okRes = await probeTcpBanner('127.0.0.1', sshPort, 3000);
    assert.equal(okRes.ok, true);
    assert.match(okRes.banner, /^SSH-2\.0-OpenSSH/);

    const badRes = await probeTcpBanner('127.0.0.1', httpPort, 3000);
    assert.equal(badRes.ok, false);
    assert.match(badRes.error, /非 SSH/);
  } finally {
    sshServer.close();
    httpServer.close();
  }
});

test('parseOpenSshConfig extracts concrete aliases, ProxyJump, HostKeyAlias and skips wildcards', () => {
  const sample = `
# comment
Host *
  ServerAliveInterval 60

Host prod-hk
  HostName 203.0.113.55
  Port 2202
  User ubuntu
  ProxyJump aliyun-jump
  HostKeyAlias prod-hk-alias
  IdentityFile ~/.ssh/prod_ed25519

Host dev-box staging-*
  HostName 198.51.100.12
  User root
`;

  const parsed = parseOpenSshConfig(sample, '/home/tester');
  assert.equal(parsed.length, 2);
  assert.deepEqual(parsed[0], {
    name: 'prod-hk',
    alias: 'prod-hk',
    host: '203.0.113.55',
    port: 2202,
    user: 'ubuntu',
    proxyJump: 'aliyun-jump',
    hostKeyAlias: 'prod-hk-alias',
    keyPath: '/home/tester/.ssh/prod_ed25519',
    useAgent: false,
    source: 'ssh-config',
  });
  assert.deepEqual(parsed[1], {
    name: 'dev-box',
    alias: 'dev-box',
    host: '198.51.100.12',
    port: 22,
    user: 'root',
    proxyJump: '',
    hostKeyAlias: '',
    keyPath: '',
    useAgent: true,
    source: 'ssh-config',
  });
});

test('validateOpenSshPublicKey accepts valid keys and rejects multiline or invalid input', () => {
  const valid = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockValidBase64KeyPayload1234567890 user@host';
  assert.equal(validateOpenSshPublicKey(`  ${valid}  `), valid);
  assert.equal(validateOpenSshPublicKey(''), '');
  assert.equal(validateOpenSshPublicKey(`${valid}\nssh-ed25519 AAAABBBB`), '');
  assert.equal(validateOpenSshPublicKey('not-a-key AAAA'), '');
  assert.equal(validateOpenSshPublicKey('ssh-ed25519 not$base64!'), '');
});
