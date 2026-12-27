import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DshAccountBridge } from '../lib/dsh-account.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-auth-dsh-'));
}

test('DshAccountBridge resolves signed-out, signed-in, profile cache, and live sign-out events', async () => {
  const dataDir = makeTempDir();
  const listeners = new Map();
  let signedIn = false;
  let profileCalls = 0;

  const mockAccount = {
    async getState() {
      return { status: signedIn ? 'credential-stored' : 'signed-out', links: {}, attempt: null };
    },
    async getPlatformSession() {
      if (!signedIn) return null;
      return { origin: 'https://platform.deepseek.com', token: 'dsh-secret-token-xyz', userId: null };
    },
    async getProfile() {
      profileCalls += 1;
      if (!signedIn) return null;
      return {
        status: 'ready',
        value: {
          id: 'u_998877',
          name: '测试用户',
          contact: '138****0000',
          avatarUrl: 'https://example.com/a.png',
        },
      };
    },
  };

  const mockCtx = {
    get(name) {
      return name === 'deepseekAccount' ? mockAccount : undefined;
    },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
      return () => listeners.get(event).delete(fn);
    },
  };

  const bridge = new DshAccountBridge(mockCtx, { storeOpts: { dataDir } });
  const events = [];
  bridge.subscribe((ev) => events.push(ev));

  try {
    // 1. Signed out initially
    const s0 = await bridge.refresh({ fetchProfile: true });
    assert.equal(s0.available, true);
    assert.equal(s0.signedIn, false);
    assert.equal(s0.status, 'signed-out');

    // 2. Sign in & resolve profile
    signedIn = true;
    const s1 = await bridge.refresh({ fetchProfile: true });
    assert.equal(s1.signedIn, true);
    assert.equal(s1.userId, 'u_998877');
    assert.equal(s1.name, '测试用户');
    assert.equal(s1.accountKey, 'dsh:https://platform.deepseek.com:u_998877');
    assert.equal(profileCalls, 1);

    // 3. New bridge instance with fetchProfile:false still recovers userId from tokenFingerprint cache (zero network!)
    const bridge2 = new DshAccountBridge(mockCtx, { storeOpts: { dataDir } });
    try {
      const s2 = await bridge2.refresh({ fetchProfile: false });
      assert.equal(s2.signedIn, true);
      assert.equal(s2.userId, 'u_998877');
      assert.equal(s2.accountKey, 'dsh:https://platform.deepseek.com:u_998877');
      assert.equal(profileCalls, 1);
    } finally {
      bridge2.dispose();
    }

    // 4. Sign-out event notifies subscribers immediately without exposing token
    signedIn = false;
    for (const fn of listeners.get('deepseek-account/signed-out') || []) fn();
    assert.equal(events.length, 1);
    assert.equal(events[0].reason, 'signed-out');
    assert.equal(events[0].snapshot.signedIn, false);
  } finally {
    bridge.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
