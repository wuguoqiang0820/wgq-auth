import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  buildRestorePlan,
  captureDshEnvironment,
  executeDshRestore,
  listDshBackups,
  mergeCredentialsYamlRefs,
  normalizePortableGitUrl,
  parseCredentialsYamlRefs,
  rollbackDshBackup,
  stripMachineLocalPatchBlocks,
} from '../lib/dsh-environment.js';

function makeTempDir(prefix = 'wgq-auth-env-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitPluginRepo(dir, { remoteUrl, subdir = '', pkgName, version = '1.0.0' }) {
  fs.mkdirSync(dir, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });
  const targetDir = subdir ? path.join(dir, subdir) : dir;
  fs.mkdirSync(targetDir, { recursive: true });
  fs.writeFileSync(path.join(targetDir, 'package.json'), JSON.stringify({
    name: pkgName,
    version,
    main: 'index.js',
  }, null, 2));
  fs.writeFileSync(path.join(targetDir, 'index.js'), 'export const ok = true;\n');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });
  if (remoteUrl) {
    execFileSync('git', ['remote', 'add', 'origin', remoteUrl], { cwd: dir, stdio: 'ignore' });
  }
  const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
  return { targetDir, commit };
}

test('normalizePortableGitUrl and stripMachineLocalPatchBlocks sanitize remotes and Orca blocks', () => {
  assert.equal(normalizePortableGitUrl('git@github.com:wuguoqiang0820/wgq-auth.git'), 'https://github.com/wuguoqiang0820/wgq-auth.git');
  assert.equal(normalizePortableGitUrl('ssh://git@github.com/org/repo'), 'https://github.com/org/repo.git');
  assert.equal(normalizePortableGitUrl('https://user:secret@github.com/a/b.git'), 'https://github.com/a/b.git');

  const rawPatch = [
    '# >>> orca-managed-dsh-hooks (managed by Orca; do not edit) >>>',
    '- insert:',
    '    - id: orca-agent-hooks',
    '      config:',
    "        configPath: '/home/someone/.orca/agent-hooks/dsh-hooks.json'",
    '# <<< orca-managed-dsh-hooks <<<',
    '- id: llm-pi-ai',
    '  config: {}',
  ].join('\n');
  const cleaned = stripMachineLocalPatchBlocks(rawPatch);
  assert.equal(cleaned.includes('orca-agent-hooks'), false);
  assert.equal(cleaned.includes('- id: llm-pi-ai'), true);
});

test('parseCredentialsYamlRefs & mergeCredentialsYamlRefs handle ONLY refs: and NEVER touch records:', () => {
  const sample = [
    'version: 1',
    'records:',
    '  deepseek-account-platform/default:',
    '    kind: grant',
    '    payload:',
    '      token: "DSH_SUPER_SECRET_SESSION_TOKEN"',
    '  deepseek-account-platform/device:',
    '    kind: grant',
    '    payload:',
    '      id: "device-uuid-123"',
    'refs:',
    '  MAGPIE_GATEWAY_KEY: "sk-magpie-secret-123456"',
    "  VOICE_PILOT_DEEPSEEK_API_KEY: 'sk-voice-secret-999999'",
    '  PLAIN_KEY: sk-plain-val # inline comment',
    '  MULTI_KEY: |-',
    '    line-a',
    '    line-b',
    '',
  ].join('\n');

  const parsed = parseCredentialsYamlRefs(sample);
  assert.deepEqual(parsed, {
    MAGPIE_GATEWAY_KEY: 'sk-magpie-secret-123456',
    VOICE_PILOT_DEEPSEEK_API_KEY: 'sk-voice-secret-999999',
    PLAIN_KEY: 'sk-plain-val',
    MULTI_KEY: 'line-a\nline-b',
  });
  assert.equal(JSON.stringify(parsed).includes('DSH_SUPER_SECRET_SESSION_TOKEN'), false);
  assert.equal(JSON.stringify(parsed).includes('device-uuid-123'), false);

  const merged = mergeCredentialsYamlRefs(sample, {
    MAGPIE_GATEWAY_KEY: 'sk-magpie-updated-888',
    NEW_OPENAI_KEY: 'sk-new-key-777',
  });
  // `records:` section preserved intact!
  assert.equal(merged.includes('DSH_SUPER_SECRET_SESSION_TOKEN'), true);
  assert.equal(merged.includes('device-uuid-123'), true);
  const reparsed = parseCredentialsYamlRefs(merged);
  assert.equal(reparsed.MAGPIE_GATEWAY_KEY, 'sk-magpie-updated-888');
  assert.equal(reparsed.VOICE_PILOT_DEEPSEEK_API_KEY, 'sk-voice-secret-999999');
  assert.equal(reparsed.NEW_OPENAI_KEY, 'sk-new-key-777');
});

test('End-to-end capture, Dry-Run diff plan, backup, modular restore (git subdir + npm + config + refs), and rollback', async () => {
  const root = makeTempDir();
  const sourceDshHome = path.join(root, 'source-dsh');
  const targetDshHome = path.join(root, 'target-dsh');
  const targetDataDir = path.join(root, 'target-data');
  const bareRepoDir = path.join(root, 'remote-plugin.git');
  const workPluginRepo = path.join(root, 'work-plugin');
  const unportablePluginDir = path.join(root, 'local-only-plugin');

  try {
    // 1. Create a real local bare Git repo to serve as portable Git remote
    fs.mkdirSync(bareRepoDir, { recursive: true });
    execFileSync('git', ['init', '--bare', '-b', 'main'], { cwd: bareRepoDir, stdio: 'ignore' });
    const { targetDir: subdirPluginPath, commit } = initGitPluginRepo(workPluginRepo, {
      remoteUrl: bareRepoDir,
      subdir: 'dsh-plugin',
      pkgName: '@wgq/dsh-demo',
      version: '2.1.0',
    });
    execFileSync('git', ['push', '-u', 'origin', 'main'], { cwd: workPluginRepo, stdio: 'ignore' });

    // Create a local-only plugin with NO git remote
    fs.mkdirSync(unportablePluginDir, { recursive: true });
    fs.writeFileSync(path.join(unportablePluginDir, 'package.json'), JSON.stringify({ name: 'local-dev-only', version: '0.0.1' }));

    // 2. Populate source machine's ~/.dsh
    const srcWebDir = path.join(sourceDshHome, 'profiles', 'web');
    fs.mkdirSync(path.join(srcWebDir, 'node_modules', '@tomowang', 'dsh-tui'), { recursive: true });
    fs.writeFileSync(path.join(srcWebDir, 'node_modules', '@tomowang', 'dsh-tui', 'package.json'), JSON.stringify({ name: '@tomowang/dsh-tui', version: '0.11.1' }));
    fs.writeFileSync(path.join(srcWebDir, 'package.json'), JSON.stringify({
      name: 'dsh-profile-web',
      dsh: {
        profile: {
          bundles: ['@deepseek-ai/dsh-base', '@wgq/dsh-demo', '@tomowang/dsh-tui', 'local-dev-only'],
        },
      },
      dependencies: {
        '@wgq/dsh-demo': `link:${subdirPluginPath}`,
        '@tomowang/dsh-tui': '^0.11.1',
        'local-dev-only': `link:${unportablePluginDir}`,
      },
    }, null, 2));
    fs.writeFileSync(path.join(srcWebDir, 'cordis.patch.yml'), '- id: llm-pi-ai\n  config:\n    model: smart\n');
    fs.writeFileSync(path.join(sourceDshHome, 'settings.yaml'), 'theme: dark\n');
    fs.writeFileSync(path.join(sourceDshHome, '.credentials.yaml'), [
      'version: 1',
      'records:',
      '  deepseek-account-platform/default:',
      '    kind: grant',
      '    payload:',
      '      token: "SRC_MACHINE_DSH_TOKEN_DO_NOT_SYNC"',
      'refs:',
      '  MAGPIE_GATEWAY_KEY: "sk-secret-magpie-key-999"',
      '',
    ].join('\n'));

    // 3. Capture source environment
    const captured = await captureDshEnvironment({ dshHome: sourceDshHome });
    const webProf = captured.pluginsPayload.profiles.web;
    assert.ok(webProf);
    const gitPlugin = webProf.plugins.find((p) => p.name === '@wgq/dsh-demo');
    assert.equal(gitPlugin.kind, 'git');
    assert.equal(gitPlugin.portable, true);
    assert.equal(gitPlugin.subdir, 'dsh-plugin');
    assert.equal(gitPlugin.commit, commit);

    const npmPlugin = webProf.plugins.find((p) => p.name === '@tomowang/dsh-tui');
    assert.equal(npmPlugin.kind, 'npm');
    assert.equal(npmPlugin.resolvedVersion, '0.11.1');

    const localOnly = webProf.plugins.find((p) => p.name === 'local-dev-only');
    assert.equal(localOnly.kind, 'local-only');
    assert.equal(localOnly.portable, false);

    // Passing sourceOverrides promotes local-only plugin to portable git entry
    const capturedWithOverride = await captureDshEnvironment({
      dshHome: sourceDshHome,
      sourceOverrides: { 'local-dev-only': 'https://github.com/owner/local-dev-only.git' },
    });
    const promoted = capturedWithOverride.pluginsPayload.profiles.web.plugins.find((p) => p.name === 'local-dev-only');
    assert.equal(promoted.kind, 'git');
    assert.equal(promoted.portable, true);
    assert.equal(promoted.gitUrl, 'https://github.com/owner/local-dev-only.git');

    // Ensure source DSH session token NEVER enters configPayload or summary!
    assert.equal(JSON.stringify(captured.configPayload).includes('SRC_MACHINE_DSH_TOKEN_DO_NOT_SYNC'), false);
    assert.equal(JSON.stringify(captured.summary).includes('sk-secret-magpie-key-999'), false);
    assert.equal(captured.configPayload.credentialRefs.MAGPIE_GATEWAY_KEY, 'sk-secret-magpie-key-999');

    // 4. Populate fresh target machine's ~/.dsh (with its own existing DSH session record & settings!)
    const dstWebDir = path.join(targetDshHome, 'profiles', 'web');
    fs.mkdirSync(dstWebDir, { recursive: true });
    fs.writeFileSync(path.join(dstWebDir, 'package.json'), JSON.stringify({
      name: 'dsh-profile-web',
      dsh: { profile: { bundles: ['@deepseek-ai/dsh-base'] } },
      dependencies: {},
    }, null, 2));
    fs.writeFileSync(path.join(targetDshHome, 'settings.yaml'), 'theme: light\n');
    fs.writeFileSync(path.join(targetDshHome, '.credentials.yaml'), [
      'version: 1',
      'records:',
      '  deepseek-account-platform/default:',
      '    kind: grant',
      '    payload:',
      '      token: "TARGET_MACHINE_OWN_DSH_SESSION"',
      'refs:',
      '',
    ].join('\n'));

    // 5. Dry-Run Diff Preview on target machine
    const targetLocal = await captureDshEnvironment({ dshHome: targetDshHome });
    const plan = buildRestorePlan({
      remotePlugins: captured.pluginsPayload,
      remoteConfig: captured.configPayload,
      localCaptured: targetLocal,
    });
    assert.equal(plan.settingsYaml.status, 'changed');
    assert.equal(plan.credentialRefs[0].key, 'MAGPIE_GATEWAY_KEY');
    assert.equal(plan.credentialRefs[0].status, 'new');
    assert.equal(JSON.stringify(plan).includes('sk-secret-magpie-key-999'), false);
    const demoPlan = plan.profiles[0].plugins.find((p) => p.name === '@wgq/dsh-demo');
    assert.equal(demoPlan.status, 'install');
    assert.equal(demoPlan.recommendedSelect, true);

    // 6. Execute modular one-click restore (real git clone from bare repo + mocked `dsh plugin add`)
    const dshCalls = [];
    const restoreRes = await executeDshRestore({
      remotePlugins: captured.pluginsPayload,
      remoteConfig: captured.configPayload,
      options: {
        restorePlugins: true,
        restoreConfigs: true,
        restoreSettingsYaml: true,
        restoreCredentialRefs: true,
        pinCommits: true,
      },
      storeOpts: { dataDir: targetDataDir, dshHome: targetDshHome },
      deps: {
        async runDshPluginAdd({ profile, spec }) {
          dshCalls.push({ profile, spec });
        },
      },
    });

    assert.equal(restoreRes.ok, true);
    assert.equal(restoreRes.counts.pluginsInstalled, 2); // @wgq/dsh-demo (real git clone + subdir!) + @tomowang/dsh-tui
    assert.equal(restoreRes.counts.pluginsSkipped, 1); // local-dev-only skipped safely
    assert.equal(restoreRes.counts.configsRestored, 2); // cordis.patch.yml + settings.yaml
    assert.equal(restoreRes.counts.refsRestored, 1); // MAGPIE_GATEWAY_KEY

    // Verify real git clone checked out subdir & pinned commit
    const gitCall = dshCalls.find((c) => c.spec.startsWith('link:'));
    assert.ok(gitCall);
    assert.ok(gitCall.spec.endsWith('/dsh-plugin'));
    assert.equal(fs.existsSync(path.join(gitCall.spec.slice('link:'.length), 'package.json')), true);

    const npmCall = dshCalls.find((c) => c.spec === '@tomowang/dsh-tui@0.11.1');
    assert.ok(npmCall);

    // Verify target machine's own DSH session record stayed intact while API Key ref was merged!
    const targetCredsRaw = fs.readFileSync(path.join(targetDshHome, '.credentials.yaml'), 'utf8');
    assert.equal(targetCredsRaw.includes('TARGET_MACHINE_OWN_DSH_SESSION'), true);
    assert.equal(parseCredentialsYamlRefs(targetCredsRaw).MAGPIE_GATEWAY_KEY, 'sk-secret-magpie-key-999');
    assert.equal(fs.readFileSync(path.join(targetDshHome, 'settings.yaml'), 'utf8'), 'theme: dark\n');

    // Verify bundles updated
    const updatedTargetPkg = JSON.parse(fs.readFileSync(path.join(dstWebDir, 'package.json'), 'utf8'));
    assert.ok(updatedTargetPkg.dsh.profile.bundles.includes('@wgq/dsh-demo'));

    // 7. Rollback backup restores original target settings.yaml cleanly
    const backups = listDshBackups({ dataDir: targetDataDir });
    assert.equal(backups.length, 1);
    const rb = rollbackDshBackup(restoreRes.backupId, { dataDir: targetDataDir, dshHome: targetDshHome });
    assert.equal(rb.ok, true);
    assert.equal(fs.readFileSync(path.join(targetDshHome, 'settings.yaml'), 'utf8'), 'theme: light\n');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
