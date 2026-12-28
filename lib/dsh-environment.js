/**
 * DSH Environment Snapshot, Dry-Run Diff Preview, Atomic Backup/Rollback,
 * and One-Click Plugin + Config + API-Key-Refs Restore Engine.
 *
 * Industry best-practice invariants:
 * - Strict 3-layer separation:
 *   1) Declarative plugin manifest (`dsh-plugins.enc.json`): resolves local `link:` paths into portable
 *      Git URL + pinned commit SHA + subdir (or npm spec), never uploading `node_modules`.
 *   2) Portable DSH configs (`dsh-config.enc.json`): profile `cordis.patch.yml`, `settings.yaml`,
 *      and ONLY `refs:` (API Keys) from `.credentials.yaml` — NEVER syncing machine-local `records:`
 *      (DSH login sessions, browser cookies, or device IDs) or Orca machine-local hook blocks.
 *   3) Vault secrets (`vault.enc.json`): SSH hosts & generic accounts remain in their own encrypted shard.
 * - Dry-run diff preview before any mutation + automatic timestamped backup before restore + 1-click rollback.
 * - Zero plaintext secret leakage in summaries, plans, logs, or git URLs on disk.
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAuthError, maskSecretPreview, redactSecretText } from './crypto.js';
import {
  resolveBackupsDir,
  resolveDataDir,
  resolveDshHome,
  resolveInstalledPluginsDir,
} from './paths.js';

export const PLUGINS_SNAPSHOT_FILE = 'dsh-plugins.enc.json';
export const CONFIG_SNAPSHOT_FILE = 'dsh-config.enc.json';
export const BOOTSTRAP_INSTALL_CMD = 'dsh plugin --profile web add github:wuguoqiang0820/wgq-auth';

const SELF_PKG_NAME = '@wgq/dsh-auth';
const MAX_BACKUPS = 15;
const POSIX_REF_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function atomicWriteText(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, content, { encoding: 'utf8', mode });
  fs.renameSync(tmp, filePath);
}

function execFileAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      cmd,
      args,
      {
        encoding: 'utf8',
        timeout: opts.timeoutMs || 60000,
        maxBuffer: 8 * 1024 * 1024,
        cwd: opts.cwd || undefined,
        env: opts.env || process.env,
      },
      (err, stdout, stderr) => {
        if (err) {
          const msg = String(stderr || stdout || err.message || `${cmd} failed`).trim();
          const wrapped = new Error(msg);
          wrapped.code = err.code;
          wrapped.stdout = String(stdout || '');
          wrapped.stderr = String(stderr || '');
          reject(wrapped);
          return;
        }
        resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
      },
    );
  });
}

/**
 * Normalize git remote URLs (including SCP-style `git@github.com:owner/repo.git`)
 * into portable HTTPS clone URLs without embedded credentials.
 */
export function normalizePortableGitUrl(rawUrl) {
  const s = String(rawUrl || '').trim().replace(/^git\+/, '');
  if (!s) return '';
  const scp = s.match(/^git@([^:]+):(.+)$/i);
  if (scp) {
    const host = scp[1].trim();
    const repoPath = scp[2].trim().replace(/^\/+/, '');
    return `https://${host}/${repoPath.endsWith('.git') ? repoPath : `${repoPath}.git`}`;
  }
  const sshUrl = s.match(/^ssh:\/\/git@([^/]+)\/(.+)$/i);
  if (sshUrl) {
    const host = sshUrl[1].trim();
    const repoPath = sshUrl[2].trim().replace(/^\/+/, '');
    return `https://${host}/${repoPath.endsWith('.git') ? repoPath : `${repoPath}.git`}`;
  }
  try {
    const u = new URL(s);
    if (u.protocol === 'http:' || u.protocol === 'https:' || u.protocol === 'file:') {
      u.username = '';
      u.password = '';
      return u.href;
    }
  } catch {
    // Allow local bare repo path in tests
    if (path.isAbsolute(s) && fs.existsSync(s)) return s;
  }
  return '';
}

/**
 * Strip machine-specific Orca-managed hook blocks from cordis.patch.yml so
 * absolute paths like `/home/<user>/.orca/...` never break another machine.
 */
export function stripMachineLocalPatchBlocks(yamlText) {
  const raw = String(yamlText || '');
  return raw
    .replace(/# >>> orca-managed-[^\n]*>>>[\s\S]*?# <<< orca-managed-[^\n]*<<<\s*/g, '')
    .trimEnd();
}

/**
 * Strictly parse ONLY the top-level `refs:` mapping from `~/.dsh/.credentials.yaml`.
 * NEVER reads or exposes `records:` (DSH login sessions, browser cookies, or device IDs).
 */
export function parseCredentialsYamlRefs(yamlText) {
  const lines = String(yamlText || '').replace(/\r\n/g, '\n').split('\n');
  const refs = {};
  let inRefs = false;
  let refsIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim() || /^\s*#/.test(line)) continue;

    // Top-level key
    if (/^[^\s#]/.test(line)) {
      if (/^refs\s*:\s*(?:#.*)?$/.test(line)) {
        inRefs = true;
        refsIndent = -1;
      } else if (inRefs) {
        break;
      }
      continue;
    }

    if (!inRefs) continue;

    const match = line.match(/^(\s+)([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$/);
    if (!match) continue;
    const indent = match[1].length;
    if (refsIndent < 0) refsIndent = indent;
    if (indent !== refsIndent) continue;

    const key = match[2];
    const rest = match[3];
    const trimmedRest = rest.trim();
    if (!trimmedRest || trimmedRest === 'null' || trimmedRest === '~') continue;

    // Block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`)
    if (/^[|>][+-]?\d*(?:\s*#.*)?$/.test(trimmedRest)) {
      const chomp = trimmedRest.includes('-') ? 'strip' : (trimmedRest.includes('+') ? 'keep' : 'clip');
      const isFolded = trimmedRest.startsWith('>');
      const blockLines = [];
      let blockIndent = -1;
      let j = i + 1;
      for (; j < lines.length; j += 1) {
        const nextLine = lines[j];
        if (!nextLine.trim()) {
          blockLines.push('');
          continue;
        }
        const mInd = nextLine.match(/^(\s+)/);
        const curInd = mInd ? mInd[1].length : 0;
        if (curInd <= refsIndent) break;
        if (blockIndent < 0) blockIndent = curInd;
        blockLines.push(nextLine.slice(Math.min(blockIndent, curInd)));
      }
      i = j - 1;
      let val = isFolded ? blockLines.join(' ') : blockLines.join('\n');
      if (chomp === 'strip') val = val.replace(/\n+$/, '');
      else if (chomp === 'clip') val = val.replace(/\n+$/, '\n');
      if (val) refs[key] = val;
      continue;
    }

    // Double-quoted YAML string
    if (trimmedRest.startsWith('"')) {
      try {
        // Trim trailing comment outside quotes
        let endIdx = -1;
        for (let k = 1; k < trimmedRest.length; k += 1) {
          if (trimmedRest[k] === '\\') { k += 1; continue; }
          if (trimmedRest[k] === '"') { endIdx = k; break; }
        }
        if (endIdx > 0) {
          const parsed = JSON.parse(trimmedRest.slice(0, endIdx + 1));
          if (typeof parsed === 'string' && parsed.length > 0) refs[key] = parsed;
          continue;
        }
      } catch {
        // fall through
      }
    }

    // Single-quoted YAML string
    if (trimmedRest.startsWith("'")) {
      let endIdx = -1;
      for (let k = 1; k < trimmedRest.length; k += 1) {
        if (trimmedRest[k] === "'" && trimmedRest[k + 1] === "'") { k += 1; continue; }
        if (trimmedRest[k] === "'") { endIdx = k; break; }
      }
      if (endIdx > 0) {
        const val = trimmedRest.slice(1, endIdx).replace(/''/g, "'");
        if (val.length > 0) refs[key] = val;
        continue;
      }
    }

    // Plain unquoted scalar (strip trailing inline comment preceded by space)
    const plain = trimmedRest.replace(/\s+#.*$/, '').trim();
    if (plain.length > 0) refs[key] = plain;
  }

  return refs;
}

/**
 * Safely merge updated API Key `refs:` into `~/.dsh/.credentials.yaml` WITHOUT
 * touching `version:` or `records:` (DSH login sessions / device IDs).
 */
export function mergeCredentialsYamlRefs(existingText, updates = {}) {
  const validUpdates = {};
  for (const [k, v] of Object.entries(updates || {})) {
    if (!POSIX_REF_KEY_RE.test(k)) continue;
    const strVal = String(v ?? '');
    if (!strVal) continue;
    validUpdates[k] = strVal;
  }
  if (Object.keys(validUpdates).length === 0) return String(existingText || '');

  const raw = String(existingText || '').replace(/\r\n/g, '\n');
  if (!raw.trim()) {
    const outLines = ['version: 1', '', 'refs:'];
    for (const [k, v] of Object.entries(validUpdates)) {
      outLines.push(`  ${k}: ${JSON.stringify(v)}`);
    }
    return `${outLines.join('\n')}\n`;
  }

  const lines = raw.split('\n');
  let refsStart = -1;
  let refsEnd = lines.length;
  for (let i = 0; i < lines.length; i += 1) {
    if (/^refs\s*:\s*(?:#.*)?$/.test(lines[i])) {
      refsStart = i;
      for (let j = i + 1; j < lines.length; j += 1) {
        if (/^[^\s#]/.test(lines[j])) {
          refsEnd = j;
          break;
        }
      }
      break;
    }
  }

  if (refsStart < 0) {
    const trimmed = raw.trimEnd();
    const appended = ['', 'refs:'];
    for (const [k, v] of Object.entries(validUpdates)) {
      appended.push(`  ${k}: ${JSON.stringify(v)}`);
    }
    return `${trimmed}\n${appended.join('\n')}\n`;
  }

  const remaining = { ...validUpdates };
  const newSectionLines = [lines[refsStart]];
  for (let i = refsStart + 1; i < refsEnd; i += 1) {
    const line = lines[i];
    const m = line.match(/^(\s+)([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$/);
    if (m && m[1].length === 2 && Object.prototype.hasOwnProperty.call(remaining, m[2])) {
      const key = m[2];
      const val = remaining[key];
      delete remaining[key];
      // Skip any continuation lines if old value was a block scalar
      if (/^[|>][+-]?\d*(?:\s*#.*)?$/.test(m[3].trim())) {
        while (i + 1 < refsEnd && (!lines[i + 1].trim() || /^\s{3,}/.test(lines[i + 1]))) {
          i += 1;
        }
      }
      newSectionLines.push(`  ${key}: ${JSON.stringify(val)}`);
    } else {
      newSectionLines.push(line);
    }
  }

  // Insert remaining new keys before trailing empty lines in refs section
  let insertAt = newSectionLines.length;
  while (insertAt > 1 && !newSectionLines[insertAt - 1].trim()) {
    insertAt -= 1;
  }
  const extraLines = Object.entries(remaining).map(([k, v]) => `  ${k}: ${JSON.stringify(v)}`);
  newSectionLines.splice(insertAt, 0, ...extraLines);

  const merged = [
    ...lines.slice(0, refsStart),
    ...newSectionLines,
    ...lines.slice(refsEnd),
  ].join('\n');
  return merged.endsWith('\n') ? merged : `${merged}\n`;
}

async function resolveGitInfoForDir(dirPath) {
  try {
    const { stdout: topOut } = await execFileAsync('git', ['rev-parse', '--show-toplevel'], {
      cwd: dirPath,
      timeoutMs: 4000,
    });
    const toplevel = path.resolve(topOut.trim());
    if (!toplevel) return null;

    let remoteUrl = '';
    try {
      const { stdout: remOut } = await execFileAsync('git', ['remote', 'get-url', 'origin'], {
        cwd: toplevel,
        timeoutMs: 4000,
      });
      remoteUrl = remOut.trim();
    } catch {
      remoteUrl = '';
    }

    let commit = '';
    try {
      const { stdout: headOut } = await execFileAsync('git', ['rev-parse', 'HEAD'], {
        cwd: toplevel,
        timeoutMs: 4000,
      });
      commit = headOut.trim();
    } catch {
      commit = '';
    }

    let branch = '';
    try {
      const { stdout: brOut } = await execFileAsync('git', ['branch', '--show-current'], {
        cwd: toplevel,
        timeoutMs: 4000,
      });
      branch = brOut.trim();
    } catch {
      branch = '';
    }

    const rel = path.relative(toplevel, path.resolve(dirPath)).replace(/\\/g, '/');
    const subdir = rel && !rel.startsWith('..') && rel !== '.' ? rel : '';

    return {
      toplevel,
      rawGitUrl: remoteUrl,
      gitUrl: normalizePortableGitUrl(remoteUrl),
      commit,
      branch: branch || 'main',
      subdir,
    };
  } catch {
    return null;
  }
}

function safeReadJson(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

const KNOWN_PLUGIN_ZH_NAMES = {
  '@tomowang/dsh-tui': 'DSH 终端界面 (TUI)',
};

function readPluginDisplayMeta(pluginDir, pkg, pkgName) {
  let displayName = '';
  let description = '';

  if (pluginDir && fs.existsSync(pluginDir)) {
    const localeCandidates = [
      path.join(pluginDir, 'locale', 'zh.json'),
      path.join(pluginDir, 'locale', 'zh-CN.json'),
      path.join(pluginDir, 'locales', 'zh.json'),
      path.join(pluginDir, 'locales', 'zh-CN.json'),
    ];
    for (const locPath of localeCandidates) {
      const loc = safeReadJson(locPath);
      if (!loc || typeof loc !== 'object') continue;
      const title = String(loc.meta?.title || loc.title || '').trim();
      const desc = String(loc.meta?.description || loc.description || '').trim();
      if (title && !displayName) displayName = title;
      if (desc && !description) description = desc;
      if (displayName && description) break;
    }
  }

  if (!displayName) {
    displayName = String(pkg?.displayName || pkg?.dsh?.displayName || pkg?.dsh?.title || '').trim();
  }
  const pkgDesc = String(pkg?.description || '').trim();
  if (!description && pkgDesc) {
    description = pkgDesc;
  }
  if (!displayName && pkgDesc && /[\u4e00-\u9fff]/.test(pkgDesc)) {
    const lead = pkgDesc.split(/\s*[·：:—–-]\s*/)[0]?.trim() || '';
    if (lead && lead.length <= 24) {
      displayName = lead;
    }
  }
  if (!displayName && KNOWN_PLUGIN_ZH_NAMES[pkgName]) {
    displayName = KNOWN_PLUGIN_ZH_NAMES[pkgName];
  }

  return {
    displayName: displayName.slice(0, 60),
    description: description.slice(0, 220),
  };
}

/**
 * Inspect local `$DSH_HOME` and produce strongly structured snapshots for:
 * - `pluginsPayload` (goes into `dsh-plugins.enc.json`)
 * - `configPayload` (goes into `dsh-config.enc.json`)
 * - `summary` (100% redacted, safe to render in Web UI!)
 */
export async function captureDshEnvironment(opts = {}) {
  const dshHome = resolveDshHome(opts.dshHome, opts.env, opts.homeDir);
  const profilesDir = path.join(dshHome, 'profiles');
  const nowIso = new Date().toISOString();

  const profiles = {};
  const profilePatches = {};

  if (fs.existsSync(profilesDir)) {
    const entries = fs.readdirSync(profilesDir, { withFileTypes: true });
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      const profileName = ent.name;
      const profileDir = path.join(profilesDir, profileName);
      const pkgPath = path.join(profileDir, 'package.json');
      const pkg = safeReadJson(pkgPath);
      if (!pkg || typeof pkg !== 'object') continue;

      const bundles = Array.isArray(pkg.dsh?.profile?.bundles)
        ? pkg.dsh.profile.bundles.filter((b) => typeof b === 'string' && b.trim())
        : [];
      const bundleSet = new Set(bundles);
      const deps = pkg.dependencies && typeof pkg.dependencies === 'object' ? pkg.dependencies : {};
      const plugins = [];

      for (const [depName, rawSpec] of Object.entries(deps)) {
        const spec = String(rawSpec || '').trim();
        if (!spec) continue;
        const enabledInBundles = bundleSet.has(depName);

        if (spec.startsWith('link:') || spec.startsWith('file:')) {
          const targetRaw = spec.replace(/^(?:link:|file:)/, '');
          const rawAbsTarget = path.isAbsolute(targetRaw)
            ? path.resolve(targetRaw)
            : path.resolve(profileDir, targetRaw);
          let absTarget = rawAbsTarget;
          try {
            if (fs.existsSync(rawAbsTarget)) absTarget = fs.realpathSync(rawAbsTarget);
          } catch {
            absTarget = rawAbsTarget;
          }
          const targetPkg = safeReadJson(path.join(absTarget, 'package.json'));
          const displayMeta = readPluginDisplayMeta(absTarget, targetPkg, depName);
          const gitInfo = fs.existsSync(absTarget) ? await resolveGitInfoForDir(absTarget) : null;
          const hasRuntimeDeps = Boolean(targetPkg?.dependencies && Object.keys(targetPkg.dependencies).length > 0);
          const hasBuildScript = Boolean(targetPkg?.scripts?.build);
          const overrideRaw = opts.sourceOverrides && typeof opts.sourceOverrides === 'object'
            ? String(opts.sourceOverrides[depName] || '').trim()
            : '';
          const overrideUrl = overrideRaw ? normalizePortableGitUrl(overrideRaw) : '';

          if (overrideUrl) {
            plugins.push({
              name: depName,
              displayName: displayMeta.displayName,
              description: displayMeta.description,
              kind: 'git',
              spec,
              gitUrl: overrideUrl,
              branch: gitInfo?.branch || 'main',
              commit: gitInfo?.commit || '',
              subdir: gitInfo?.subdir || '',
              version: String(targetPkg?.version || ''),
              enabledInBundles,
              hasRuntimeDeps,
              hasBuildScript,
              portable: true,
              warning: '',
            });
          } else if (gitInfo?.gitUrl) {
            plugins.push({
              name: depName,
              displayName: displayMeta.displayName,
              description: displayMeta.description,
              kind: 'git',
              spec,
              gitUrl: gitInfo.gitUrl,
              branch: gitInfo.branch || 'main',
              commit: gitInfo.commit || '',
              subdir: gitInfo.subdir || '',
              version: String(targetPkg?.version || ''),
              enabledInBundles,
              hasRuntimeDeps,
              hasBuildScript,
              portable: true,
              warning: '',
            });
          } else {
            // Fallback to package.json repository field if present
            const repoUrlRaw = typeof targetPkg?.repository === 'string'
              ? targetPkg.repository
              : (targetPkg?.repository?.url || '');
            const fallbackUrl = normalizePortableGitUrl(repoUrlRaw);
            const fallbackSubdir = typeof targetPkg?.repository === 'object'
              ? String(targetPkg.repository.directory || '').replace(/^\/+|\/+$/g, '')
              : '';
            if (fallbackUrl) {
              plugins.push({
                name: depName,
                displayName: displayMeta.displayName,
                description: displayMeta.description,
                kind: 'git',
                spec,
                gitUrl: fallbackUrl,
                branch: 'main',
                commit: gitInfo?.commit || '',
                subdir: fallbackSubdir,
                version: String(targetPkg?.version || ''),
                enabledInBundles,
                hasRuntimeDeps,
                hasBuildScript,
                portable: true,
                warning: '',
              });
            } else {
              plugins.push({
                name: depName,
                displayName: displayMeta.displayName,
                description: displayMeta.description,
                kind: 'local-only',
                spec,
                localPath: absTarget,
                version: String(targetPkg?.version || ''),
                enabledInBundles,
                hasRuntimeDeps,
                hasBuildScript,
                portable: false,
                warning: '本地软链插件尚未关联 Git 远端仓库，无法在新机自动安装',
              });
            }
          }
        } else if (/^(github:|git\+|https?:\/\/|ssh:\/\/)/i.test(spec)) {
          const installedDir = path.join(profileDir, 'node_modules', ...depName.split('/'));
          const installedPkg = safeReadJson(path.join(installedDir, 'package.json'));
          const displayMeta = readPluginDisplayMeta(installedDir, installedPkg, depName);
          plugins.push({
            name: depName,
            displayName: displayMeta.displayName,
            description: displayMeta.description,
            kind: 'spec',
            spec,
            version: String(installedPkg?.version || ''),
            enabledInBundles,
            portable: true,
            warning: '',
          });
        } else {
          const installedDir = path.join(profileDir, 'node_modules', ...depName.split('/'));
          const installedPkg = safeReadJson(path.join(installedDir, 'package.json'));
          const displayMeta = readPluginDisplayMeta(installedDir, installedPkg, depName);
          plugins.push({
            name: depName,
            displayName: displayMeta.displayName,
            description: displayMeta.description,
            kind: 'npm',
            spec,
            resolvedVersion: String(installedPkg?.version || ''),
            version: String(installedPkg?.version || spec),
            enabledInBundles,
            portable: true,
            warning: '',
          });
        }
      }

      plugins.sort((a, b) => a.name.localeCompare(b.name));
      profiles[profileName] = { bundles, plugins };

      // Profile cordis.patch.yml
      const patchFile = path.join(profileDir, 'cordis.patch.yml');
      if (fs.existsSync(patchFile)) {
        try {
          const rawPatch = fs.readFileSync(patchFile, 'utf8');
          const cleanPatch = stripMachineLocalPatchBlocks(rawPatch);
          if (cleanPatch) {
            profilePatches[profileName] = `${cleanPatch}\n`;
          }
        } catch {
          // ignore unreadable patch
        }
      }
    }
  }

  // Global ~/.dsh/settings.yaml
  let settingsYaml = '';
  const settingsPath = path.join(dshHome, 'settings.yaml');
  if (fs.existsSync(settingsPath)) {
    try {
      settingsYaml = fs.readFileSync(settingsPath, 'utf8');
    } catch {
      settingsYaml = '';
    }
  }

  // Strictly parse ONLY `refs:` (API Keys) from ~/.dsh/.credentials.yaml — NEVER `records:`!
  let credentialRefs = {};
  const credPath = path.join(dshHome, '.credentials.yaml');
  if (fs.existsSync(credPath)) {
    try {
      credentialRefs = parseCredentialsYamlRefs(fs.readFileSync(credPath, 'utf8'));
    } catch {
      credentialRefs = {};
    }
  }

  const pluginsPayload = {
    schemaVersion: 1,
    capturedAt: nowIso,
    sourceHost: os.hostname(),
    sourcePlatform: process.platform,
    sourceArch: process.arch,
    profiles,
  };

  const configPayload = {
    schemaVersion: 1,
    capturedAt: nowIso,
    sourceHost: os.hostname(),
    sourcePlatform: process.platform,
    profilePatches,
    settingsYaml,
    credentialRefs,
  };

  const summary = summarizeDshEnvironment(pluginsPayload, configPayload, { dshHome });
  return { dshHome, pluginsPayload, configPayload, summary };
}

/**
 * Redacted non-secret summary of a captured or remote DSH environment snapshot.
 */
export function summarizeDshEnvironment(pluginsPayload, configPayload, { dshHome = '' } = {}) {
  const profiles = pluginsPayload?.profiles || {};
  const profilePatches = configPayload?.profilePatches || {};
  const settingsYaml = String(configPayload?.settingsYaml || '');
  const credentialRefs = configPayload?.credentialRefs || {};

  const profileSummaries = Object.entries(profiles).map(([name, info]) => {
    const plugins = Array.isArray(info?.plugins) ? info.plugins : [];
    const bundles = Array.isArray(info?.bundles) ? info.bundles : [];
    const portableCount = plugins.filter((p) => p.portable).length;
    const localOnlyCount = plugins.filter((p) => !p.portable).length;
    return {
      name,
      bundlesCount: bundles.length,
      bundles,
      pluginsCount: plugins.length,
      portableCount,
      localOnlyCount,
      hasCordisPatch: Boolean(profilePatches[name]),
      cordisPatchBytes: profilePatches[name] ? Buffer.byteLength(profilePatches[name], 'utf8') : 0,
      plugins: plugins.map((p) => ({
        name: p.name,
        displayName: p.displayName || '',
        description: p.description || '',
        kind: p.kind,
        gitUrl: p.gitUrl || '',
        branch: p.branch || '',
        commit: p.commit || '',
        subdir: p.subdir || '',
        spec: p.kind === 'local-only' ? '' : (p.spec || ''),
        version: p.version || p.resolvedVersion || '',
        enabledInBundles: Boolean(p.enabledInBundles),
        portable: Boolean(p.portable),
        warning: p.warning || '',
      })),
    };
  }).sort((a, b) => a.name.localeCompare(b.name));

  const refSummaries = Object.entries(credentialRefs)
    .filter(([k, v]) => POSIX_REF_KEY_RE.test(k) && typeof v === 'string' && v.length > 0)
    .map(([key, val]) => ({
      key,
      masked: maskSecretPreview(val),
    }))
    .sort((a, b) => a.key.localeCompare(b.key));

  return {
    dshHome,
    capturedAt: pluginsPayload?.capturedAt || configPayload?.capturedAt || null,
    sourceHost: pluginsPayload?.sourceHost || configPayload?.sourceHost || '',
    sourcePlatform: pluginsPayload?.sourcePlatform || configPayload?.sourcePlatform || '',
    profiles: profileSummaries,
    hasSettingsYaml: Boolean(settingsYaml),
    settingsYamlBytes: settingsYaml ? Buffer.byteLength(settingsYaml, 'utf8') : 0,
    credentialRefs: refSummaries,
    bootstrapCommand: BOOTSTRAP_INSTALL_CMD,
  };
}

/**
 * Dry-Run Diff Preview comparing remote decrypted snapshots against current machine's live DSH state.
 * NEVER exposes plaintext secrets.
 */
export function buildRestorePlan({ remotePlugins, remoteConfig, localCaptured }) {
  const rProfiles = remotePlugins?.profiles || {};
  const lProfiles = localCaptured?.pluginsPayload?.profiles || {};
  const rPatches = remoteConfig?.profilePatches || {};
  const lPatches = localCaptured?.configPayload?.profilePatches || {};
  const rSettings = String(remoteConfig?.settingsYaml || '');
  const lSettings = String(localCaptured?.configPayload?.settingsYaml || '');
  const rRefs = remoteConfig?.credentialRefs || {};
  const lRefs = localCaptured?.configPayload?.credentialRefs || {};

  const profilesPlan = [];
  for (const [profileName, rInfo] of Object.entries(rProfiles)) {
    const lInfo = lProfiles[profileName] || { bundles: [], plugins: [] };
    const localPluginMap = new Map((lInfo.plugins || []).map((p) => [p.name, p]));
    const localBundleSet = new Set(lInfo.bundles || []);

    const plugins = (rInfo.plugins || []).map((rp) => {
      const lp = localPluginMap.get(rp.name);
      let status = 'install';
      if (!rp.portable) {
        status = 'unportable';
      } else if (lp) {
        const sameGit = rp.kind === 'git' && lp.kind === 'git' && lp.gitUrl === rp.gitUrl && (!rp.commit || lp.commit === rp.commit);
        const sameNpm = rp.kind === 'npm' && lp.kind === 'npm' && (lp.resolvedVersion === rp.resolvedVersion || lp.spec === rp.spec);
        const sameSpec = rp.kind === 'spec' && lp.spec === rp.spec;
        status = (sameGit || sameNpm || sameSpec) ? 'installed' : 'update';
      }
      const isSelf = rp.name === SELF_PKG_NAME;
      return {
        name: rp.name,
        displayName: rp.displayName || lp?.displayName || '',
        description: rp.description || lp?.description || '',
        kind: rp.kind,
        gitUrl: rp.gitUrl || '',
        branch: rp.branch || '',
        commit: rp.commit || '',
        subdir: rp.subdir || '',
        spec: rp.kind === 'local-only' ? '' : (rp.spec || ''),
        version: rp.version || rp.resolvedVersion || '',
        enabledInBundles: Boolean(rp.enabledInBundles),
        portable: Boolean(rp.portable),
        warning: rp.warning || '',
        isSelf,
        status,
        recommendedSelect: rp.portable && !isSelf && (status === 'install' || status === 'update'),
      };
    });

    const missingBundles = (rInfo.bundles || []).filter((b) => !localBundleSet.has(b));
    const rPatch = rPatches[profileName] || '';
    const lPatch = lPatches[profileName] || '';
    const patchStatus = !rPatch
      ? 'absent'
      : (!lPatch ? 'new' : (sha256Text(rPatch) === sha256Text(lPatch) ? 'same' : 'changed'));

    profilesPlan.push({
      name: profileName,
      plugins,
      bundles: rInfo.bundles || [],
      missingBundles,
      cordisPatch: {
        status: patchStatus,
        remoteBytes: Buffer.byteLength(rPatch, 'utf8'),
        localBytes: Buffer.byteLength(lPatch, 'utf8'),
      },
    });
  }
  profilesPlan.sort((a, b) => a.name.localeCompare(b.name));

  const settingsStatus = !rSettings
    ? 'absent'
    : (!lSettings ? 'new' : (sha256Text(rSettings) === sha256Text(lSettings) ? 'same' : 'changed'));

  const credentialRefsPlan = Object.entries(rRefs)
    .filter(([k, v]) => POSIX_REF_KEY_RE.test(k) && typeof v === 'string' && v.length > 0)
    .map(([key, val]) => {
      const localVal = lRefs[key];
      const status = !localVal ? 'new' : (sha256Text(val) === sha256Text(localVal) ? 'same' : 'changed');
      return {
        key,
        masked: maskSecretPreview(val),
        status,
        recommendedSelect: status !== 'same',
      };
    })
    .sort((a, b) => a.key.localeCompare(b.key));

  return {
    capturedAt: remotePlugins?.capturedAt || remoteConfig?.capturedAt || null,
    sourceHost: remotePlugins?.sourceHost || remoteConfig?.sourceHost || '',
    sourcePlatform: remotePlugins?.sourcePlatform || remoteConfig?.sourcePlatform || '',
    hasPluginsSnapshot: Boolean(remotePlugins),
    hasConfigSnapshot: Boolean(remoteConfig),
    profiles: profilesPlan,
    settingsYaml: {
      status: settingsStatus,
      remoteBytes: Buffer.byteLength(rSettings, 'utf8'),
      localBytes: Buffer.byteLength(lSettings, 'utf8'),
    },
    credentialRefs: credentialRefsPlan,
  };
}

/**
 * Create a timestamped local backup of `$DSH_HOME` config & profile files before restore.
 */
export function createDshBackup(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const dshHome = resolveDshHome(opts.dshHome, opts.env, opts.homeDir);
  const backupsDir = resolveBackupsDir(dataDir);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupId = `${stamp}-${crypto.randomBytes(3).toString('hex')}`;
  const backupDir = path.join(backupsDir, backupId);
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });

  const files = [];
  const copyIfExists = (relPath) => {
    const src = path.join(dshHome, relPath);
    if (!fs.existsSync(src)) return;
    const dst = path.join(backupDir, 'files', relPath);
    fs.mkdirSync(path.dirname(dst), { recursive: true, mode: 0o700 });
    fs.copyFileSync(src, dst);
    try { fs.chmodSync(dst, 0o600); } catch {}
    files.push(relPath);
  };

  copyIfExists('settings.yaml');
  copyIfExists('.credentials.yaml');

  const profilesDir = path.join(dshHome, 'profiles');
  if (fs.existsSync(profilesDir)) {
    for (const ent of fs.readdirSync(profilesDir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      copyIfExists(path.posix.join('profiles', ent.name, 'package.json'));
      copyIfExists(path.posix.join('profiles', ent.name, 'cordis.patch.yml'));
    }
  }

  const manifest = {
    id: backupId,
    createdAt: new Date().toISOString(),
    dshHome,
    reason: String(opts.reason || 'pre-restore'),
    files,
  };
  atomicWriteText(path.join(backupDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 0o600);

  // Prune older backups beyond MAX_BACKUPS
  try {
    const dirs = fs.readdirSync(backupsDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort()
      .reverse();
    for (const old of dirs.slice(MAX_BACKUPS)) {
      fs.rmSync(path.join(backupsDir, old), { recursive: true, force: true });
    }
  } catch {
    // ignore cleanup error
  }

  return manifest;
}

export function listDshBackups(opts = {}) {
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const backupsDir = resolveBackupsDir(dataDir);
  if (!fs.existsSync(backupsDir)) return [];
  const out = [];
  for (const ent of fs.readdirSync(backupsDir, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const manifest = safeReadJson(path.join(backupsDir, ent.name, 'manifest.json'));
    if (manifest && manifest.id) {
      out.push({
        id: manifest.id,
        createdAt: manifest.createdAt || null,
        reason: manifest.reason || 'pre-restore',
        fileCount: Array.isArray(manifest.files) ? manifest.files.length : 0,
        files: Array.isArray(manifest.files) ? manifest.files : [],
      });
    }
  }
  out.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
  return out;
}

export function rollbackDshBackup(backupId, opts = {}) {
  const cleanId = String(backupId || '').trim();
  if (!cleanId || !/^[A-Za-z0-9._-]+$/.test(cleanId) || cleanId.includes('..')) {
    throw createAuthError('AUTH_INVALID_INPUT', '无效的备份 ID');
  }
  const dataDir = resolveDataDir(opts.dataDir, opts.env, opts.homeDir);
  const dshHome = resolveDshHome(opts.dshHome, opts.env, opts.homeDir);
  const backupDir = path.join(resolveBackupsDir(dataDir), cleanId);
  const manifest = safeReadJson(path.join(backupDir, 'manifest.json'));
  if (!manifest || !Array.isArray(manifest.files)) {
    throw createAuthError('AUTH_NOT_FOUND', `未找到指定备份: ${cleanId}`, 404);
  }

  const restored = [];
  for (const relPath of manifest.files) {
    if (relPath.includes('..') || path.isAbsolute(relPath)) continue;
    const src = path.join(backupDir, 'files', relPath);
    if (!fs.existsSync(src)) continue;
    const dst = path.join(dshHome, relPath);
    const content = fs.readFileSync(src, 'utf8');
    atomicWriteText(dst, content, 0o600);
    restored.push(relPath);
  }
  return { ok: true, backupId: cleanId, restored };
}

function safePackageDirName(pkgName) {
  return String(pkgName || 'plugin').replace(/^@/, '').replace(/[^A-Za-z0-9._-]+/g, '__');
}

function buildGitEnv(proxy = '', githubToken = '', gitUrl = '') {
  const env = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
  if (proxy) {
    env.HTTPS_PROXY = proxy;
    env.HTTP_PROXY = proxy;
  }
  // Inject GitHub PAT strictly via transient GIT_CONFIG_COUNT env so token NEVER lands in `.git/config` or argv!
  if (githubToken && /^https:\/\/github\.com\//i.test(String(gitUrl || ''))) {
    const basic = Buffer.from(`x-access-token:${githubToken}`, 'utf8').toString('base64');
    const existingCount = Number(env.GIT_CONFIG_COUNT || 0) || 0;
    env.GIT_CONFIG_COUNT = String(existingCount + 1);
    env[`GIT_CONFIG_KEY_${existingCount}`] = 'http.https://github.com/.extraheader';
    env[`GIT_CONFIG_VALUE_${existingCount}`] = `AUTHORIZATION: basic ${basic}`;
  }
  return env;
}

async function defaultCloneOrUpdateGitPlugin({ plugin, targetDir, pinCommits = true, proxy = '', githubToken = '' }) {
  const gitEnv = buildGitEnv(proxy, githubToken, plugin.gitUrl);
  fs.mkdirSync(path.dirname(targetDir), { recursive: true, mode: 0o700 });

  if (!fs.existsSync(path.join(targetDir, '.git'))) {
    if (fs.existsSync(targetDir)) {
      fs.rmSync(targetDir, { recursive: true, force: true });
    }
    await execFileAsync('git', ['clone', '--quiet', plugin.gitUrl, targetDir], {
      env: gitEnv,
      timeoutMs: 120000,
    });
  } else {
    await execFileAsync('git', ['fetch', '--all', '--tags', '--quiet'], {
      cwd: targetDir,
      env: gitEnv,
      timeoutMs: 90000,
    });
  }

  if (pinCommits && plugin.commit && /^[0-9a-f]{7,40}$/i.test(plugin.commit)) {
    try {
      await execFileAsync('git', ['checkout', '--quiet', plugin.commit], {
        cwd: targetDir,
        env: gitEnv,
        timeoutMs: 30000,
      });
    } catch {
      if (plugin.branch) {
        await execFileAsync('git', ['checkout', '--quiet', `origin/${plugin.branch}`], {
          cwd: targetDir,
          env: gitEnv,
          timeoutMs: 30000,
        }).catch(() => {});
      }
    }
  } else if (plugin.branch) {
    await execFileAsync('git', ['checkout', '--quiet', `origin/${plugin.branch}`], {
      cwd: targetDir,
      env: gitEnv,
      timeoutMs: 30000,
    }).catch(() => {});
  }

  const pluginDir = plugin.subdir ? path.resolve(targetDir, plugin.subdir) : targetDir;
  if (!fs.existsSync(path.join(pluginDir, 'package.json'))) {
    throw new Error(`仓库中未找到插件 package.json: ${plugin.subdir || '.'}`);
  }

  // Install production runtime dependencies only when the plugin actually declares them
  const pluginPkg = safeReadJson(path.join(pluginDir, 'package.json'));
  const hasProdDeps = Boolean(pluginPkg?.dependencies && Object.keys(pluginPkg.dependencies).length > 0);
  if (hasProdDeps && !fs.existsSync(path.join(pluginDir, 'node_modules'))) {
    const depEnv = { ...process.env };
    if (proxy) {
      depEnv.HTTPS_PROXY = proxy;
      depEnv.HTTP_PROXY = proxy;
    }
    try {
      await execFileAsync('pnpm', ['install', '--prod', '--ignore-scripts'], {
        cwd: pluginDir,
        env: depEnv,
        timeoutMs: 180000,
      });
    } catch {
      await execFileAsync('npm', ['install', '--omit=dev', '--ignore-scripts'], {
        cwd: pluginDir,
        env: depEnv,
        timeoutMs: 180000,
      });
    }
  }

  return pluginDir;
}

async function defaultRunDshPluginAdd({ profile, spec, proxy = '', dshHome = '' }) {
  const env = { ...process.env };
  if (dshHome) env.DSH_HOME = dshHome;
  if (proxy) {
    env.HTTPS_PROXY = proxy;
    env.HTTP_PROXY = proxy;
  }
  await execFileAsync('dsh', ['plugin', '--profile', profile, 'add', spec], {
    env,
    timeoutMs: 180000,
  });
}

function reconcileProfileBundles(profileDir, desiredBundles = []) {
  const pkgPath = path.join(profileDir, 'package.json');
  const pkg = safeReadJson(pkgPath);
  if (!pkg || typeof pkg !== 'object') return false;
  if (!pkg.dsh || typeof pkg.dsh !== 'object') pkg.dsh = {};
  if (!pkg.dsh.profile || typeof pkg.dsh.profile !== 'object') pkg.dsh.profile = {};
  const existing = Array.isArray(pkg.dsh.profile.bundles) ? [...pkg.dsh.profile.bundles] : [];
  let changed = false;
  for (const b of desiredBundles) {
    if (typeof b === 'string' && b.trim() && !existing.includes(b)) {
      existing.push(b);
      changed = true;
    }
  }
  if (changed) {
    pkg.dsh.profile.bundles = existing;
    atomicWriteText(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, 0o600);
  }
  return changed;
}

/**
 * Execute modular one-click restore with automatic pre-restore backup and step-by-step audit log.
 */
export async function executeDshRestore({
  remotePlugins,
  remoteConfig,
  options = {},
  ctx = {},
  storeOpts = {},
  proxy = '',
  githubToken = '',
  deps = {},
}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const dshHome = resolveDshHome(storeOpts.dshHome, storeOpts.env, storeOpts.homeDir);
  const installedDir = resolveInstalledPluginsDir(dataDir);

  const clonePluginFn = deps.cloneOrUpdateGitPlugin || defaultCloneOrUpdateGitPlugin;
  const runDshPluginAddFn = deps.runDshPluginAdd || defaultRunDshPluginAdd;

  const restorePlugins = options.restorePlugins !== false;
  const restoreConfigs = options.restoreConfigs !== false;
  const restoreCredentialRefs = Boolean(options.restoreCredentialRefs);
  const pinCommits = options.pinCommits !== false;
  const selectedProfiles = Array.isArray(options.selectedProfiles) && options.selectedProfiles.length > 0
    ? new Set(options.selectedProfiles)
    : null;
  const selectedPlugins = Array.isArray(options.selectedPlugins)
    ? new Set(options.selectedPlugins) // entries shaped `${profile}:${pkgName}` or `${pkgName}`
    : null;
  const selectedRefKeys = Array.isArray(options.selectedRefKeys)
    ? new Set(options.selectedRefKeys)
    : null;

  const backup = createDshBackup({ ...storeOpts, reason: 'pre-restore' });
  const steps = [];
  const summaryCounts = {
    pluginsInstalled: 0,
    pluginsSkipped: 0,
    pluginsFailed: 0,
    configsRestored: 0,
    refsRestored: 0,
  };

  // 1. Restore Plugins per profile
  if (restorePlugins && remotePlugins?.profiles) {
    for (const [profileName, prof] of Object.entries(remotePlugins.profiles)) {
      if (selectedProfiles && !selectedProfiles.has(profileName)) continue;
      const profileDir = path.join(dshHome, 'profiles', profileName);
      const installedBundleNames = [];

      for (const plugin of prof.plugins || []) {
        const keyWithProfile = `${profileName}:${plugin.name}`;
        if (selectedPlugins && !selectedPlugins.has(keyWithProfile) && !selectedPlugins.has(plugin.name)) {
          summaryCounts.pluginsSkipped += 1;
          continue;
        }
        if (!plugin.portable) {
          summaryCounts.pluginsSkipped += 1;
          steps.push({
            kind: 'plugin',
            profile: profileName,
            target: plugin.name,
            status: 'skipped',
            message: plugin.warning || '仅本机开发插件，无远端仓库，已跳过',
          });
          continue;
        }

        try {
          if (plugin.kind === 'git') {
            const checkoutDir = path.join(installedDir, safePackageDirName(plugin.name));
            const pluginDir = await clonePluginFn({
              plugin,
              targetDir: checkoutDir,
              pinCommits,
              proxy,
              githubToken,
            });
            await runDshPluginAddFn({
              profile: profileName,
              spec: `link:${pluginDir}`,
              proxy,
              dshHome,
            });
            if (plugin.enabledInBundles) installedBundleNames.push(plugin.name);
            summaryCounts.pluginsInstalled += 1;
            steps.push({
              kind: 'plugin',
              profile: profileName,
              target: plugin.name,
              status: 'ok',
              message: `已从 Git 恢复并安装 (${plugin.gitUrl}${plugin.commit ? ` @ ${plugin.commit.slice(0, 7)}` : ''})`,
            });
          } else {
            const installSpec = plugin.kind === 'npm'
              ? (plugin.resolvedVersion ? `${plugin.name}@${plugin.resolvedVersion}` : `${plugin.name}@${plugin.spec}`)
              : plugin.spec;
            await runDshPluginAddFn({
              profile: profileName,
              spec: installSpec,
              proxy,
              dshHome,
            });
            if (plugin.enabledInBundles) installedBundleNames.push(plugin.name);
            summaryCounts.pluginsInstalled += 1;
            steps.push({
              kind: 'plugin',
              profile: profileName,
              target: plugin.name,
              status: 'ok',
              message: `已安装 ${installSpec}`,
            });
          }
        } catch (err) {
          summaryCounts.pluginsFailed += 1;
          steps.push({
            kind: 'plugin',
            profile: profileName,
            target: plugin.name,
            status: 'failed',
            message: redactSecretText(err?.message || String(err), [githubToken]),
          });
        }
      }

      // Preserve built-in & restored bundles order
      const desiredBundles = [
        ...(prof.bundles || []).filter((b) => b.startsWith('@deepseek-ai/')),
        ...installedBundleNames,
      ];
      if (desiredBundles.length > 0 && fs.existsSync(path.join(profileDir, 'package.json'))) {
        reconcileProfileBundles(profileDir, desiredBundles);
      }
    }
  }

  // 2. Restore DSH Configs (profile cordis.patch.yml + global settings.yaml)
  if (restoreConfigs && remoteConfig) {
    const patches = remoteConfig.profilePatches || {};
    for (const [profileName, patchText] of Object.entries(patches)) {
      if (selectedProfiles && !selectedProfiles.has(profileName)) continue;
      if (!patchText || typeof patchText !== 'string') continue;
      const dst = path.join(dshHome, 'profiles', profileName, 'cordis.patch.yml');
      const clean = `${stripMachineLocalPatchBlocks(patchText)}\n`;
      atomicWriteText(dst, clean, 0o600);
      summaryCounts.configsRestored += 1;
      steps.push({
        kind: 'config',
        profile: profileName,
        target: `profiles/${profileName}/cordis.patch.yml`,
        status: 'ok',
        message: '已恢复 Profile 补丁配置',
      });
    }

    if (options.restoreSettingsYaml !== false && remoteConfig.settingsYaml) {
      const dst = path.join(dshHome, 'settings.yaml');
      atomicWriteText(dst, String(remoteConfig.settingsYaml), 0o600);
      summaryCounts.configsRestored += 1;
      steps.push({
        kind: 'config',
        profile: 'global',
        target: 'settings.yaml',
        status: 'ok',
        message: '已恢复全局 DSH 设置',
      });
    }
  }

  // 3. Restore API Key `refs:` ONLY (NEVER touching `records:`!)
  if (restoreCredentialRefs && remoteConfig?.credentialRefs) {
    const credentialsSvc = typeof ctx?.get === 'function' ? ctx.get('credentials') : ctx?.credentials;
    const refsToApply = {};
    for (const [k, v] of Object.entries(remoteConfig.credentialRefs)) {
      if (!POSIX_REF_KEY_RE.test(k) || typeof v !== 'string' || !v) continue;
      if (selectedRefKeys && !selectedRefKeys.has(k)) continue;
      refsToApply[k] = v;
    }

    const keys = Object.keys(refsToApply);
    if (keys.length > 0) {
      if (credentialsSvc && typeof credentialsSvc.set === 'function') {
        for (const k of keys) {
          try {
            await credentialsSvc.set(k, refsToApply[k]);
            summaryCounts.refsRestored += 1;
            steps.push({
              kind: 'credential-ref',
              profile: 'global',
              target: k,
              status: 'ok',
              message: '已通过 DSH 凭据服务安全写入 API Key 引用（热生效）',
            });
          } catch (err) {
            steps.push({
              kind: 'credential-ref',
              profile: 'global',
              target: k,
              status: 'failed',
              message: redactSecretText(err?.message || String(err), Object.values(refsToApply)),
            });
          }
        }
      } else {
        const credPath = path.join(dshHome, '.credentials.yaml');
        const existing = fs.existsSync(credPath) ? fs.readFileSync(credPath, 'utf8') : '';
        const merged = mergeCredentialsYamlRefs(existing, refsToApply);
        atomicWriteText(credPath, merged, 0o600);
        for (const k of keys) {
          summaryCounts.refsRestored += 1;
          steps.push({
            kind: 'credential-ref',
            profile: 'global',
            target: k,
            status: 'ok',
            message: '已安全合并写入 .credentials.yaml refs 分区（未改动本机登录态）',
          });
        }
      }
    }
  }

  return {
    ok: summaryCounts.pluginsFailed === 0,
    backupId: backup.id,
    counts: summaryCounts,
    steps,
    restartRecommended: summaryCounts.pluginsInstalled > 0 || summaryCounts.configsRestored > 0,
  };
}
