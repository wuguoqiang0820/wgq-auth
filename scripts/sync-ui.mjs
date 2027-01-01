#!/usr/bin/env node
/**
 * Sync official @wgq/workbench-ui tokens.css + workbench.css into client.js
 * with scoped `.au-` class prefix (keeping `--wb-*` design tokens untouched).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLIENT_JS = path.join(ROOT, 'client.js');
const BEGIN_MARK = '/* @workbench-ui:begin */';
const END_MARK = '/* @workbench-ui:end */';

const kitCandidates = [
  path.join(ROOT, 'node_modules', '@wgq', 'workbench-ui'),
  path.resolve(ROOT, '..', 'workbench-ui-kit'),
];
const kitDir = kitCandidates.find((d) => fs.existsSync(path.join(d, 'tokens.css')) && fs.existsSync(path.join(d, 'workbench.css')));
if (!kitDir) {
  console.error('@wgq/workbench-ui not found. Run `pnpm install` to install github:wuguoqiang0820/workbench-ui-kit.');
  process.exit(1);
}

const kitPkg = JSON.parse(fs.readFileSync(path.join(kitDir, 'package.json'), 'utf8'));
// Sanitize backticks in CSS comments so the synced CSS embeds cleanly inside a JS template literal
const sanitizeForTemplate = (css) => css.replace(/`/g, "'").replace(/\$\{/g, '$\\{').trim();
const tokensCss = sanitizeForTemplate(fs.readFileSync(path.join(kitDir, 'tokens.css'), 'utf8'));
const workbenchRaw = sanitizeForTemplate(fs.readFileSync(path.join(kitDir, 'workbench.css'), 'utf8'));

// Scope `.wb-*` utility/component classes & `@keyframes wb-*` to `.au-*` to avoid
// cross-plugin class collisions in DSH Web while preserving `--wb-*` CSS variables.
const workbenchScoped = workbenchRaw
  .replace(/\.wb-/g, '.au-')
  .replace(/@keyframes\s+wb-/g, '@keyframes au-')
  .replace(/animation:\s*wb-/g, 'animation: au-');

const syncedBlock = [
  BEGIN_MARK,
  `/* Synced from @wgq/workbench-ui@${kitPkg.version} (github:wuguoqiang0820/workbench-ui-kit) — run 'npm run sync:ui' to refresh */`,
  tokensCss,
  '',
  workbenchScoped,
  END_MARK,
].join('\n');

const source = fs.readFileSync(CLIENT_JS, 'utf8');
const beginIdx = source.indexOf(BEGIN_MARK);
const endIdx = source.indexOf(END_MARK);
if (beginIdx < 0 || endIdx < 0 || endIdx < beginIdx) {
  console.error(`Missing ${BEGIN_MARK} ... ${END_MARK} markers in client.js`);
  process.exit(1);
}

const nextSource = source.slice(0, beginIdx) + syncedBlock + source.slice(endIdx + END_MARK.length);
if (process.argv.includes('--check')) {
  if (nextSource !== source) {
    console.error('client.js @wgq/workbench-ui CSS block is out of sync. Run `npm run sync:ui`.');
    process.exit(1);
  }
  console.log('workbench-ui-sync: in sync');
  process.exit(0);
}

fs.writeFileSync(CLIENT_JS, nextSource, 'utf8');
console.log(`Synced @wgq/workbench-ui@${kitPkg.version} (tokens.css + workbench.css -> .au-*) into client.js`);
