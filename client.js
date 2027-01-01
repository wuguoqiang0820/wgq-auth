/**
 * @wgq/dsh-auth — DSH Web Client half (lazy-CJS, zero external dependencies).
 *
 * - Login-free direct entry: simply configure your GitHub Private Repository, PAT Token,
 *   and strong encryption passphrase (Magpie-style) to enable encrypted sync, injection & restore.
 * - Strong encryption (`scrypt N=65536 + HKDF-SHA256 + AES-256-GCM + AAD`) stored in a verified PRIVATE GitHub repo.
 * - Styled natively with `@wgq/workbench-ui` tokens + automatic `--dsw-alias-*` DSH host bridge.
 * - Zero boot overhead & zero plaintext secret rendering.
 */
window.__ModuleLoader__.load({
  id: '@wgq/dsh-auth',
  factory: (require) => {
    const React = require('react');
    const { useCallback, useEffect, useMemo, useRef, useState } = React;
    const h = React.createElement;

    const PKG_NAME = '@wgq/dsh-auth';
    const PANEL_KEY = 'wgq-auth';
    const PANEL_LABEL = '凭据中心';
    const STYLE_ID = 'wgq-auth-workbench-css';
    const API_BASE = '/auth/api';
    const FINE_GRAINED_PAT_URL = 'https://github.com/settings/personal-access-tokens/new';
    const CLASSIC_PAT_URL = 'https://github.com/settings/tokens/new?scopes=repo&description=DSH%20Auth%20Vault';

    /* @workbench-css */
    const CSS = `
/* @workbench-ui:begin */
/* Synced from @wgq/workbench-ui@0.1.0 (github:wuguoqiang0820/workbench-ui-kit) — run 'npm run sync:ui' to refresh */
/* @wgq/workbench-ui · Design Tokens (Light / Dark + Automatic DSH Host Bridge)
 *
 * Single source of truth for both standalone web apps and DeepSeek Harness (DSH)
 * plugins:
 * - Inside DSH, '--wb-*' automatically inherits '--dsw-alias-*' tokens.
 * - Outside DSH, '--wb-*' falls back cleanly to the built-in Light/Dark palette
 *   (prefers-color-scheme + optional [data-theme="light"|"dark"] override).
 */

:root {
  /* Raw Light Palette */
  --wb-raw-bg: #f6f7f9;
  --wb-raw-surface-1: #ffffff;
  --wb-raw-surface-2: #eef1f6;
  --wb-raw-input: #ffffff;
  --wb-raw-border-1: rgba(15, 23, 42, 0.11);
  --wb-raw-border-2: rgba(15, 23, 42, 0.2);
  --wb-raw-border-3: rgba(15, 23, 42, 0.3);
  --wb-raw-text-1: #181d27;
  --wb-raw-text-2: #5c667a;
  --wb-raw-text-3: #7b869c;
  --wb-raw-brand: #2563eb;
  --wb-raw-brand-hover: #1d4ed8;
  --wb-raw-brand-fg: #ffffff;
  --wb-raw-brand-soft: rgba(37, 99, 235, 0.13);
  --wb-raw-ok: #16a34a;
  --wb-raw-ok-soft: rgba(22, 163, 74, 0.13);
  --wb-raw-warn: #d97706;
  --wb-raw-warn-soft: rgba(217, 119, 6, 0.14);
  --wb-raw-err: #dc2626;
  --wb-raw-err-soft: rgba(220, 38, 38, 0.12);
  --wb-raw-purple: #7c3aed;
  --wb-raw-purple-soft: rgba(124, 58, 237, 0.13);
  --wb-raw-hover: rgba(15, 23, 42, 0.045);
  --wb-raw-hover-danger: rgba(220, 38, 38, 0.1);
  --wb-raw-focus: rgba(37, 99, 235, 0.24);
  --wb-raw-shadow-sm: 0 1px 3px rgba(15, 23, 42, 0.07);
  --wb-raw-shadow-md: 0 8px 24px rgba(15, 23, 42, 0.09);
  --wb-raw-shadow-lg: 0 24px 60px rgba(15, 23, 42, 0.22);

  /* High-contrast Dark Terminal Surface (constant across light/dark modes) */
  --wb-term-bg: #0d1117;
  --wb-term-bar: #161b22;
  --wb-term-border: rgba(148, 163, 184, 0.22);
  --wb-term-fg: #dbe7f3;
  --wb-term-muted: #94a3b8;
  --wb-term-dot-r: #f87171;
  --wb-term-dot-y: #fbbf24;
  --wb-term-dot-g: #34d399;

  /* Semantic Bridged Tokens (prefer DSH host tokens when present) */
  --wb-bg: var(--dsw-alias-bg-base, var(--wb-raw-bg));
  --wb-surface-1: var(--dsw-alias-bg-layer-1, var(--wb-raw-surface-1));
  --wb-surface-2: var(--dsw-alias-bg-layer-2, var(--wb-raw-surface-2));
  --wb-card-bg: var(--dsw-alias-settings-card-fill, var(--wb-surface-1));
  --wb-card-border: var(--dsw-alias-settings-card-stroke, var(--wb-border-1));
  --wb-input-bg: var(--dsw-alias-bg-base, var(--wb-raw-input));
  --wb-border-1: var(--dsw-alias-border-l1, var(--wb-raw-border-1));
  --wb-border-2: var(--dsw-alias-border-l2, var(--wb-raw-border-2));
  --wb-border-3: var(--dsw-alias-border-l3, var(--wb-raw-border-3));
  --wb-text-1: var(--dsw-alias-label-primary, var(--wb-raw-text-1));
  --wb-text-2: var(--dsw-alias-label-secondary, var(--wb-raw-text-2));
  --wb-text-3: var(--dsw-alias-label-tertiary, var(--wb-raw-text-3));
  --wb-brand: var(--dsw-alias-brand-primary, var(--wb-raw-brand));
  --wb-btn-primary: var(--dsw-alias-button-primary-fill, var(--wb-brand));
  --wb-btn-primary-hover: var(--dsw-alias-button-primary-hover, var(--wb-raw-brand-hover));
  --wb-btn-primary-fg: var(--dsw-alias-label-primary-foreground, var(--wb-raw-brand-fg));
  --wb-brand-soft: var(--wb-raw-brand-soft);
  --wb-ok: var(--dsw-alias-state-success-primary, var(--wb-raw-ok));
  --wb-ok-soft: var(--wb-raw-ok-soft);
  --wb-warn: var(--dsw-alias-state-warn-primary, var(--wb-raw-warn));
  --wb-warn-soft: var(--wb-raw-warn-soft);
  --wb-err: var(--dsw-alias-state-error-primary, var(--wb-raw-err));
  --wb-err-soft: var(--wb-raw-err-soft);
  --wb-purple: var(--wb-raw-purple);
  --wb-purple-soft: var(--wb-raw-purple-soft);
  --wb-hover: var(--dsw-alias-interactive-bg-hover, var(--wb-raw-hover));
  --wb-hover-danger: var(--dsw-alias-interactive-bg-hover-danger, var(--wb-raw-hover-danger));
  --wb-focus-ring: var(--dsw-focus-ring-color, var(--wb-raw-focus));
  --wb-focus-width: var(--dsw-focus-ring-width, 2px);
  --wb-elevation: var(--dsw-elevation-prominent, var(--wb-raw-shadow-lg));
  --wb-elevation-stroke: var(--dsw-elevation-stroke-color, var(--wb-border-2));
  --wb-shadow-sm: var(--wb-raw-shadow-sm);
  --wb-shadow-md: var(--wb-raw-shadow-md);
  --wb-mask-bg: rgba(15, 23, 42, 0.52);

  /* Typography & Radii */
  --wb-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans CJK SC", sans-serif;
  --wb-mono: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  --wb-radius-xs: var(--dsw-radius-xs, 7px);
  --wb-radius-sm: var(--dsw-radius-sm, 8px);
  --wb-radius-md: var(--dsw-radius-md, 10px);
  --wb-radius-lg: var(--dsw-radius-lg, 14px);
  --wb-radius-xl: var(--dsw-radius-xl, 16px);
  --wb-max-width: 1060px;
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --wb-raw-bg: #0f1218;
    --wb-raw-surface-1: #171c27;
    --wb-raw-surface-2: #202635;
    --wb-raw-input: #11151e;
    --wb-raw-border-1: rgba(148, 163, 184, 0.17);
    --wb-raw-border-2: rgba(148, 163, 184, 0.3);
    --wb-raw-border-3: rgba(148, 163, 184, 0.42);
    --wb-raw-text-1: #e7ecf5;
    --wb-raw-text-2: #94a0b8;
    --wb-raw-text-3: #79859e;
    --wb-raw-brand: #4f8cff;
    --wb-raw-brand-hover: #3b7bff;
    --wb-raw-brand-soft: rgba(79, 140, 255, 0.17);
    --wb-raw-ok: #22c55e;
    --wb-raw-ok-soft: rgba(34, 197, 94, 0.16);
    --wb-raw-warn: #f59e0b;
    --wb-raw-warn-soft: rgba(245, 158, 11, 0.16);
    --wb-raw-err: #f87171;
    --wb-raw-err-soft: rgba(239, 68, 68, 0.16);
    --wb-raw-purple: #a78bfa;
    --wb-raw-purple-soft: rgba(139, 92, 246, 0.18);
    --wb-raw-hover: rgba(255, 255, 255, 0.055);
    --wb-raw-hover-danger: rgba(239, 68, 68, 0.14);
    --wb-raw-shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.32);
    --wb-raw-shadow-md: 0 8px 26px rgba(0, 0, 0, 0.32);
    --wb-raw-shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.56);
  }
}

:root[data-theme="dark"] {
  --wb-raw-bg: #0f1218;
  --wb-raw-surface-1: #171c27;
  --wb-raw-surface-2: #202635;
  --wb-raw-input: #11151e;
  --wb-raw-border-1: rgba(148, 163, 184, 0.17);
  --wb-raw-border-2: rgba(148, 163, 184, 0.3);
  --wb-raw-border-3: rgba(148, 163, 184, 0.42);
  --wb-raw-text-1: #e7ecf5;
  --wb-raw-text-2: #94a0b8;
  --wb-raw-text-3: #79859e;
  --wb-raw-brand: #4f8cff;
  --wb-raw-brand-hover: #3b7bff;
  --wb-raw-brand-soft: rgba(79, 140, 255, 0.17);
  --wb-raw-ok: #22c55e;
  --wb-raw-ok-soft: rgba(34, 197, 94, 0.16);
  --wb-raw-warn: #f59e0b;
  --wb-raw-warn-soft: rgba(245, 158, 11, 0.16);
  --wb-raw-err: #f87171;
  --wb-raw-err-soft: rgba(239, 68, 68, 0.16);
  --wb-raw-purple: #a78bfa;
  --wb-raw-purple-soft: rgba(139, 92, 246, 0.18);
  --wb-raw-hover: rgba(255, 255, 255, 0.055);
  --wb-raw-hover-danger: rgba(239, 68, 68, 0.14);
  --wb-raw-shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.32);
  --wb-raw-shadow-md: 0 8px 26px rgba(0, 0, 0, 0.32);
  --wb-raw-shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.56);
}

/* @wgq/workbench-ui · Responsive Workbench Primitives (Desktop + Mobile)
 * Requires tokens.css to be loaded before this stylesheet.
 */

.au-root {
  display: flex;
  flex-direction: column;
  gap: 14px;
  color: var(--wb-text-1);
  font-family: var(--wb-sans);
  font-size: 13px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.au-shell { min-height: 100vh; display: flex; flex-direction: column; background: var(--wb-bg); color: var(--wb-text-1); }
.au-header {
  position: sticky;
  top: 0;
  z-index: 30;
  background: var(--wb-surface-1);
  background: color-mix(in srgb, var(--wb-surface-1) 88%, transparent);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--wb-border-1);
}
.au-header-inner {
  max-width: var(--wb-max-width);
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.au-main {
  width: 100%;
  max-width: var(--wb-max-width);
  margin: 0 auto;
  padding: 18px 20px 56px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.au-hidden { display: none !important; }
.au-mono { font-family: var(--wb-mono); font-variant-numeric: tabular-nums; }
.au-muted { color: var(--wb-text-2); }
.au-strong { font-weight: 600; color: var(--wb-text-1); }
.au-xs { font-size: 12px; }
.au-break { word-break: break-all; }
.au-center { text-align: center !important; padding: 20px 12px !important; }

.au-stack { display: flex; flex-direction: column; gap: 12px; }
.au-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.au-between { justify-content: space-between; }
.au-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.au-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }

@keyframes au-pulse {
  0%, 100% { box-shadow: 0 0 0 0 var(--wb-ok-soft); }
  60% { box-shadow: 0 0 0 5px transparent; }
}
@keyframes au-pop {
  from { opacity: 0; transform: translateY(6px) scale(0.985); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

/* Status Dots */
.au-dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; flex-shrink: 0; }
.au-dot-sm { width: 6px; height: 6px; border-radius: 999px; display: inline-block; flex-shrink: 0; margin-right: 4px; }
.au-dot.is-ok, .au-dot-sm.is-ok { background: var(--wb-ok); }
.au-dot.is-warn, .au-dot-sm.is-warn { background: var(--wb-warn); }
.au-dot.is-err, .au-dot-sm.is-err { background: var(--wb-err); }
.au-dot.is-info, .au-dot-sm.is-info { background: var(--wb-brand); }
.au-dot.is-subtle, .au-dot-sm.is-subtle { background: var(--wb-text-3); }
.au-dot.is-pulse { animation: au-pulse 2.2s ease-in-out infinite; }

/* 4-Card Operational Overview Hero Strip */
.au-hero-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 780px) { .au-hero-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; } }
.au-hero-card {
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-md);
  padding: 12px 14px;
  background: var(--wb-card-bg);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  transition: border-color 0.16s ease, background 0.16s ease;
}
.au-hero-clickable { cursor: pointer; }
.au-hero-clickable:hover { border-color: var(--wb-border-3); background: var(--wb-hover); }
.au-hero-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-height: 20px; }
.au-hero-label { font-size: 12px; color: var(--wb-text-2); font-weight: 500; }
.au-hero-val { font-size: 18px; font-weight: 650; letter-spacing: -0.01em; line-height: 1.25; }
.au-hero-sub { font-size: 11.5px; color: var(--wb-text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Toggle Switch */
.au-switch {
  appearance: none;
  border: 0;
  padding: 2px;
  width: 34px;
  height: 20px;
  border-radius: 999px;
  background: var(--wb-border-3);
  position: relative;
  cursor: pointer;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  transition: background 0.18s ease, opacity 0.15s ease;
}
.au-switch.is-on { background: var(--wb-btn-primary); }
.au-switch:disabled { opacity: 0.5; cursor: default; }
.au-switch-thumb {
  width: 16px;
  height: 16px;
  border-radius: 999px;
  background: var(--wb-btn-primary-fg);
  box-shadow: var(--wb-shadow-sm);
  transform: translateX(0);
  transition: transform 0.18s cubic-bezier(0.4, 0, 0.2, 1);
}
.au-switch.is-on .au-switch-thumb { transform: translateX(14px); }

/* Segmented Pill Navigation & Underline Subtabs */
.au-topbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; min-width: 0; }
.au-seg-tabs {
  display: inline-flex;
  gap: 3px;
  padding: 3px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
}
.au-seg-tabs::-webkit-scrollbar { display: none; }
.au-seg-tab {
  appearance: none;
  border: 0;
  border-radius: calc(var(--wb-radius-md) - 3px);
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  flex-shrink: 0;
  transition: background 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}
.au-seg-tab:hover { color: var(--wb-text-1); }
.au-seg-tab.is-active {
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  font-weight: 600;
  box-shadow: var(--wb-shadow-sm), 0 0 0 1px var(--wb-border-1);
}
.au-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 0 6px;
  min-width: 18px;
  text-align: center;
  border-radius: 999px;
  background: var(--wb-surface-2);
  color: var(--wb-text-2);
}
.au-seg-tab.is-active .au-pill { background: var(--wb-brand-soft); color: var(--wb-brand); }

.au-subtabs {
  display: flex;
  gap: 2px;
  flex-wrap: nowrap;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
  border-bottom: 1px solid var(--wb-border-1);
  margin: 14px 0 12px;
}
.au-subtabs::-webkit-scrollbar { display: none; }
.au-subtab {
  appearance: none;
  border: 0;
  border-bottom: 2px solid transparent;
  margin-bottom: -1px;
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 7px 12px;
  cursor: pointer;
  white-space: nowrap;
  flex-shrink: 0;
}
.au-subtab:hover { color: var(--wb-text-1); }
.au-subtab.is-active { color: var(--wb-brand); border-bottom-color: var(--wb-brand); font-weight: 600; }

/* Cards, Detail Panel & KPI Grid */
.au-card {
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-lg);
  padding: 15px 16px;
  background: var(--wb-card-bg);
}
.au-subcard {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 13px 14px;
  background: var(--wb-bg);
}
.au-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.au-card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 280px), 1fr)); gap: 12px; }
.au-detail-panel { padding: 0; overflow: hidden; }
.au-detail-panel > *:not(.au-detail-banner) { margin-left: 16px; margin-right: 16px; }
.au-detail-panel > *:last-child { margin-bottom: 16px; }
.au-detail-banner { padding: 14px 16px; background: var(--wb-surface-2); border-bottom: 1px solid var(--wb-border-1); margin-bottom: 14px; }

.au-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(115px, 1fr)); gap: 8px; }
.au-stat { border: 1px solid var(--wb-border-1); border-radius: var(--wb-radius-sm); padding: 9px 11px; background: var(--wb-bg); text-align: left; min-width: 0; }
.au-stat-btn { appearance: none; font: inherit; color: inherit; cursor: pointer; display: flex; flex-direction: column; transition: border-color 0.14s ease, background 0.14s ease; }
.au-stat-btn:hover, .au-stat-btn.is-active { border-color: var(--wb-brand); background: var(--wb-hover); }
.au-stat-val { font-size: 15px; font-weight: 650; margin-top: 3px; }
.au-stat-sub { font-size: 11px; color: var(--wb-text-2); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Overflow Chips & Scrollable List Tables (for large lists like ports/tags) */
.au-chips { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-top: 2px; }
.au-chip {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 550;
  font-family: var(--wb-mono);
  background: var(--wb-surface-1);
  border: 1px solid var(--wb-border-1);
  color: var(--wb-text-1);
  white-space: nowrap;
}
.au-chip.is-more { background: var(--wb-brand-soft); border-color: transparent; color: var(--wb-brand); }
.au-filter-pill {
  appearance: none;
  border: 1px solid var(--wb-border-1);
  border-radius: 999px;
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 10px;
  cursor: pointer;
}
.au-filter-pill.is-active { border-color: var(--wb-brand); background: var(--wb-brand-soft); color: var(--wb-brand); font-weight: 600; }

.au-table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--wb-border-1); border-radius: var(--wb-radius-md); }
.au-scroll-table { max-height: 360px; overflow-y: auto; }
.au-scroll-table thead th { position: sticky; top: 0; z-index: 1; background: var(--wb-surface-1); }
.au-table { width: 100%; border-collapse: collapse; font-size: 12.2px; }
.au-table th, .au-table td { text-align: left; padding: 8px 11px; border-bottom: 1px solid var(--wb-border-1); }
.au-table th { color: var(--wb-text-2); font-weight: 550; font-size: 11.5px; white-space: nowrap; background: var(--wb-surface-2); }
.au-table tbody tr:hover td { background: var(--wb-hover); }
.au-table tr:last-child td { border-bottom: 0; }

/* Grids, Forms, Buttons & Badges */
.au-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.au-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.au-split-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
@media (max-width: 700px) { .au-grid-2, .au-grid-3 { grid-template-columns: 1fr; } }

.au-field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 8px; min-width: 0; }
.au-label { font-size: 12px; font-weight: 500; color: var(--wb-text-2); }
.au-input, .au-select, .au-textarea {
  width: 100%;
  box-sizing: border-box;
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-sm);
  background: var(--wb-input-bg);
  color: var(--wb-text-1);
  font: inherit;
  font-size: 12.5px;
  padding: 7px 10px;
  outline: none;
}
.au-input:focus, .au-select:focus, .au-textarea:focus {
  border-color: var(--wb-brand);
  box-shadow: 0 0 0 var(--wb-focus-width) var(--wb-focus-ring);
}

.au-btn {
  appearance: none;
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-sm);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  white-space: nowrap;
}
.au-btn:hover:not(:disabled) { border-color: var(--wb-border-3); background: var(--wb-hover); }
.au-btn:disabled { opacity: 0.48; cursor: default; }
.au-btn-xs { padding: 4px 10px; font-size: 12px; border-radius: var(--wb-radius-xs); }
.au-btn-primary { background: var(--wb-btn-primary); border-color: transparent; color: var(--wb-btn-primary-fg); }
.au-btn-primary:hover:not(:disabled) { background: var(--wb-btn-primary-hover); border-color: transparent; color: var(--wb-btn-primary-fg); }
.au-btn-danger { border-color: var(--wb-err); color: var(--wb-err); background: transparent; }
.au-btn-danger:hover:not(:disabled) { background: var(--wb-hover-danger); }
.au-btn-ghost { border-color: transparent; background: transparent; color: var(--wb-text-2); }
.au-btn-ghost:hover:not(:disabled) { background: var(--wb-hover); border-color: transparent; color: var(--wb-text-1); }

.au-badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 550; white-space: nowrap; }
.au-badge-ok { background: var(--wb-ok-soft); color: var(--wb-ok); }
.au-badge-info { background: var(--wb-brand-soft); color: var(--wb-brand); }
.au-badge-warn { background: var(--wb-warn-soft); color: var(--wb-warn); }
.au-badge-err { background: var(--wb-err-soft); color: var(--wb-err); }
.au-badge-purple { background: var(--wb-purple-soft); color: var(--wb-purple); }
.au-badge-subtle { background: var(--wb-surface-2); color: var(--wb-text-2); }

.au-alert { padding: 10px 13px; border-radius: var(--wb-radius-sm); font-size: 12.5px; margin-bottom: 10px; border: 1px solid transparent; }
.au-alert-ok { background: var(--wb-ok-soft); border-color: var(--wb-ok); }
.au-alert-warn { background: var(--wb-warn-soft); border-color: var(--wb-warn); }
.au-alert-err { background: var(--wb-err-soft); border-color: var(--wb-err); }

/* High-Contrast Dark Terminal Surface */
.au-term { border-radius: var(--wb-radius-md); overflow: hidden; border: 1px solid var(--wb-term-border); background: var(--wb-term-bg); color: var(--wb-term-fg); }
.au-term-bar { display: flex; align-items: center; justify-content: space-between; padding: 7px 11px; background: var(--wb-term-bar); border-bottom: 1px solid var(--wb-term-border); }
.au-term-dots { display: inline-flex; gap: 5px; }
.au-term-dots i { width: 8px; height: 8px; border-radius: 999px; display: inline-block; opacity: 0.75; }
.au-term-dots i.is-r { background: var(--wb-term-dot-r); }
.au-term-dots i.is-y { background: var(--wb-term-dot-y); }
.au-term-dots i.is-g { background: var(--wb-term-dot-g); }
.au-term-title { font-size: 11.5px; color: var(--wb-term-muted); font-family: var(--wb-mono); }
.au-term-body { margin: 0; padding: 11px 13px; font-family: var(--wb-mono); font-size: 12px; line-height: 1.58; max-height: 240px; overflow: auto; white-space: pre-wrap; word-break: break-all; color: var(--wb-term-fg); }
.au-term-body.is-tall { max-height: 360px; }

/* Frosted Modal (Desktop Center Dialog -> Mobile Bottom Sheet) */
.au-modal-mask { position: fixed; inset: 0; z-index: 9999; background: var(--wb-mask-bg); backdrop-filter: blur(4px); display: flex; align-items: center; justify-content: center; padding: 20px; }
.au-modal {
  width: min(100%, 560px);
  max-height: 88vh;
  overflow: auto;
  border-radius: var(--wb-radius-xl);
  border: 1px solid var(--wb-elevation-stroke);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  box-shadow: var(--wb-elevation);
  animation: au-pop 0.16s ease-out;
}
.au-modal.is-wide { width: min(100%, 740px); }
.au-modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 15px 18px; border-bottom: 1px solid var(--wb-border-1); }
.au-modal-body { padding: 16px 18px 18px; }
.au-modal-foot { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--wb-border-1); }

/* Floating Toast */
.au-toast {
  position: fixed;
  right: 22px;
  bottom: 22px;
  z-index: 10001;
  padding: 10px 15px;
  border-radius: var(--wb-radius-md);
  font-size: 12.5px;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  box-shadow: var(--wb-elevation);
  border: 1px solid var(--wb-elevation-stroke);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  max-width: 440px;
  animation: au-pop 0.16s ease-out;
}

/* Mobile & Compact Viewport Refinements (<= 640px) */
@media (max-width: 640px) {
  .au-header-inner { padding: 9px 12px; }
  .au-main { padding: 12px 12px 44px; gap: 11px; }
  .au-root { gap: 11px; }
  .au-hero-card { padding: 10px 11px; gap: 3px; }
  .au-hero-val { font-size: 15.5px; }
  .au-hero-sub { font-size: 11px; }
  .au-topbar { flex-wrap: nowrap; gap: 8px; }
  .au-topbar > .au-btn { flex-shrink: 0; }
  .au-seg-tabs { flex: 1; min-width: 0; }
  .au-seg-tab { padding: 7px 10px; font-size: 12px; min-height: 34px; }
  .au-card { padding: 12px 13px; border-radius: var(--wb-radius-md); }
  .au-detail-banner { padding: 12px 13px; margin-bottom: 12px; }
  .au-detail-panel > *:not(.au-detail-banner) { margin-left: 12px; margin-right: 12px; }
  .au-detail-panel > *:last-child { margin-bottom: 12px; }
  .au-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; }
  .au-stat-val { font-size: 14px; overflow-wrap: anywhere; }
  .au-btn { min-height: 36px; padding: 7px 12px; }
  .au-btn-xs { min-height: 32px; padding: 5px 10px; }
  .au-subtab { padding: 8px 11px; min-height: 36px; }
  .au-scroll-table { max-height: 300px; }
  .au-term-body { max-height: 200px; font-size: 11.5px; }
  .au-term-body.is-tall { max-height: 270px; }
  .au-modal-mask { align-items: flex-end; padding: 0; }
  .au-modal, .au-modal.is-wide {
    width: 100%;
    max-height: 90dvh;
    border-radius: 16px 16px 0 0;
    border-bottom: 0;
    border-left: 0;
    border-right: 0;
  }
  .au-modal-head { position: sticky; top: 0; z-index: 2; background: var(--wb-surface-1); padding: 13px 15px; }
  .au-modal-body { padding: 13px 15px calc(18px + env(safe-area-inset-bottom, 0px)); }
  .au-modal-foot { flex-direction: column-reverse; align-items: stretch; }
  .au-modal-foot > .au-btn { width: 100%; }
  .au-toast {
    left: 12px;
    right: 12px;
    bottom: calc(14px + env(safe-area-inset-bottom, 0px));
    max-width: none;
    justify-content: center;
  }
}

@media (max-width: 640px) and (pointer: coarse) {
  .au-input, .au-select, .au-textarea { font-size: 16px; }
}
/* @workbench-ui:end */

/* @wgq/dsh-auth domain layout extensions (strict --wb-* tokens only) */
.au-scroll-host {
  box-sizing: border-box;
  width: 100%;
  height: 100%;
  overflow-y: auto;
  background: var(--wb-bg);
  color: var(--wb-text-1);
  font-family: var(--wb-sans);
  font-size: 13px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.au-scroll-host *,
.au-scroll-host *::before,
.au-scroll-host *::after {
  box-sizing: border-box;
}

.au-brand-box {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.au-logo {
  width: 34px;
  height: 34px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-brand-soft);
  color: var(--wb-brand);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  border: 1px solid var(--wb-border-1);
}

.au-title {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--wb-text-1);
  line-height: 1.3;
}

.au-sub {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--wb-text-2);
}

.au-card-title {
  margin: 0;
  font-size: 14.5px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.au-gate-card {
  max-width: 520px;
  width: 100%;
  margin: 28px auto;
}

.au-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 11px 14px;
  border-radius: var(--wb-radius-md);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-1);
}

.au-banner-ok {
  background: var(--wb-ok-soft);
  border-color: var(--wb-ok);
}

.au-banner-warn {
  background: var(--wb-warn-soft);
  border-color: var(--wb-warn);
}

.au-banner-err {
  background: var(--wb-err-soft);
  border-color: var(--wb-err);
}

.au-banner-text {
  display: flex;
  flex-direction: column;
  gap: 3px;
  flex: 1;
  min-width: 200px;
}

.au-banner-title {
  font-size: 13px;
  font-weight: 650;
  color: var(--wb-text-1);
}

.au-filter-group {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  flex: 1;
  min-width: 180px;
}

.au-search {
  max-width: 260px;
}

.au-select-compact {
  width: auto;
  min-width: 140px;
}

.au-input-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.au-inline-input {
  padding: 5px 8px;
  font-size: 12px;
  min-width: 210px;
}

.au-field-full {
  grid-column: 1 / -1;
}

.au-label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.au-check-row {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--wb-text-2);
  cursor: pointer;
}

.au-item {
  border: 1px solid var(--wb-border-1);
  background: var(--wb-bg);
  border-radius: var(--wb-radius-md);
  padding: 12px 14px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.au-item-main {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1 1 220px;
}

.au-item-ops {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.au-empty {
  text-align: center;
  padding: 26px 16px;
  border: 1px dashed var(--wb-border-2);
  border-radius: var(--wb-radius-md);
  color: var(--wb-text-3);
  font-size: 12.5px;
}

.au-details {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 9px 12px;
  background: var(--wb-bg);
}

.au-details-summary {
  cursor: pointer;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--wb-text-2);
  user-select: none;
}

.au-details-body {
  margin-top: 12px;
}

.au-link-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 12px;
}

.au-link {
  color: var(--wb-brand);
  text-decoration: none;
  font-weight: 600;
}

.au-link:hover {
  text-decoration: underline;
}

.au-step-list {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.au-step-card {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 12px 13px;
  background: var(--wb-bg);
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.au-step-num {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: var(--wb-brand-soft);
  color: var(--wb-brand);
  font-size: 12px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.au-table-check {
  width: 34px;
  text-align: center;
}

@media (max-width: 780px) {
  .au-step-list {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .au-search {
    max-width: 100%;
  }
  .au-input-row {
    flex-wrap: wrap;
  }
  .au-inline-input {
    min-width: 160px;
  }
}
`;

    function ensureStyle() {
      if (typeof document === 'undefined') return;
      if (document.getElementById(STYLE_ID)) return;
      const el = document.createElement('style');
      el.id = STYLE_ID;
      el.textContent = CSS;
      document.head.appendChild(el);
    }

    async function apiFetch(subPath, opts = {}) {
      const res = await fetch(`${API_BASE}${subPath}`, {
        credentials: 'same-origin',
        headers: {
          'content-type': 'application/json',
          ...(opts.headers || {}),
        },
        ...opts,
      });
      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok || data.ok === false) {
        const err = new Error(data.error || `请求失败 (${res.status})`);
        err.code = data.code || '';
        err.status = res.status;
        err.conflict = Boolean(data.conflict);
        throw err;
      }
      return data;
    }

    function formatRemaining(expiresAt, nowMs) {
      if (!expiresAt) return '持续保持';
      const diff = Math.max(0, Math.floor((expiresAt - nowMs) / 1000));
      if (diff <= 0) return '即将暂停';
      const mins = Math.floor(diff / 60);
      const secs = diff % 60;
      if (mins >= 60) {
        const hrs = Math.floor(mins / 60);
        return `${hrs}h ${mins % 60}m`;
      }
      return `${mins}m ${String(secs).padStart(2, '0')}s`;
    }

    function formatTime(iso) {
      if (!iso) return '-';
      try {
        return new Date(iso).toLocaleString();
      } catch {
        return String(iso);
      }
    }

    function quoteShellArg(val) {
      const s = String(val || '');
      if (!s) return "''";
      if (/^[A-Za-z0-9._/@:+=,-]+$/.test(s)) return s;
      if (s.startsWith('~/')) {
        const rest = s.slice(2);
        if (/^[A-Za-z0-9._/@:+=,-]+$/.test(rest)) return s;
        return `~/'${rest.replace(/'/g, "'\\''")}'`;
      }
      return `'${s.replace(/'/g, "'\\''")}'`;
    }

    function buildSshCliCommand(item) {
      if (!item) return '';
      if (item.alias) return `ssh ${quoteShellArg(item.alias)}`;
      const parts = ['ssh'];
      const port = Number(item.port) || 22;
      if (port !== 22) parts.push('-p', String(port));
      if (item.proxyJump) parts.push('-J', quoteShellArg(item.proxyJump));
      if (item.hostKeyAlias) parts.push('-o', quoteShellArg(`HostKeyAlias=${item.hostKeyAlias}`));
      if (item.linkedKeyFilename) {
        parts.push('-i', quoteShellArg(`~/.ssh/${item.linkedKeyFilename}`));
      } else if (item.keyPath) {
        parts.push('-i', quoteShellArg(item.keyPath));
      }
      parts.push(quoteShellArg(`${item.user || 'root'}@${item.host}`));
      return parts.join(' ');
    }

    const SERVICE_PRESETS = [
      { value: 'generic', label: '通用账号 (generic)' },
      { value: 'rustdesk', label: 'RustDesk 远程桌面' },
      { value: 'frp-hub', label: 'FRPDeck Hub' },
      { value: 'github', label: 'GitHub' },
      { value: 'cloud-panel', label: '云服务器控制台' },
    ];

    function emptySshForm(item = null) {
      if (!item) {
        return {
          id: '',
          name: '',
          alias: '',
          host: '',
          port: '22',
          user: 'root',
          proxyJump: '',
          hostKeyAlias: '',
          sshKeyId: '',
          password: '',
          privateKey: '',
          keyPath: '',
          captureKeyFromPath: false,
          passphrase: '',
          sudoPassword: '',
          useAgent: false,
          insecureIgnoreHostKey: false,
          knownHostFingerprint: '',
          clearKnownHostFingerprint: false,
          tags: '',
          allowedConsumers: '',
          note: '',
          isDefault: false,
          clearPassword: false,
          clearPrivateKey: false,
          clearPassphrase: false,
          clearSudoPassword: false,
          hasPassword: false,
          hasPrivateKey: false,
          hasInlinePrivateKey: false,
          hasPassphrase: false,
          hasSudoPassword: false,
        };
      }
      return {
        id: item.id,
        name: item.name || '',
        alias: item.alias || '',
        host: item.host || '',
        port: String(item.port || 22),
        user: item.user || 'root',
        proxyJump: item.proxyJump || '',
        hostKeyAlias: item.hostKeyAlias || '',
        sshKeyId: item.sshKeyId || '',
        password: '',
        privateKey: '',
        keyPath: item.keyPath || '',
        captureKeyFromPath: false,
        passphrase: '',
        sudoPassword: '',
        useAgent: Boolean(item.useAgent),
        insecureIgnoreHostKey: Boolean(item.insecureIgnoreHostKey),
        knownHostFingerprint: item.knownHostFingerprint || '',
        clearKnownHostFingerprint: false,
        tags: (item.tags || []).join(', '),
        allowedConsumers: (item.allowedConsumers || []).join(', '),
        note: item.note || '',
        isDefault: Boolean(item.isDefault),
        clearPassword: false,
        clearPrivateKey: false,
        clearPassphrase: false,
        clearSudoPassword: false,
        hasPassword: Boolean(item.hasPassword),
        hasPrivateKey: Boolean(item.hasPrivateKey),
        hasInlinePrivateKey: Boolean(item.hasInlinePrivateKey),
        hasPassphrase: Boolean(item.hasPassphrase),
        hasSudoPassword: Boolean(item.hasSudoPassword),
      };
    }

    function emptySshKeyForm(item = null) {
      if (!item) {
        return {
          id: '',
          name: '',
          filename: 'id_ed25519',
          privateKey: '',
          publicKey: '',
          passphrase: '',
          tags: '',
          note: '',
          hasPrivateKey: false,
          hasPublicKey: false,
          hasPassphrase: false,
          clearPassphrase: false,
          clearPublicKey: false,
        };
      }
      return {
        id: item.id,
        name: item.name || '',
        filename: item.filename || 'id_ed25519',
        privateKey: '',
        publicKey: item.publicKey || '',
        passphrase: '',
        tags: (item.tags || []).join(', '),
        note: item.note || '',
        hasPrivateKey: Boolean(item.hasPrivateKey),
        hasPublicKey: Boolean(item.hasPublicKey),
        hasPassphrase: Boolean(item.hasPassphrase),
        clearPassphrase: false,
        clearPublicKey: false,
      };
    }

    function emptyAccountForm(item = null) {
      if (!item) {
        return {
          id: '',
          name: '',
          service: 'generic',
          customService: '',
          endpoint: '',
          username: '',
          password: '',
          token: '',
          tags: '',
          allowedConsumers: '',
          note: '',
          isDefault: false,
          clearPassword: false,
          clearToken: false,
          hasPassword: false,
          hasToken: false,
        };
      }
      const known = SERVICE_PRESETS.some((p) => p.value === item.service);
      return {
        id: item.id,
        name: item.name || '',
        service: known ? item.service : '__custom__',
        customService: known ? '' : (item.service || ''),
        endpoint: item.endpoint || '',
        username: item.username || '',
        password: '',
        token: '',
        tags: (item.tags || []).join(', '),
        allowedConsumers: (item.allowedConsumers || []).join(', '),
        note: item.note || '',
        isDefault: Boolean(item.isDefault),
        clearPassword: false,
        clearToken: false,
        hasPassword: Boolean(item.hasPassword),
        hasToken: Boolean(item.hasToken),
      };
    }

    function ShieldSvg({ size = 18 }) {
      return h(
        'svg',
        { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round' },
        h('path', { d: 'M12 3l7 3v5c0 4.8-3 9.1-7 10.5C8 20.1 5 15.8 5 11V6l7-3z' }),
        h('circle', { cx: 12, cy: 11, r: 1.8 }),
        h('path', { d: 'M12 12.8v3' }),
      );
    }

    function SidebarIcon() {
      return h(ShieldSvg, { size: 17 });
    }

    function DetailBadge({ subject } = {}) {
      if (subject && (subject.kind !== 'bundle' || subject.pkg?.name !== PKG_NAME)) return null;
      return h('span', { className: 'au-badge au-badge-info' }, 'GitHub 私库强加密 · 免登录');
    }

    function Switch({ checked, onChange, disabled, label }) {
      return h(
        'button',
        {
          type: 'button',
          role: 'switch',
          'aria-checked': String(Boolean(checked)),
          'aria-label': label || '切换开关',
          disabled: Boolean(disabled),
          className: `au-switch${checked ? ' is-on' : ''}`,
          onClick: () => !disabled && onChange(!checked),
        },
        h('span', { className: 'au-switch-thumb' }),
      );
    }

    function TerminalBox({ title, content, tall, actions }) {
      return h(
        'div',
        { className: 'au-term' },
        h(
          'div',
          { className: 'au-term-bar' },
          h(
            'div',
            { className: 'au-row' },
            h(
              'span',
              { className: 'au-term-dots' },
              h('i', { className: 'is-r' }),
              h('i', { className: 'is-y' }),
              h('i', { className: 'is-g' }),
            ),
            h('span', { className: 'au-term-title' }, title || 'output'),
          ),
          actions || null,
        ),
        h('pre', { className: `au-term-body${tall ? ' is-tall' : ''}` }, content || ''),
      );
    }

    function AuthWorkbenchPanel() {
      ensureStyle();

      const [loading, setLoading] = useState(true);
      const [busy, setBusy] = useState(false);
      const [status, setStatus] = useState(null);
      const [githubSync, setGithubSync] = useState(null);
      const [legacyVault, setLegacyVault] = useState({ available: false });
      const [sshHosts, setSshHosts] = useState([]);
      const [sshKeys, setSshKeys] = useState([]);
      const [accounts, setAccounts] = useState([]);
      const [audit, setAudit] = useState([]);
      const [tab, setTab] = useState('github');
      const [sshSubtab, setSshSubtab] = useState('hosts');
      const [nowMs, setNowMs] = useState(() => Date.now());
      const [toast, setToast] = useState(null);

      // Filters
      const [sshQuery, setSshQuery] = useState('');
      const [sshKeyQuery, setSshKeyQuery] = useState('');
      const [accQuery, setAccQuery] = useState('');
      const [accServiceFilter, setAccServiceFilter] = useState('all');

      // Modals
      const [sshModal, setSshModal] = useState(null);
      const [sshKeyModal, setSshKeyModal] = useState(null);
      const [discoverKeysModal, setDiscoverKeysModal] = useState(null);
      const [restoreKeyModal, setRestoreKeyModal] = useState(null);
      const [syncConfigModal, setSyncConfigModal] = useState(null);
      const [pushKeyModal, setPushKeyModal] = useState(null);
      const [genKeyModal, setGenKeyModal] = useState(null);
      const [bootstrapModal, setBootstrapModal] = useState(null);
      const [accModal, setAccModal] = useState(null);
      const [importModal, setImportModal] = useState(null);
      const [probeLog, setProbeLog] = useState(null);
      const [batchProbeLog, setBatchProbeLog] = useState(null);

      // GitHub Private Repo & Token (Magpie-style) form
      const [ghForm, setGhForm] = useState({
        repoUrl: '',
        token: '',
        clearToken: false,
        passphrase: '',
        showPassphrase: false,
        branch: 'main',
        filePath: 'vault.enc.json',
        apiBaseUrl: 'https://api.github.com',
        proxy: '',
        autoSyncOnWrite: true,
        autoPullOnOpen: true,
      });
      const [ghTestResult, setGhTestResult] = useState(null);
      const [syncConflict, setSyncConflict] = useState(false);

      // Security tab forms
      const [policyDraft, setPolicyDraft] = useState({
        autoLockMinutes: 0,
        lockOnIdle: true,
        allowAgentResolve: false,
      });
      const [rotateForm, setRotateForm] = useState({ newPassphrase: '', confirmPassphrase: '', show: false });
      const [legacyPw, setLegacyPw] = useState('');

      // DSH Environment Snapshot & One-Click Restore state
      const [envSubtab, setEnvSubtab] = useState('push');
      const [envProfileFilter, setEnvProfileFilter] = useState('all');
      const [envLoading, setEnvLoading] = useState(false);
      const [envLocal, setEnvLocal] = useState(null);
      const [envSyncState, setEnvSyncState] = useState(null);
      const [envBackups, setEnvBackups] = useState([]);
      const [envBootstrapCmd, setEnvBootstrapCmd] = useState('dsh plugin --profile web add github:wuguoqiang0820/wgq-auth');
      const [envPushOpts, setEnvPushOpts] = useState({
        includePlugins: true,
        includeConfigs: true,
        includeCredentialRefs: true,
        sourceOverrides: {},
      });
      const [restorePlan, setRestorePlan] = useState(null);
      const [restoreOpts, setRestoreOpts] = useState({
        restorePlugins: true,
        restoreConfigs: true,
        restoreSettingsYaml: true,
        restoreCredentialRefs: true,
        pinCommits: true,
        selectedPlugins: [],
        selectedRefKeys: [],
      });
      const [restoreLog, setRestoreLog] = useState(null);

      const autoPulledRef = useRef(false);
      const initialTabPickedRef = useRef(false);

      const notify = useCallback((type, text) => {
        setToast({ type, text, id: Date.now() });
      }, []);

      useEffect(() => {
        if (!toast) return undefined;
        const t = setTimeout(() => setToast(null), 4000);
        return () => clearTimeout(t);
      }, [toast]);

      const hydrateFromOverview = useCallback((data, { preserveGhSecrets = true } = {}) => {
        setStatus(data.status || null);
        setGithubSync(data.githubSync || null);
        setLegacyVault(data.legacyVault || { available: false });
        setSshHosts(Array.isArray(data.sshHosts) ? data.sshHosts : []);
        setSshKeys(Array.isArray(data.sshKeys) ? data.sshKeys : []);
        setAccounts(Array.isArray(data.accounts) ? data.accounts : []);
        setAudit(Array.isArray(data.audit) ? data.audit : []);

        if (!initialTabPickedRef.current) {
          initialTabPickedRef.current = true;
          if (data.githubSync?.ready) {
            setTab('ssh');
          } else {
            setTab('github');
          }
        }

        if (data.status?.policy) {
          setPolicyDraft({
            autoLockMinutes: Number(data.status.policy.autoLockMinutes || 0),
            lockOnIdle: Boolean(data.status.policy.lockOnIdle),
            allowAgentResolve: Boolean(data.status.policy.allowAgentResolve),
          });
        }
        if (data.githubSync) {
          setGhForm((prev) => ({
            ...prev,
            repoUrl: data.githubSync.repoUrl || '',
            branch: data.githubSync.branch || 'main',
            filePath: data.githubSync.filePath || 'vault.enc.json',
            apiBaseUrl: data.githubSync.apiBaseUrl || 'https://api.github.com',
            proxy: data.githubSync.proxy || '',
            autoSyncOnWrite: data.githubSync.autoSyncOnWrite !== false,
            autoPullOnOpen: data.githubSync.autoPullOnOpen !== false,
            ...(preserveGhSecrets ? {} : { token: '', clearToken: false, passphrase: '', showPassphrase: false }),
          }));
        }
      }, []);

      const loadOverview = useCallback(async ({ silent = false, preserveGhSecrets = true } = {}) => {
        if (!silent) setLoading(true);
        try {
          const data = await apiFetch('/overview');
          hydrateFromOverview(data, { preserveGhSecrets });
          return data;
        } catch (err) {
          notify('err', err.message || '加载凭据中心状态失败');
          return null;
        } finally {
          if (!silent) setLoading(false);
        }
      }, [hydrateFromOverview, notify]);

      useEffect(() => {
        loadOverview({ preserveGhSecrets: false });
      }, [loadOverview]);

      // Background auto-pull once when entering panel if GitHub private repo is configured & autoPullOnOpen is on
      useEffect(() => {
        if (autoPulledRef.current) return;
        if (!status?.unlocked || !githubSync?.ready || !githubSync?.autoPullOnOpen) return;
        autoPulledRef.current = true;
        void apiFetch('/github/sync', {
          method: 'POST',
          body: JSON.stringify({ mode: 'pull-if-newer' }),
        }).then((res) => {
          hydrateFromOverview(res);
          if (res.sync?.direction === 'pull' || res.sync?.direction === 'merge') {
            notify('ok', `已自动从 GitHub 私有仓库同步最新加密凭据 (rev ${res.sync.revision})`);
          }
        }).catch(() => {
          // Silent background check; user can trigger manual sync for details
        });
      }, [status?.unlocked, githubSync?.ready, githubSync?.autoPullOnOpen, hydrateFromOverview, notify]);

      useEffect(() => {
        if (!status?.unlocked || !status?.expiresAt) return undefined;
        const timer = setInterval(() => setNowMs(Date.now()), 1000);
        return () => clearInterval(timer);
      }, [status?.unlocked, status?.expiresAt]);

      const handleResumeService = async () => {
        setBusy(true);
        try {
          const res = await apiFetch('/auth/authorize', {
            method: 'POST',
            body: JSON.stringify({ autoPull: true }),
          });
          hydrateFromOverview(res);
          notify('ok', '已恢复跨插件凭据注入服务');
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleLock = async () => {
        setBusy(true);
        try {
          await apiFetch('/auth/lock', { method: 'POST', body: '{}' });
          setProbeLog(null);
          setBatchProbeLog(null);
          notify('ok', '已暂停跨插件凭据注入并清空内存密钥');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const reportWriteSync = (baseMsg, sync) => {
        if (sync?.attempted) {
          if (sync.ok) {
            setSyncConflict(false);
            notify('ok', `${baseMsg}，并已强加密推送至 GitHub 私有仓库`);
            return;
          }
          if (sync.conflict) {
            setSyncConflict(true);
            notify('err', `${baseMsg}（已本地保存），但 GitHub 远端存在冲突，请在「GitHub 私库同步」中合并`);
            return;
          }
          notify('err', `${baseMsg}（已本地保存），GitHub 推送失败：${sync.error || '网络异常'}`);
          return;
        }
        notify('ok', baseMsg);
      };

      const saveSshHost = async (e) => {
        e.preventDefault();
        if (!sshModal) return;
        setBusy(true);
        try {
          const payload = {
            name: sshModal.name,
            alias: sshModal.alias,
            host: sshModal.host,
            port: Number(sshModal.port) || 22,
            user: sshModal.user || 'root',
            proxyJump: sshModal.proxyJump,
            hostKeyAlias: sshModal.hostKeyAlias,
            sshKeyId: sshModal.sshKeyId || '',
            password: sshModal.password,
            privateKey: sshModal.privateKey,
            keyPath: sshModal.keyPath,
            captureKeyFromPath: Boolean(sshModal.captureKeyFromPath && !sshModal.privateKey && sshModal.keyPath),
            passphrase: sshModal.passphrase,
            sudoPassword: sshModal.sudoPassword,
            useAgent: sshModal.useAgent,
            insecureIgnoreHostKey: sshModal.insecureIgnoreHostKey,
            clearKnownHostFingerprint: Boolean(sshModal.clearKnownHostFingerprint),
            tags: sshModal.tags,
            allowedConsumers: sshModal.allowedConsumers,
            note: sshModal.note,
            isDefault: sshModal.isDefault,
            clearPassword: sshModal.clearPassword,
            clearPrivateKey: sshModal.clearPrivateKey,
            clearPassphrase: sshModal.clearPassphrase,
            clearSudoPassword: sshModal.clearSudoPassword,
          };
          const res = sshModal.id
            ? await apiFetch(`/ssh/${sshModal.id}`, { method: 'PATCH', body: JSON.stringify(payload) })
            : await apiFetch('/ssh', { method: 'POST', body: JSON.stringify(payload) });
          setSshModal(null);
          reportWriteSync(sshModal.id ? '已更新 SSH 服务器' : '已添加 SSH 服务器', res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const probeDraftSsh = async () => {
        if (!sshModal) return;
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/probe-draft', {
            method: 'POST',
            body: JSON.stringify({
              host: sshModal.host,
              port: Number(sshModal.port) || 22,
              user: sshModal.user || 'root',
              proxyJump: sshModal.proxyJump,
              hostKeyAlias: sshModal.hostKeyAlias,
              sshKeyId: sshModal.sshKeyId || '',
              password: sshModal.password,
              privateKey: sshModal.privateKey,
              keyPath: sshModal.keyPath,
              passphrase: sshModal.passphrase,
              useAgent: sshModal.useAgent,
              insecureIgnoreHostKey: sshModal.insecureIgnoreHostKey,
            }),
          });
          setProbeLog({ title: `草稿测试 · ${sshModal.user || 'root'}@${sshModal.host}:${sshModal.port || 22}`, result: res.result });
          notify(res.result?.ok ? 'ok' : 'err', res.result?.ok ? 'SSH 连通性测试通过' : (res.result?.error || '连接失败'));
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const testSavedSsh = async (item) => {
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh/${item.id}/test`, { method: 'POST', body: '{}' });
          setProbeLog({
            hostId: item.id,
            hostKnownFingerprint: res.item?.knownHostFingerprint ?? item.knownHostFingerprint ?? '',
            title: `${item.name} (${item.user}@${item.host}:${item.port})`,
            result: res.result,
          });
          notify(res.result?.ok ? 'ok' : 'err', res.result?.ok ? `连通成功 (${res.result.latencyMs}ms)` : (res.result?.error || '测试失败'));
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const pinHostFingerprint = async (hostId, fingerprint, { clear = false } = {}) => {
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh/${hostId}/pin-fingerprint`, {
            method: 'POST',
            body: JSON.stringify({ fingerprint, clear }),
          });
          setProbeLog((prev) => (prev && prev.hostId === hostId
            ? { ...prev, hostKnownFingerprint: res.item?.knownHostFingerprint || '' }
            : prev));
          reportWriteSync(clear ? '已清除固定主机指纹' : '已固定主机 SHA256 指纹', res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const testBatchSsh = async (targetList = null) => {
        const list = Array.isArray(targetList) ? targetList : sshHosts;
        if (list.length === 0) {
          notify('err', '当前没有可巡检的 SSH 主机');
          return;
        }
        setBusy(true);
        try {
          const ids = list.map((x) => x.id);
          const res = await apiFetch('/ssh/test-batch', {
            method: 'POST',
            body: JSON.stringify({ ids, concurrency: 4 }),
          });
          setBatchProbeLog({
            okCount: res.okCount || 0,
            failCount: res.failCount || 0,
            results: Array.isArray(res.results) ? res.results : [],
          });
          if (Array.isArray(res.sshHosts)) {
            setSshHosts(res.sshHosts);
          }
          notify(
            (res.failCount || 0) === 0 ? 'ok' : 'err',
            `批量巡检完成：通过 ${res.okCount || 0} 台 / 失败 ${res.failCount || 0} 台`,
          );
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openSyncConfigModal = async (initialIds = null) => {
        const selectedIds = Array.isArray(initialIds) ? initialIds : sshHosts.map((x) => x.id);
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/config-sync/preview', {
            method: 'POST',
            body: JSON.stringify({ selectedIds }),
          });
          setSyncConfigModal({
            selectedIds,
            plan: res.plan,
            applyResult: null,
          });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const refreshSyncConfigPreview = async (nextSelectedIds) => {
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/config-sync/preview', {
            method: 'POST',
            body: JSON.stringify({ selectedIds: nextSelectedIds }),
          });
          setSyncConfigModal((m) => (m ? { ...m, selectedIds: nextSelectedIds, plan: res.plan, applyResult: null } : null));
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const applySyncConfig = async () => {
        if (!syncConfigModal) return;
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/config-sync/apply', {
            method: 'POST',
            body: JSON.stringify({ selectedIds: syncConfigModal.selectedIds }),
          });
          setSyncConfigModal((m) => (m ? { ...m, plan: res.result, applyResult: res.result } : null));
          notify('ok', `已写入 ~/.ssh/config.d/${res.result?.fileName || '90-wgq-auth.conf'}（${res.result?.entries?.length || 0} 台主机）`);
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openPushKeyModal = (item) => {
        const preferredKey = sshKeys.find((k) => k.id === item.sshKeyId) || sshKeys[0] || null;
        setPushKeyModal({
          hostItem: item,
          mode: preferredKey ? 'vault' : 'custom',
          sshKeyId: preferredKey ? preferredKey.id : '',
          customPublicKey: '',
          verifyAfterPush: true,
          bindKeyAfterPush: true,
          result: null,
        });
      };

      const submitPushKey = async (e) => {
        e.preventDefault();
        if (!pushKeyModal) return;
        setBusy(true);
        try {
          const body = pushKeyModal.mode === 'vault'
            ? {
                sshKeyId: pushKeyModal.sshKeyId,
                verifyAfterPush: Boolean(pushKeyModal.verifyAfterPush),
                bindKeyAfterPush: Boolean(pushKeyModal.bindKeyAfterPush),
              }
            : {
                publicKey: pushKeyModal.customPublicKey.trim(),
                verifyAfterPush: false,
                bindKeyAfterPush: false,
              };
          const res = await apiFetch(`/ssh/${pushKeyModal.hostItem.id}/push-key`, {
            method: 'POST',
            body: JSON.stringify(body),
          });
          setPushKeyModal((m) => (m ? { ...m, result: res.result } : null));
          const statusLabel = res.result?.status === 'already-present' ? '公钥已存在于远端 authorized_keys' : '已推送公钥到远端 authorized_keys';
          const verifyPart = res.result?.verifiedPublicKeyLogin === true
            ? '，且公钥免密登录验证通过'
            : (res.result?.verifiedPublicKeyLogin === false ? `（免密验证失败：${res.result.verifyError || '请检查远端 sshd'}）` : '');
          reportWriteSync(`${statusLabel}${verifyPart}`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          setPushKeyModal((m) => (m ? { ...m, result: { ok: false, error: err.message } } : null));
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openGenKeyModal = () => {
        setGenKeyModal({
          type: 'ed25519',
          bits: 4096,
          filename: 'id_ed25519_wgq',
          name: '',
          comment: '',
          passphrase: '',
          writeToLocal: true,
          tags: 'generated',
          note: '',
          created: null,
        });
      };

      const submitGenKey = async (e) => {
        e.preventDefault();
        if (!genKeyModal) return;
        setBusy(true);
        try {
          const res = await apiFetch('/ssh-keys/generate', {
            method: 'POST',
            body: JSON.stringify({
              type: genKeyModal.type,
              bits: genKeyModal.type === 'rsa' ? Number(genKeyModal.bits) : undefined,
              filename: genKeyModal.filename.trim(),
              name: genKeyModal.name.trim() || undefined,
              comment: genKeyModal.comment.trim() || undefined,
              passphrase: genKeyModal.passphrase,
              writeToLocal: Boolean(genKeyModal.writeToLocal),
              tags: genKeyModal.tags,
              note: genKeyModal.note.trim() || undefined,
            }),
          });
          setGenKeyModal((m) => (m ? { ...m, passphrase: '', created: { item: res.item, localRestore: res.localRestore } } : null));
          const localNote = res.localRestore?.status === 'restored'
            ? `，已写入 ~/.ssh/${res.localRestore.filename} (0600)`
            : (res.localRestore?.status === 'error' ? `（本机落盘跳过：${res.localRestore.error}）` : '');
          reportWriteSync(`已生成并加密入库 SSH 密钥「${res.item?.name || genKeyModal.filename}」${localNote}`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openBootstrapModal = () => {
        setBootstrapModal({
          restoreKeys: sshKeys.length > 0,
          selectedKeyIds: sshKeys.map((k) => k.id),
          keyRestoreMode: 'safe',
          syncConfig: sshHosts.length > 0,
          selectedHostIds: sshHosts.map((h) => h.id),
          result: null,
        });
      };

      const submitBootstrapLocalSsh = async () => {
        if (!bootstrapModal) return;
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/bootstrap-local', {
            method: 'POST',
            body: JSON.stringify({
              restoreKeys: Boolean(bootstrapModal.restoreKeys && bootstrapModal.selectedKeyIds.length > 0),
              restoreKeyIds: bootstrapModal.selectedKeyIds,
              keyRestoreMode: bootstrapModal.keyRestoreMode,
              syncConfig: Boolean(bootstrapModal.syncConfig && bootstrapModal.selectedHostIds.length > 0),
              syncHostIds: bootstrapModal.selectedHostIds,
            }),
          });
          setBootstrapModal((m) => (m ? { ...m, result: res.result } : null));
          const okKeys = (res.result?.keyResults || []).filter((x) => x.ok).length;
          const totalKeys = (res.result?.keyResults || []).length;
          const hostCnt = res.result?.configSync?.entries?.length || 0;
          const hasKeyFailures = totalKeys > 0 && okKeys < totalKeys;
          notify(
            hasKeyFailures ? 'err' : 'ok',
            hasKeyFailures
              ? `本机 SSH 部分恢复完成：私钥 ${okKeys}/${totalKeys}（存在冲突或跳过，详见报告），同步主机 ${hostCnt} 台`
              : `本机 SSH 恢复完成：私钥 ${okKeys}/${totalKeys}，同步主机 ${hostCnt} 台`,
          );
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const setDefaultSsh = async (item) => {
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh/${item.id}`, { method: 'PATCH', body: JSON.stringify({ isDefault: true }) });
          reportWriteSync(`已将「${item.name}」设为默认 SSH 主机`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const deleteSsh = async (item) => {
        if (!window.confirm(`确认删除 SSH 主机「${item.name}」？`)) return;
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh/${item.id}`, { method: 'DELETE' });
          reportWriteSync(`已删除「${item.name}」`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openImportSshConfig = async () => {
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/import-config');
          const candidates = (res.candidates || []).map((c) => ({
            ...c,
            selected: !c.alreadyImported && !c.duplicateInConfig,
          }));
          setImportModal({
            configPath: res.configPath,
            exists: res.exists,
            candidates,
            importKeyContent: true,
            backupKeysToKeyring: true,
          });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const confirmImportSshConfig = async () => {
        if (!importModal) return;
        const selected = importModal.candidates.filter((c) => c.selected && !c.alreadyImported && !c.duplicateInConfig);
        if (selected.length === 0) {
          notify('err', '请至少勾选一台尚未导入的主机');
          return;
        }
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/import-config', {
            method: 'POST',
            body: JSON.stringify({
              items: selected,
              importKeyContent: Boolean(importModal.importKeyContent),
              backupKeysToKeyring: Boolean(importModal.backupKeysToKeyring),
            }),
          });
          setImportModal(null);
          const importedCnt = (res.imported || []).length;
          const dupCnt = (res.skippedDuplicates || []).length;
          const keyCnt = (res.backedUpKeys || []).length;
          if (importedCnt === 0 && dupCnt > 0) {
            notify('err', `所选 ${dupCnt} 台主机均已存在相同 SSH 配置，已跳过重复导入`);
          } else {
            const parts = [`已导入 ${importedCnt} 台 SSH 主机`];
            if (keyCnt > 0) parts.push(`加密备份 ${keyCnt} 把私钥`);
            if (dupCnt > 0) parts.push(`跳过 ${dupCnt} 台重复配置`);
            reportWriteSync(parts.join('，'), res.sync);
          }
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const captureHostLocalKey = async (item) => {
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh/${item.id}/capture-local-key`, { method: 'POST', body: '{}' });
          reportWriteSync(`已将「${item.name}」的本机私钥加密入库`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openDiscoverLocalKeys = async () => {
        setBusy(true);
        try {
          const res = await apiFetch('/ssh-keys/discover');
          const keys = (res.keys || []).map((k) => ({
            ...k,
            selected: !k.alreadyBackedUp,
            customName: '',
            passphrase: '',
          }));
          setDiscoverKeysModal({ sshDir: res.sshDir, exists: res.exists, keys });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const confirmImportLocalKeys = async () => {
        if (!discoverKeysModal) return;
        const selected = discoverKeysModal.keys.filter((k) => k.selected);
        if (selected.length === 0) {
          notify('err', '请至少勾选一把本机 SSH 私钥');
          return;
        }
        setBusy(true);
        try {
          const res = await apiFetch('/ssh-keys/import-local', {
            method: 'POST',
            body: JSON.stringify({
              items: selected.map((k) => ({
                filename: k.filename,
                name: k.customName.trim() || undefined,
                passphrase: k.passphrase || undefined,
              })),
            }),
          });
          setDiscoverKeysModal(null);
          reportWriteSync(`已强加密备份 ${(res.imported || []).length} 把本机 SSH 私钥`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const saveSshKey = async (e) => {
        e.preventDefault();
        if (!sshKeyModal) return;
        setBusy(true);
        try {
          const payload = {
            name: sshKeyModal.name,
            filename: sshKeyModal.filename,
            privateKey: sshKeyModal.privateKey,
            publicKey: sshKeyModal.publicKey,
            passphrase: sshKeyModal.passphrase,
            tags: sshKeyModal.tags,
            note: sshKeyModal.note,
            clearPassphrase: sshKeyModal.clearPassphrase,
            clearPublicKey: sshKeyModal.clearPublicKey,
          };
          const res = sshKeyModal.id
            ? await apiFetch(`/ssh-keys/${sshKeyModal.id}`, { method: 'PATCH', body: JSON.stringify(payload) })
            : await apiFetch('/ssh-keys', { method: 'POST', body: JSON.stringify(payload) });
          setSshKeyModal(null);
          reportWriteSync(sshKeyModal.id ? '已更新 SSH 私钥备份' : '已添加 SSH 私钥备份', res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const deleteSshKey = async (item) => {
        if (!window.confirm(`确认删除 SSH 私钥备份「${item.name} (${item.filename})」？（不会删除本机 ~/.ssh/ 文件）`)) return;
        setBusy(true);
        try {
          const res = await apiFetch(`/ssh-keys/${item.id}`, { method: 'DELETE' });
          reportWriteSync(`已删除私钥备份「${item.name}」`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const openRestoreKeyModal = (kind, item) => {
        const defaultName = kind === 'sshKey'
          ? (item.filename || 'id_ed25519')
          : (item.linkedKeyFilename || (item.keyPath ? String(item.keyPath).split(/[\\/]/).pop() : '') || `id_${String(item.name || 'host').replace(/[^A-Za-z0-9._-]/g, '_')}`);
        setRestoreKeyModal({
          kind,
          id: item.id,
          title: item.name,
          filename: defaultName,
          writePublicKey: true,
          mode: 'safe',
          conflictMsg: '',
        });
      };

      const confirmRestoreKey = async (overrideMode = '') => {
        if (!restoreKeyModal) return;
        setBusy(true);
        try {
          const endpoint = restoreKeyModal.kind === 'sshKey'
            ? `/ssh-keys/${restoreKeyModal.id}/restore`
            : `/ssh/${restoreKeyModal.id}/restore-key`;
          const res = await apiFetch(endpoint, {
            method: 'POST',
            body: JSON.stringify({
              filename: restoreKeyModal.filename.trim(),
              mode: overrideMode || restoreKeyModal.mode || 'safe',
              writePublicKey: Boolean(restoreKeyModal.writePublicKey),
            }),
          });
          setRestoreKeyModal(null);
          notify('ok', res.result?.message || `已安全恢复私钥至 ~/.ssh/${restoreKeyModal.filename}`);
          await loadOverview({ silent: true });
        } catch (err) {
          if (err.code === 'AUTH_KEY_EXISTS') {
            setRestoreKeyModal((m) => (m ? { ...m, conflictMsg: err.message } : null));
          } else {
            notify('err', err.message);
          }
        } finally {
          setBusy(false);
        }
      };

      const saveAccount = async (e) => {
        e.preventDefault();
        if (!accModal) return;
        setBusy(true);
        try {
          const finalService = accModal.service === '__custom__'
            ? (accModal.customService || 'generic')
            : accModal.service;
          const payload = {
            name: accModal.name,
            service: finalService,
            endpoint: accModal.endpoint,
            username: accModal.username,
            password: accModal.password,
            token: accModal.token,
            tags: accModal.tags,
            allowedConsumers: accModal.allowedConsumers,
            note: accModal.note,
            isDefault: accModal.isDefault,
            clearPassword: accModal.clearPassword,
            clearToken: accModal.clearToken,
          };
          const res = accModal.id
            ? await apiFetch(`/accounts/${accModal.id}`, { method: 'PATCH', body: JSON.stringify(payload) })
            : await apiFetch('/accounts', { method: 'POST', body: JSON.stringify(payload) });
          setAccModal(null);
          reportWriteSync(accModal.id ? '已更新通用账号' : '已添加通用账号', res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const setDefaultAccount = async (item) => {
        setBusy(true);
        try {
          const res = await apiFetch(`/accounts/${item.id}`, { method: 'PATCH', body: JSON.stringify({ isDefault: true }) });
          reportWriteSync(`已将「${item.name}」设为 ${item.service} 默认账号`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const deleteAccount = async (item) => {
        if (!window.confirm(`确认删除账号「${item.name}」？`)) return;
        setBusy(true);
        try {
          const res = await apiFetch(`/accounts/${item.id}`, { method: 'DELETE' });
          reportWriteSync(`已删除「${item.name}」`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      // ---- Magpie-style GitHub Private Repo & Token handlers ----
      const handleTestGitHub = async () => {
        setBusy(true);
        try {
          const res = await apiFetch('/github/test', {
            method: 'POST',
            body: JSON.stringify({
              repoUrl: ghForm.repoUrl,
              token: ghForm.token,
              branch: ghForm.branch,
              filePath: ghForm.filePath,
              apiBaseUrl: ghForm.apiBaseUrl,
              proxy: ghForm.proxy,
            }),
          });
          setGhTestResult(res.result || null);
          if (res.result?.ok) {
            notify('ok', res.result.message || 'GitHub 私有仓库与 Token 检测通过');
          } else {
            notify('err', res.result?.error || '检测未通过');
          }
        } catch (err) {
          setGhTestResult({ ok: false, error: err.message, errorCode: err.code });
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleCreatePrivateRepo = async () => {
        setBusy(true);
        try {
          const res = await apiFetch('/github/create-repo', {
            method: 'POST',
            body: JSON.stringify({
              repoUrl: ghForm.repoUrl,
              token: ghForm.token,
              apiBaseUrl: ghForm.apiBaseUrl,
              proxy: ghForm.proxy,
            }),
          });
          const created = res.created;
          if (created?.repoUrl) {
            setGhForm((f) => ({
              ...f,
              repoUrl: created.repoUrl,
              branch: created.defaultBranch || f.branch,
            }));
          }
          notify('ok', `已创建私有仓库 ${created?.repoUrl || ghForm.repoUrl}，现在可点击保存并同步`);
          await handleTestGitHub();
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleGeneratePassphrase = async (target = 'github') => {
        setBusy(true);
        try {
          const res = await apiFetch('/github/generate-passphrase', { method: 'POST', body: '{}' });
          if (target === 'rotate') {
            setRotateForm({ newPassphrase: res.passphrase, confirmPassphrase: res.passphrase, show: true });
          } else {
            setGhForm((f) => ({ ...f, passphrase: res.passphrase, showPassphrase: true }));
          }
          notify('ok', '已生成高强度随机加密口令，请保存前妥善复制备份以便多设备解密');
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const copyText = async (text, label = '内容') => {
        if (!text) return;
        try {
          await navigator.clipboard.writeText(text);
          notify('ok', `已复制${label}到剪贴板`);
        } catch {
          notify('err', `无法自动复制${label}，请手动选中复制`);
        }
      };

      const handleSaveGitHubConfig = async (initialAction = '') => {
        setBusy(true);
        try {
          const res = await apiFetch('/github/config', {
            method: 'PUT',
            body: JSON.stringify({
              repoUrl: ghForm.repoUrl,
              token: ghForm.token,
              clearToken: ghForm.clearToken,
              passphrase: ghForm.passphrase,
              branch: ghForm.branch,
              filePath: ghForm.filePath,
              apiBaseUrl: ghForm.apiBaseUrl,
              proxy: ghForm.proxy,
              autoSyncOnWrite: ghForm.autoSyncOnWrite,
              autoPullOnOpen: ghForm.autoPullOnOpen,
              initialAction,
            }),
          });
          setSyncConflict(false);
          if (res.verification) setGhTestResult(res.verification);
          hydrateFromOverview(res, { preserveGhSecrets: false });
          if (initialAction === 'pull') {
            notify('ok', `已保存配置并从 GitHub 私有仓库拉取解密成功（rev ${res.sync?.revision ?? 0}）`);
          } else if (initialAction === 'sync') {
            notify('ok', `已保存配置并完成 GitHub 私有仓库强加密同步（${res.sync?.direction || 'sync'} · rev ${res.sync?.revision ?? 0}）`);
          } else {
            notify('ok', '已保存 GitHub 私有仓库与加密同步配置');
          }
        } catch (err) {
          if (err.conflict) setSyncConflict(true);
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleGitHubSync = async (mode = 'sync') => {
        setBusy(true);
        try {
          const res = await apiFetch('/github/sync', {
            method: 'POST',
            body: JSON.stringify({ mode }),
          });
          setSyncConflict(false);
          hydrateFromOverview(res);
          const dirMap = {
            push: '强加密推送成功',
            'force-push': '强制加密推送成功',
            pull: '拉取并解密成功',
            merge: '智能合并并加密推送成功',
            'up-to-date': '已是最新版本，无需变更',
            noop: '远端尚无密文文件',
          };
          notify('ok', `GitHub 私有仓库同步完成：${dirMap[res.sync?.direction] || res.sync?.direction || '成功'} (rev ${res.sync?.revision ?? 0})`);
        } catch (err) {
          if (err.conflict) setSyncConflict(true);
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const savePolicy = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          await apiFetch('/policy', { method: 'PATCH', body: JSON.stringify(policyDraft) });
          notify('ok', '已更新安全与授权策略');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleRotatePassphrase = async (e) => {
        e.preventDefault();
        if (rotateForm.newPassphrase.length < 8) {
          notify('err', '新加密口令长度至少为 8 位');
          return;
        }
        if (rotateForm.newPassphrase !== rotateForm.confirmPassphrase) {
          notify('err', '两次输入的新加密口令不一致');
          return;
        }
        setBusy(true);
        try {
          const res = await apiFetch('/vault/rotate-passphrase', {
            method: 'POST',
            body: JSON.stringify({ newPassphrase: rotateForm.newPassphrase }),
          });
          setRotateForm({ newPassphrase: '', confirmPassphrase: '', show: false });
          reportWriteSync('已轮换仓库加密口令并使用新盐值重加密凭据库', res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleImportLegacyVault = async (e) => {
        e.preventDefault();
        if (!legacyPw) {
          notify('err', '请输入旧版主密码');
          return;
        }
        setBusy(true);
        try {
          const res = await apiFetch('/vault/import-legacy', {
            method: 'POST',
            body: JSON.stringify({ masterPassword: legacyPw }),
          });
          setLegacyPw('');
          hydrateFromOverview(res);
          const imp = res.imported || {};
          reportWriteSync(`已导入旧版凭据：SSH ${imp.importedSsh || 0} 台、通用账号 ${imp.importedAccounts || 0} 个`, imp.sync);
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleClearAudit = async () => {
        if (!window.confirm('确认清空全部审计日志？')) return;
        setBusy(true);
        try {
          await apiFetch('/audit', { method: 'DELETE' });
          notify('ok', '已清空审计日志');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      // ---- DSH Environment Snapshot & One-Click Restore handlers ----
      const loadEnvInspect = useCallback(async ({ silent = false } = {}) => {
        if (!silent) setEnvLoading(true);
        try {
          const data = await apiFetch('/env/inspect');
          setEnvLocal(data.local || null);
          setEnvSyncState(data.envSyncState || null);
          setEnvBackups(Array.isArray(data.backups) ? data.backups : []);
          if (data.bootstrapCommand) setEnvBootstrapCmd(data.bootstrapCommand);
        } catch (err) {
          notify('err', err.message || '扫描本机 DSH 环境失败');
        } finally {
          if (!silent) setEnvLoading(false);
        }
      }, [notify]);

      useEffect(() => {
        if (tab === 'env' && status?.unlocked && !envLocal && !envLoading) {
          void loadEnvInspect();
        }
      }, [tab, status?.unlocked, envLocal, envLoading, loadEnvInspect]);

      const handlePushDshEnv = async () => {
        setBusy(true);
        try {
          const data = await apiFetch('/env/push', {
            method: 'POST',
            body: JSON.stringify(envPushOpts),
          });
          setEnvLocal(data.local || envLocal);
          setEnvSyncState(data.envSyncState || null);
          setEnvBackups(Array.isArray(data.backups) ? data.backups : envBackups);
          notify('ok', '已将本机 DSH 插件清单、配置与 API Key 引用强加密推送至 GitHub 私有仓库');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handlePreviewRestore = async () => {
        setEnvSubtab('restore');
        setBusy(true);
        try {
          const data = await apiFetch('/env/preview-restore', { method: 'POST', body: '{}' });
          const plan = data.plan || null;
          setRestorePlan(plan);
          setEnvLocal(data.local || envLocal);
          setEnvBackups(Array.isArray(data.backups) ? data.backups : envBackups);
          if (plan) {
            const defaultPlugins = [];
            for (const prof of plan.profiles || []) {
              for (const p of prof.plugins || []) {
                if (p.recommendedSelect) defaultPlugins.push(`${prof.name}:${p.name}`);
              }
            }
            const defaultRefs = (plan.credentialRefs || [])
              .filter((r) => r.recommendedSelect)
              .map((r) => r.key);
            setRestoreOpts((prev) => ({
              ...prev,
              selectedPlugins: defaultPlugins,
              selectedRefKeys: defaultRefs,
            }));
          }
          notify('ok', '已从 GitHub 私有仓库拉取解密并生成恢复差异预览（尚未改动本机文件）');
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const toggleRestorePlugin = (compositeKey) => {
        setRestoreOpts((prev) => {
          const exists = prev.selectedPlugins.includes(compositeKey);
          return {
            ...prev,
            selectedPlugins: exists
              ? prev.selectedPlugins.filter((k) => k !== compositeKey)
              : [...prev.selectedPlugins, compositeKey],
          };
        });
      };

      const toggleRestoreRef = (refKey) => {
        setRestoreOpts((prev) => {
          const exists = prev.selectedRefKeys.includes(refKey);
          return {
            ...prev,
            selectedRefKeys: exists
              ? prev.selectedRefKeys.filter((k) => k !== refKey)
              : [...prev.selectedRefKeys, refKey],
          };
        });
      };

      const handleExecuteRestore = async () => {
        if (!restorePlan) return;
        if (!window.confirm('确认自动备份本机现有 DSH 配置并执行一键恢复？')) return;
        setBusy(true);
        try {
          const data = await apiFetch('/env/restore', {
            method: 'POST',
            body: JSON.stringify(restoreOpts),
          });
          setRestoreLog(data.result || null);
          setEnvLocal(data.local || envLocal);
          setEnvSyncState(data.envSyncState || envSyncState);
          setEnvBackups(Array.isArray(data.backups) ? data.backups : envBackups);
          const c = data.result?.counts || {};
          notify(
            data.result?.ok ? 'ok' : 'err',
            data.result?.ok
              ? `恢复完成：插件 ${c.pluginsInstalled || 0} 个、配置 ${c.configsRestored || 0} 项、API Key ${c.refsRestored || 0} 项（已自动备份）`
              : `部分步骤失败（失败 ${c.pluginsFailed || 0} 项），请查看下方执行日志，可随时一键回滚`,
          );
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleRollbackBackup = async (backupId) => {
        if (!window.confirm(`确认将本机 DSH 配置回滚到备份「${backupId}」？`)) return;
        setBusy(true);
        try {
          const data = await apiFetch('/env/rollback', {
            method: 'POST',
            body: JSON.stringify({ backupId }),
          });
          setEnvLocal(data.local || envLocal);
          setEnvBackups(Array.isArray(data.backups) ? data.backups : envBackups);
          notify('ok', `已成功回滚 ${(data.rollback?.restored || []).length} 个配置文件`);
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const filteredSsh = useMemo(() => {
        const q = sshQuery.trim().toLowerCase();
        if (!q) return sshHosts;
        return sshHosts.filter((x) =>
          [x.name, x.alias, x.host, x.user, x.proxyJump, x.hostKeyAlias, x.linkedKeyName, x.linkedKeyFilename, ...(x.tags || []), x.note].join(' ').toLowerCase().includes(q),
        );
      }, [sshHosts, sshQuery]);

      const serviceOptions = useMemo(() => {
        const set = new Set(['generic', 'rustdesk', 'frp-hub']);
        for (const a of accounts) {
          if (a.service) set.add(a.service);
        }
        return ['all', ...set];
      }, [accounts]);

      const filteredAccounts = useMemo(() => {
        const q = accQuery.trim().toLowerCase();
        return accounts.filter((x) => {
          if (accServiceFilter !== 'all' && x.service !== accServiceFilter) return false;
          if (!q) return true;
          return [x.name, x.service, x.endpoint, x.username, ...(x.tags || []), x.note].join(' ').toLowerCase().includes(q);
        });
      }, [accounts, accQuery, accServiceFilter]);

      const testedOkCount = useMemo(() => sshHosts.filter((x) => x.lastTestOk === true).length, [sshHosts]);

      const renderProbeTerminal = () => {
        if (!probeLog) return null;
        const r = probeLog.result || {};
        const lines = [
          `状态: ${r.ok ? 'PASS · SSH 认证连通成功' : `FAIL (${r.stage || 'error'})`}`,
          `延迟: ${r.latencyMs ?? '-'} ms${r.tcpLatencyMs !== undefined ? ` (TCP ${r.tcpLatencyMs} ms)` : ''}`,
          r.authMethodUsed ? `认证方式: ${r.authMethodUsed}` : null,
          r.banner ? `SSH Banner: ${r.banner}` : null,
          r.fingerprint ? `主机指纹: ${r.fingerprint}` : null,
          r.remoteOs ? `远端系统: ${r.remoteOs}` : null,
          r.remoteHostname ? `远端主机名: ${r.remoteHostname}` : null,
          r.error ? `错误详情: ${r.error}` : null,
        ].filter(Boolean);

        const canPin = Boolean(probeLog.hostId && r.fingerprint && probeLog.hostKnownFingerprint !== r.fingerprint);
        const alreadyPinned = Boolean(probeLog.hostId && r.fingerprint && probeLog.hostKnownFingerprint === r.fingerprint);

        return h(TerminalBox, {
          title: probeLog.title,
          content: lines.join('\n'),
          actions: h(
            'div',
            { className: 'au-actions' },
            alreadyPinned ? h('span', { className: 'au-badge au-badge-ok' }, '指纹已固定') : null,
            canPin
              ? h('button', {
                  type: 'button',
                  className: 'au-btn au-btn-primary au-btn-xs',
                  disabled: busy,
                  onClick: () => pinHostFingerprint(probeLog.hostId, r.fingerprint),
                }, '固定此主机指纹')
              : null,
            h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setProbeLog(null) }, '收起'),
          ),
        });
      };

      const renderBatchProbeTerminal = () => {
        if (!batchProbeLog) return null;
        const lines = (batchProbeLog.results || []).map((row) => {
          const r = row.result || {};
          const tag = r.ok ? 'PASS' : 'FAIL';
          const detail = r.ok
            ? `${r.latencyMs ?? '-'}ms · ${r.authMethodUsed || 'ok'}${r.remoteHostname ? ` · ${r.remoteHostname}` : ''}`
            : `${r.stage || 'error'} · ${r.error || '连接失败'}`;
          return `[${tag}] ${row.name}${row.alias ? ` (${row.alias})` : ''} · ${row.user}@${row.host}:${row.port} -> ${detail}`;
        });
        return h(TerminalBox, {
          title: `批量巡检结果 · 通过 ${batchProbeLog.okCount} / 失败 ${batchProbeLog.failCount}`,
          content: lines.join('\n') || '(无结果)',
          actions: h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setBatchProbeLog(null) }, '收起'),
        });
      };

      const renderPausedCard = () => h(
        'div',
        { className: 'au-card au-stack au-gate-card' },
        h(
          'div',
          { className: 'au-brand-box' },
          h('div', { className: 'au-logo' }, h(ShieldSvg, { size: 18 })),
          h(
            'div',
            null,
            h('h2', { className: 'au-card-title' }, '跨插件凭据注入已暂停'),
            h('p', { className: 'au-sub' }, '内存密钥已临时清零，其他插件暂时无法解析凭据。无需登录，点击下方按钮即可立即恢复。'),
          ),
        ),
        h(
          'div',
          { className: 'au-actions' },
          h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: handleResumeService }, busy ? '恢复中...' : '恢复跨插件注入服务'),
          h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => loadOverview() }, '刷新状态'),
        ),
      );

      const renderGitHubTab = () => {
        const gh = githubSync || {};
        return h(
          'div',
          { className: 'au-stack' },
          h(
            'div',
            { className: `au-banner ${gh.ready ? 'au-banner-ok' : 'au-banner-warn'}` },
            h(
              'div',
              { className: 'au-banner-text' },
              h(
                'div',
                { className: 'au-row' },
                h('span', { className: 'au-banner-title' }, gh.ready ? `已绑定 GitHub 私有仓库：${gh.repoUrl}` : '尚未完成 GitHub 私有仓库绑定'),
                gh.repoPrivateVerified ? h('span', { className: 'au-badge au-badge-ok' }, 'Private 私库已校验') : null,
                gh.githubLogin ? h('span', { className: 'au-badge au-badge-info' }, `@${gh.githubLogin}`) : null,
                gh.tokenPreview ? h('span', { className: 'au-badge au-badge-subtle' }, `Token: ${gh.tokenPreview}`) : null,
              ),
              h(
                'div',
                { className: 'au-sub' },
                gh.ready
                  ? `分支 ${gh.branch} · 文件 ${gh.filePath} · 本地 rev ${gh.localRevision} / 远端 rev ${gh.remoteRevision} · 最近同步：${formatTime(gh.lastSyncAt)}${gh.lastCommitSha ? ` (${gh.lastCommitSha.slice(0, 7)})` : ''}`
                  : '填写私有仓库地址（github://owner/repo）、GitHub Token 授权和强加密口令，所有账号与密码仅以 AES-256-GCM 密文存入私库。',
              ),
              gh.lastSyncError
                ? h('div', { className: 'au-mono au-xs au-break' }, `上次同步错误：${gh.lastSyncError}`)
                : null,
            ),
            gh.ready
              ? h(
                  'div',
                  { className: 'au-actions' },
                  h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('sync') }, '双向智能同步'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('pull') }, '拉取解密'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('push') }, '立即推送'),
                )
              : null,
          ),

          syncConflict
            ? h(
                'div',
                { className: 'au-banner au-banner-err' },
                h(
                  'div',
                  { className: 'au-banner-text' },
                  h('div', { className: 'au-banner-title' }, '检测到 GitHub 远端私有仓库有并发更新（SHA 冲突）'),
                  h('div', { className: 'au-sub' }, '其他设备已推送了更新的加密凭据库。推荐「智能合并」自动按条目最新更新时间合并并重新加密推送。'),
                ),
                h(
                  'div',
                  { className: 'au-actions' },
                  h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('sync') }, '智能合并（推荐）'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('force-pull') }, '远端覆盖本地'),
                  h('button', { type: 'button', className: 'au-btn au-btn-danger au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('force-push') }, '本地覆盖远端'),
                ),
              )
            : null,

          h(
            'div',
            { className: 'au-card au-stack' },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, 'GitHub 私有仓库与 Token 授权（Magpie 风格）'),
              h('span', { className: 'au-badge au-badge-purple' }, gh.cipherInfo || 'scrypt (N=65536) + HKDF-SHA256 + AES-256-GCM'),
            ),
            h(
              'div',
              { className: 'au-grid-2' },
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'div',
                  { className: 'au-label-row' },
                  h('label', { className: 'au-label' }, 'GitHub 私有仓库地址 *'),
                  h('span', { className: 'au-badge au-badge-subtle' }, '支持 github://owner/repo · owner/repo · HTTPS URL'),
                ),
                h('input', {
                  className: 'au-input au-mono',
                  placeholder: 'github://your-github-name/dsh-auth-vault',
                  value: ghForm.repoUrl,
                  onChange: (e) => setGhForm((f) => ({ ...f, repoUrl: e.target.value })),
                }),
              ),
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'div',
                  { className: 'au-label-row' },
                  h('label', { className: 'au-label' }, gh.hasToken ? `GitHub Token 授权（已保存 ${gh.tokenPreview || '••••'}，留空保持不变）` : 'GitHub Personal Access Token (PAT) *'),
                  gh.hasToken
                    ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: ghForm.clearToken, onChange: (e) => setGhForm((f) => ({ ...f, clearToken: e.target.checked })) }), '清除已存 Token')
                    : null,
                ),
                h('input', {
                  type: 'password',
                  className: 'au-input au-mono',
                  autoComplete: 'off',
                  placeholder: gh.hasToken ? '留空沿用当前已授权 Token，或粘贴新 Token 替换' : 'github_pat_... 或 ghp_...',
                  value: ghForm.token,
                  onChange: (e) => setGhForm((f) => ({ ...f, token: e.target.value })),
                }),
                h(
                  'div',
                  { className: 'au-link-row' },
                  h('span', { className: 'au-xs au-muted' }, '最小权限建议：Fine-grained PAT 仅授权目标私库 Contents: Read & Write（或 Classic PAT 勾选 repo）'),
                  h('a', { className: 'au-link', href: FINE_GRAINED_PAT_URL, target: '_blank', rel: 'noreferrer' }, '创建 Fine-grained Token ↗'),
                  h('a', { className: 'au-link', href: CLASSIC_PAT_URL, target: '_blank', rel: 'noreferrer' }, '创建 Classic Token (repo) ↗'),
                ),
              ),
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'div',
                  { className: 'au-label-row' },
                  h('label', { className: 'au-label' }, gh.hasPassphrase
                    ? (gh.passphraseMode === 'user' ? '仓库强加密口令（已设置自定义口令，留空保持不变）' : '仓库强加密口令（当前使用自动生成口令，建议自定义或随机生成并备份）')
                    : '仓库强加密口令（Passphrase，至少 8 位）*'),
                  h(
                    'div',
                    { className: 'au-actions' },
                    h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGeneratePassphrase('github') }, '随机生成强口令'),
                    ghForm.passphrase
                      ? h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setGhForm((f) => ({ ...f, showPassphrase: !f.showPassphrase })) }, ghForm.showPassphrase ? '隐藏' : '显示')
                      : null,
                    ghForm.passphrase
                      ? h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => copyText(ghForm.passphrase, '强加密口令') }, '复制备份')
                      : null,
                  ),
                ),
                h('input', {
                  type: ghForm.showPassphrase ? 'text' : 'password',
                  className: 'au-input',
                  autoComplete: 'new-password',
                  placeholder: gh.hasPassphrase ? '留空保持当前口令；多设备首次拉取时请输入与写入私库时一致的口令' : '输入至少 8 位强加密口令，或点击右上角随机生成',
                  value: ghForm.passphrase,
                  onChange: (e) => setGhForm((f) => ({ ...f, passphrase: e.target.value })),
                }),
                h('div', { className: 'au-xs au-muted' }, '所有凭据在离开本机前均用此口令进行 scrypt + AES-256-GCM 强加密；GitHub 私库只存密文。口令经本机加密封装保存（0600），无需重复输入。'),
              ),
            ),

            h(
              'div',
              { className: 'au-grid-2' },
              h(
                'div',
                { className: 'au-subcard au-row au-between' },
                h('span', { className: 'au-xs' }, '修改 SSH / 账号后自动加密推送至私库'),
                h(Switch, {
                  checked: ghForm.autoSyncOnWrite,
                  onChange: (v) => setGhForm((f) => ({ ...f, autoSyncOnWrite: v })),
                  label: '修改后自动加密推送',
                }),
              ),
              h(
                'div',
                { className: 'au-subcard au-row au-between' },
                h('span', { className: 'au-xs' }, '进入面板时自动检查并拉取远端更新'),
                h(Switch, {
                  checked: ghForm.autoPullOnOpen,
                  onChange: (v) => setGhForm((f) => ({ ...f, autoPullOnOpen: v })),
                  label: '进入面板时自动拉取',
                }),
              ),
            ),

            h(
              'details',
              { className: 'au-details' },
              h('summary', { className: 'au-details-summary' }, '高级选项（分支、密文路径、代理与直连控制、自建 Enterprise API）'),
              h(
                'div',
                { className: 'au-grid-2 au-details-body' },
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '分支名 (Branch)'),
                  h('input', { className: 'au-input au-mono', placeholder: 'main', value: ghForm.branch, onChange: (e) => setGhForm((f) => ({ ...f, branch: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '密文文件路径'),
                  h('input', { className: 'au-input au-mono', placeholder: 'vault.enc.json', value: ghForm.filePath, onChange: (e) => setGhForm((f) => ({ ...f, filePath: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '代理地址（留空自动并支持 TLS 异常降级直连；填 direct 强制直连）'),
                  h('input', { className: 'au-input au-mono', placeholder: '留空自动 / direct / http://127.0.0.1:7890 / socks5://127.0.0.1:1080', value: ghForm.proxy, onChange: (e) => setGhForm((f) => ({ ...f, proxy: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, 'GitHub API Base URL'),
                  h('input', { className: 'au-input au-mono', placeholder: 'https://api.github.com', value: ghForm.apiBaseUrl, onChange: (e) => setGhForm((f) => ({ ...f, apiBaseUrl: e.target.value })) }),
                ),
              ),
            ),

            ghTestResult
              ? h(
                  'div',
                  { className: `au-banner ${ghTestResult.ok ? 'au-banner-ok' : 'au-banner-err'}` },
                  h(
                    'div',
                    { className: 'au-banner-text' },
                    h('div', { className: 'au-banner-title' }, ghTestResult.ok ? 'GitHub 连接与私库安全检测通过' : (ghTestResult.error || '检测未通过')),
                    ghTestResult.message ? h('div', { className: 'au-sub' }, ghTestResult.message) : null,
                    h(
                      'div',
                      { className: 'au-row' },
                      ghTestResult.githubLogin ? h('span', { className: 'au-badge au-badge-info' }, `GitHub: @${ghTestResult.githubLogin}`) : null,
                      ghTestResult.tokenType ? h('span', { className: 'au-badge au-badge-subtle' }, `Token: ${ghTestResult.tokenType}`) : null,
                      ghTestResult.isPrivate === true ? h('span', { className: 'au-badge au-badge-ok' }, 'Private 私库') : null,
                      ghTestResult.isPrivate === false ? h('span', { className: 'au-badge au-badge-err' }, 'Public 公开库（已拦截）') : null,
                      ghTestResult.repoExists === false ? h('span', { className: 'au-badge au-badge-warn' }, '仓库尚未创建') : null,
                      ghTestResult.remoteFileExists ? h('span', { className: 'au-badge au-badge-purple' }, `远端已有密文 (v${ghTestResult.remoteHeader?.version || '?'} · rev ${ghTestResult.remoteHeader?.revision ?? '?'})`) : null,
                    ),
                  ),
                  ghTestResult.canCreateRepo
                    ? h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', disabled: busy, onClick: handleCreatePrivateRepo }, '一键创建私有仓库')
                    : null,
                )
              : null,

            h(
              'div',
              { className: 'au-actions' },
              h('button', { type: 'button', className: 'au-btn', disabled: busy || !ghForm.repoUrl, onClick: handleTestGitHub }, '检测私库与 Token 权限'),
              h('button', { type: 'button', className: 'au-btn', disabled: busy || !ghForm.repoUrl, onClick: handleCreatePrivateRepo }, '一键创建私有仓库'),
              h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => handleSaveGitHubConfig('') }, '仅保存配置'),
              h('button', { type: 'button', className: 'au-btn', disabled: busy || !ghForm.repoUrl, onClick: () => handleSaveGitHubConfig('pull') }, '保存并拉取解密'),
              h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !ghForm.repoUrl, onClick: () => handleSaveGitHubConfig('sync') }, busy ? '处理中...' : '保存并加密同步'),
            ),
          ),
        );
      };

      const renderSshTab = () => {
        const keyNeedle = sshKeyQuery.trim().toLowerCase();
        const filteredKeys = !keyNeedle
          ? sshKeys
          : sshKeys.filter((k) => [k.name, k.filename, k.keyType, k.fingerprint, k.sourceHost, k.note, ...(k.tags || [])].join(' ').toLowerCase().includes(keyNeedle));

        return h(
          'div',
          { className: 'au-card au-stack' },
          h(
            'div',
            { className: 'au-subtabs' },
            h('button', { type: 'button', className: `au-subtab${sshSubtab === 'hosts' ? ' is-active' : ''}`, onClick: () => setSshSubtab('hosts') }, `SSH 主机 (${sshHosts.length})`),
            h('button', { type: 'button', className: `au-subtab${sshSubtab === 'keys' ? ' is-active' : ''}`, onClick: () => setSshSubtab('keys') }, `SSH 私钥备份 (${sshKeys.length})`),
          ),

          sshSubtab === 'hosts'
            ? h(
                'div',
                { className: 'au-stack' },
                h(
                  'div',
                  { className: 'au-toolbar' },
                  h(
                    'div',
                    { className: 'au-filter-group' },
                    h('input', {
                      type: 'search',
                      className: 'au-input au-search',
                      placeholder: '搜索名称 / 别名 / IP / 跳板机 / 用户 / 标签...',
                      value: sshQuery,
                      onChange: (e) => setSshQuery(e.target.value),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'au-actions' },
                    h('button', { type: 'button', className: 'au-btn', disabled: busy || filteredSsh.length === 0, onClick: () => testBatchSsh(filteredSsh) }, '批量巡检'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy || sshHosts.length === 0, onClick: () => openSyncConfigModal() }, '同步到 ~/.ssh/config.d'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy || (sshHosts.length === 0 && sshKeys.length === 0), onClick: openBootstrapModal }, '新机一键恢复 SSH'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: openImportSshConfig }, '从 ~/.ssh/config 导入'),
                    h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: () => setSshModal(emptySshForm()) }, '+ 新增 SSH 主机'),
                  ),
                ),
                renderProbeTerminal(),
                renderBatchProbeTerminal(),
                filteredSsh.length === 0
                  ? h('div', { className: 'au-empty' }, '暂无 SSH 云服务器记录。点击「新增 SSH 主机」、从本地 ~/.ssh/config（含 config.d/*.conf）导入，或从 GitHub 私有仓库拉取已同步的加密凭据。')
                  : h(
                      'div',
                      { className: 'au-stack' },
                      filteredSsh.map((item) => h(
                        'div',
                        { key: item.id, className: 'au-item' },
                        h(
                          'div',
                          { className: 'au-item-main' },
                          h(
                            'div',
                            { className: 'au-row' },
                            h('span', { className: 'au-strong' }, item.name),
                            item.alias ? h('span', { className: 'au-badge au-badge-subtle au-mono' }, `ssh ${item.alias}`) : null,
                            item.isDefault ? h('span', { className: 'au-badge au-badge-info' }, '默认') : null,
                            item.knownHostFingerprint ? h('span', { className: 'au-badge au-badge-ok' }, '指纹已固定') : null,
                            item.lastTestOk === true
                              ? h('span', { className: 'au-badge au-badge-ok' }, h('span', { className: 'au-dot-sm is-ok' }), '连通正常')
                              : (item.lastTestOk === false ? h('span', { className: 'au-badge au-badge-err' }, h('span', { className: 'au-dot-sm is-err' }), '上次测试失败') : null),
                          ),
                          h('div', { className: 'au-mono au-xs au-muted au-break' }, `${item.user}@${item.host}:${item.port}${item.proxyJump ? `  via  ${item.proxyJump}` : ''}`),
                          h(
                            'div',
                            { className: 'au-chips' },
                            item.linkedKeyFilename ? h('span', { className: 'au-badge au-badge-purple au-mono' }, `私钥库: ~/.ssh/${item.linkedKeyFilename}`) : null,
                            item.hasInlinePrivateKey ? h('span', { className: 'au-badge au-badge-purple' }, '托管私钥（云同步）') : null,
                            item.proxyJump ? h('span', { className: 'au-chip au-mono' }, `跳板: ${item.proxyJump}`) : null,
                            item.hostKeyAlias ? h('span', { className: 'au-chip au-mono' }, `指纹别名: ${item.hostKeyAlias}`) : null,
                            item.hasKeyPath ? h('span', { className: 'au-chip' }, `密钥: ${item.keyPath}`) : null,
                            item.hasPassword ? h('span', { className: 'au-chip' }, 'SSH 密码') : null,
                            item.hasSudoPassword ? h('span', { className: 'au-chip' }, 'Sudo 密码') : null,
                            item.useAgent ? h('span', { className: 'au-chip' }, 'SSH Agent') : null,
                            ...(item.tags || []).map((t) => h('span', { key: t, className: 'au-chip' }, `#${t}`)),
                            item.allowedConsumers?.length > 0
                              ? h('span', { className: 'au-badge au-badge-warn' }, `仅限: ${item.allowedConsumers.join(', ')}`)
                              : h('span', { className: 'au-badge au-badge-subtle' }, '所有插件可选'),
                          ),
                          item.lastTestSummary || item.note
                            ? h('div', { className: 'au-xs au-muted' }, [item.lastTestSummary, item.note].filter(Boolean).join(' · '))
                            : null,
                        ),
                        h(
                          'div',
                          { className: 'au-item-ops' },
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => testSavedSsh(item) }, '测试连通'),
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => copyText(buildSshCliCommand(item), 'SSH 连接命令') }, '复制 ssh'),
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => openPushKeyModal(item) }, '推送公钥'),
                          item.hasKeyPath && !item.hasPrivateKey
                            ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => captureHostLocalKey(item) }, '读入本机私钥')
                            : null,
                          item.hasPrivateKey
                            ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => openRestoreKeyModal('sshHost', item) }, '恢复到 ~/.ssh')
                            : null,
                          !item.isDefault
                            ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setDefaultSsh(item) }, '设为默认')
                            : null,
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setSshModal(emptySshForm(item)) }, '编辑'),
                          h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => deleteSsh(item) }, '删除'),
                        ),
                      )),
                    ),
              )
            : h(
                'div',
                { className: 'au-stack' },
                h(
                  'div',
                  { className: 'au-subcard au-xs au-muted' },
                  '直接扫描本机 ~/.ssh/ 私钥文件或现场生成新密钥对，在 Host 侧完成 AES-256-GCM 强加密同步至 GitHub 私有仓库（浏览器永不接触私钥明文）。换新电脑或应急恢复时可一键落盘到 ~/.ssh/（严格 0600 权限，防误覆盖）。',
                ),
                h(
                  'div',
                  { className: 'au-toolbar' },
                  h(
                    'div',
                    { className: 'au-filter-group' },
                    h('input', {
                      type: 'search',
                      className: 'au-input au-search',
                      placeholder: '搜索密钥名 / 文件名 / 指纹 / 来源主机...',
                      value: sshKeyQuery,
                      onChange: (e) => setSshKeyQuery(e.target.value),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'au-actions' },
                    h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: openGenKeyModal }, '+ 生成新密钥对'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: openDiscoverLocalKeys }, '扫描本机 ~/.ssh/ 备份'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => setSshKeyModal(emptySshKeyForm()) }, '+ 手动录入私钥'),
                  ),
                ),
                filteredKeys.length === 0
                  ? h('div', { className: 'au-empty' }, '暂无已加密备份的 SSH 私钥。点击「扫描本机 ~/.ssh/ 备份」即可一键把常用私钥加密存入私有仓库，换机时随时一键恢复。')
                  : h(
                      'div',
                      { className: 'au-stack' },
                      filteredKeys.map((k) => h(
                        'div',
                        { key: k.id, className: 'au-item' },
                        h(
                          'div',
                          { className: 'au-item-main' },
                          h(
                            'div',
                            { className: 'au-row' },
                            h('span', { className: 'au-strong' }, k.name),
                            h('span', { className: 'au-badge au-badge-purple au-mono' }, `~/.ssh/${k.filename}`),
                            k.keyType ? h('span', { className: 'au-badge au-badge-info' }, k.bits ? `${k.keyType} ${k.bits}` : k.keyType) : null,
                            k.encrypted
                              ? h('span', { className: 'au-badge au-badge-ok' }, k.hasPassphrase ? '带口令（已存）' : '带口令')
                              : h('span', { className: 'au-badge au-badge-subtle' }, '无口令'),
                          ),
                          k.fingerprint ? h('div', { className: 'au-mono au-xs au-muted au-break' }, `指纹: ${k.fingerprint}`) : null,
                          h(
                            'div',
                            { className: 'au-chips' },
                            k.sourceHost ? h('span', { className: 'au-chip' }, `来源: ${k.sourceHost}`) : null,
                            k.hasPublicKey ? h('span', { className: 'au-chip' }, '含 .pub 公钥') : null,
                            ...(k.tags || []).map((t) => h('span', { key: t, className: 'au-chip' }, `#${t}`)),
                          ),
                          k.note ? h('div', { className: 'au-xs au-muted' }, k.note) : null,
                        ),
                        h(
                          'div',
                          { className: 'au-item-ops' },
                          h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', disabled: busy, onClick: () => openRestoreKeyModal('sshKey', k) }, '恢复到 ~/.ssh/'),
                          k.publicKey ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => copyText(k.publicKey, 'SSH 公钥') }, '复制公钥') : null,
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setSshKeyModal(emptySshKeyForm(k)) }, '编辑'),
                          h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => deleteSshKey(k) }, '删除'),
                        ),
                      )),
                    ),
              ),
        );
      };

      const renderAccountsTab = () => h(
        'div',
        { className: 'au-card au-stack' },
        h(
          'div',
          { className: 'au-toolbar' },
          h(
            'div',
            { className: 'au-filter-group' },
            h('input', {
              type: 'search',
              className: 'au-input au-search',
              placeholder: '搜索名称 / 地址 / 用户名 / 标签...',
              value: accQuery,
              onChange: (e) => setAccQuery(e.target.value),
            }),
            h(
              'select',
              {
                className: 'au-select au-select-compact',
                value: accServiceFilter,
                onChange: (e) => setAccServiceFilter(e.target.value),
              },
              serviceOptions.map((sv) => h('option', { key: sv, value: sv }, sv === 'all' ? '全部服务类型' : sv)),
            ),
          ),
          h(
            'div',
            { className: 'au-actions' },
            h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: () => setAccModal(emptyAccountForm()) }, '+ 新增通用账号'),
          ),
        ),
        h(
          'div',
          { className: 'au-subcard au-xs au-muted' },
          '跨插件匹配规则：消费插件会按自身登录所需字段（例如服务端地址 + 用户名 + 密码）自动筛选。所有账号与密码均强加密存储在 GitHub 私有仓库中，永不明文落盘或传给浏览器。',
        ),
        filteredAccounts.length === 0
          ? h('div', { className: 'au-empty' }, '暂无通用账号条目。可录入多个 RustDesk、FRP Hub 或通用服务端账号供插件随时切换登录。')
          : h(
              'div',
              { className: 'au-stack' },
              filteredAccounts.map((item) => h(
                'div',
                { key: item.id, className: 'au-item' },
                h(
                  'div',
                  { className: 'au-item-main' },
                  h(
                    'div',
                    { className: 'au-row' },
                    h('span', { className: 'au-strong' }, item.name),
                    h('span', { className: 'au-badge au-badge-info' }, item.service),
                    item.isDefault ? h('span', { className: 'au-badge au-badge-ok' }, '默认') : null,
                  ),
                  h('div', { className: 'au-mono au-xs au-muted au-break' }, [item.username || '(无用户名)', item.endpoint || '(无服务端地址)'].join(' @ ')),
                  h(
                    'div',
                    { className: 'au-chips' },
                    (item.fieldsPresent || []).map((f) => h('span', { key: f, className: 'au-badge au-badge-purple' }, f)),
                    ...(item.tags || []).map((t) => h('span', { key: t, className: 'au-chip' }, `#${t}`)),
                    item.allowedConsumers?.length > 0
                      ? h('span', { className: 'au-badge au-badge-warn' }, `仅限: ${item.allowedConsumers.join(', ')}`)
                      : h('span', { className: 'au-badge au-badge-subtle' }, '所有插件可选'),
                  ),
                  item.note ? h('div', { className: 'au-xs au-muted' }, item.note) : null,
                ),
                h(
                  'div',
                  { className: 'au-item-ops' },
                  !item.isDefault
                    ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setDefaultAccount(item) }, '设为默认')
                    : null,
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setAccModal(emptyAccountForm(item)) }, '编辑'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => deleteAccount(item) }, '删除'),
                ),
              )),
            ),
      );

      const renderEnvTab = () => {
        const ghReady = Boolean(githubSync?.ready);
        const profiles = envLocal?.profiles || [];
        const sortedProfiles = [...profiles].sort((a, b) => {
          const aHas = (a.pluginsCount || 0) > 0 ? 1 : 0;
          const bHas = (b.pluginsCount || 0) > 0 ? 1 : 0;
          if (aHas !== bHas) return bHas - aHas;
          if (a.name === 'web' && b.name !== 'web') return -1;
          if (b.name === 'web' && a.name !== 'web') return 1;
          if ((a.pluginsCount || 0) !== (b.pluginsCount || 0)) return (b.pluginsCount || 0) - (a.pluginsCount || 0);
          return String(a.name || '').localeCompare(String(b.name || ''));
        });
        const activeProfiles = sortedProfiles.filter((p) => (p.pluginsCount || 0) > 0);
        const builtinOnlyProfiles = sortedProfiles.filter((p) => (p.pluginsCount || 0) === 0);
        const localRefs = envLocal?.credentialRefs || [];

        const totalPlugins = profiles.reduce((s, p) => s + (p.pluginsCount || 0), 0);
        const totalPortable = profiles.reduce((s, p) => s + (p.portableCount || 0), 0);
        const totalLocalOnly = profiles.reduce((s, p) => s + (p.localOnlyCount || 0), 0);
        const totalPatches = profiles.filter((p) => p.hasCordisPatch).length;
        const totalConfigFiles = (envLocal?.hasSettingsYaml ? 1 : 0) + totalPatches;

        const PROFILE_LABELS = {
          web: '网页版工作台',
          tui: '终端界面',
          headless: '无头后台模式',
          acp: 'ACP 协议模式',
          cli: '命令行模式',
          default: '默认运行环境',
        };
        const formatProfileShort = (name) => PROFILE_LABELS[name] || name;
        const formatProfileLabel = (name) => {
          const zh = PROFILE_LABELS[name];
          return zh ? `${zh} (${name})` : `运行环境 (${name})`;
        };
        const formatBytesZh = (bytes) => {
          const n = Number(bytes || 0);
          if (!n) return '0 B';
          if (n < 1024) return `${n} B`;
          return `${(n / 1024).toFixed(1)} KB`;
        };
        const formatConfigStatusZh = (st) => {
          if (st === 'new') return '新增';
          if (st === 'changed') return '有变更';
          if (st === 'same') return '与本机一致';
          if (st === 'absent') return '未包含';
          return st || '-';
        };
        const shortRepoLabel = (gitUrl) => {
          const m = String(gitUrl || '').match(/github\.com\/([^/]+\/[^/]+?)(?:\.git)?$/i);
          return m ? m[1] : String(gitUrl || '');
        };

        const renderDiffBadge = (st) => {
          if (st === 'install' || st === 'new') return h('span', { className: 'au-badge au-badge-info' }, st === 'install' ? '待安装' : '新增');
          if (st === 'update' || st === 'changed') return h('span', { className: 'au-badge au-badge-warn' }, st === 'update' ? '待更新' : '有变更');
          if (st === 'installed' || st === 'same') return h('span', { className: 'au-badge au-badge-ok' }, st === 'installed' ? '已安装' : '与本机一致');
          if (st === 'unportable') return h('span', { className: 'au-badge au-badge-err' }, '缺远端');
          return h('span', { className: 'au-badge au-badge-subtle' }, st || '-');
        };

        const renderSourceBadge = (pl) => {
          if (!pl.portable) {
            const hasOverride = Boolean(String(envPushOpts.sourceOverrides?.[pl.name] || '').trim());
            return hasOverride
              ? h('span', { className: 'au-badge au-badge-info' }, '已补远端')
              : h('span', { className: 'au-badge au-badge-warn' }, '缺远端');
          }
          if (pl.kind === 'git') return h('span', { className: 'au-badge au-badge-purple' }, 'Git 同步');
          if (pl.kind === 'npm') return h('span', { className: 'au-badge au-badge-ok' }, 'npm 安装');
          return h('span', { className: 'au-badge au-badge-info' }, '远端安装');
        };

        // Flattened plugin rows across active profiles, ordered cleanly
        const allPluginRows = activeProfiles.flatMap((prof) =>
          [...(prof.plugins || [])]
            .sort((a, b) => {
              const ap = a.portable ? 0 : 1;
              const bp = b.portable ? 0 : 1;
              if (ap !== bp) return ap - bp;
              return String(a.displayName || a.name || '').localeCompare(String(b.displayName || b.name || ''), 'zh-Hans-CN');
            })
            .map((pl) => ({ profileName: prof.name, pl })),
        );

        const visiblePluginRows = allPluginRows.filter(({ profileName, pl }) => {
          if (envProfileFilter === 'all') return true;
          if (envProfileFilter === 'unportable') return !pl.portable;
          return profileName === envProfileFilter;
        });

        // Flattened restore diff plugin rows
        const restorePluginRows = [...(restorePlan?.profiles || [])]
          .sort((a, b) => {
            const aHas = (a.plugins || []).length > 0 ? 1 : 0;
            const bHas = (b.plugins || []).length > 0 ? 1 : 0;
            if (aHas !== bHas) return bHas - aHas;
            if (a.name === 'web' && b.name !== 'web') return -1;
            if (b.name === 'web' && a.name !== 'web') return 1;
            return String(a.name || '').localeCompare(String(b.name || ''));
          })
          .flatMap((prof) => (prof.plugins || []).map((pl) => ({ profileName: prof.name, pl })));

        return h(
          'div',
          { className: 'au-card au-detail-panel' },
          // Official @wgq/workbench-ui Detail Banner
          h(
            'div',
            { className: 'au-detail-banner' },
            h(
              'div',
              { className: 'au-toolbar' },
              h(
                'div',
                { className: 'au-stack', style: { gap: '4px' } },
                h(
                  'div',
                  { className: 'au-row' },
                  h('span', { className: 'au-card-title' }, 'DSH 环境快照与跨机一键恢复'),
                  envSyncState?.lastPushAt
                    ? h('span', { className: 'au-badge au-badge-ok' }, h('span', { className: 'au-dot-sm is-ok' }), `已推送 · ${formatTime(envSyncState.lastPushAt)}`)
                    : h('span', { className: 'au-badge au-badge-subtle' }, '尚未推送快照'),
                  envLocal?.sourceHost
                    ? h('span', { className: 'au-chip' }, envLocal.sourceHost)
                    : null,
                ),
                h(
                  'div',
                  { className: 'au-xs au-muted' },
                  envLocal
                    ? `本机共 ${totalPlugins} 个插件（可恢复 ${totalPortable} · 缺远端 ${totalLocalOnly}） · ${profiles.length} 个运行环境 · ${totalConfigFiles} 份配置 · ${localRefs.length} 项 API 密钥引用`
                    : '正在扫描本机 DSH 运行环境、插件清单、配置文件与 API 密钥引用...',
                ),
              ),
              h(
                'div',
                { className: 'au-actions' },
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'au-btn au-btn-primary',
                    disabled: busy || !ghReady || (!envPushOpts.includePlugins && !envPushOpts.includeConfigs && !envPushOpts.includeCredentialRefs),
                    onClick: handlePushDshEnv,
                  },
                  busy ? '加密推送中...' : '强加密推送到私库',
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'au-btn',
                    disabled: busy || !ghReady,
                    onClick: handlePreviewRestore,
                  },
                  '拉取并预览恢复',
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'au-btn au-btn-ghost au-btn-xs',
                    disabled: busy || envLoading,
                    onClick: () => loadEnvInspect(),
                  },
                  envLoading ? '扫描中...' : '重新扫描',
                ),
              ),
            ),
          ),

          // Official @wgq/workbench-ui Underline Subtabs
          h(
            'div',
            { className: 'au-subtabs', role: 'tablist' },
            h('button', { type: 'button', role: 'tab', className: `au-subtab${envSubtab === 'push' ? ' is-active' : ''}`, onClick: () => setEnvSubtab('push') }, `本机推送快照 (${totalPlugins})`),
            h('button', { type: 'button', role: 'tab', className: `au-subtab${envSubtab === 'restore' ? ' is-active' : ''}`, onClick: () => setEnvSubtab('restore') }, restorePlan ? '云端拉取恢复 · 已就绪' : '云端拉取恢复'),
            h('button', { type: 'button', role: 'tab', className: `au-subtab${envSubtab === 'backups' ? ' is-active' : ''}`, onClick: () => setEnvSubtab('backups') }, `备份与回滚 (${envBackups.length})`),
            h('button', { type: 'button', role: 'tab', className: `au-subtab${envSubtab === 'guide' ? ' is-active' : ''}`, onClick: () => setEnvSubtab('guide') }, '新机 3 步引导'),
          ),

          // Subtab 1: Push Local Snapshot
          envSubtab === 'push'
            ? (envLoading && !envLocal
              ? h('div', { className: 'au-empty' }, '正在扫描本机 ~/.dsh 插件清单与配置文件...')
              : h(
                  'div',
                  { className: 'au-stack' },
                  !ghReady
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-warn' },
                        h('div', { className: 'au-banner-text' }, h('div', { className: 'au-banner-title' }, '请先配置 GitHub 私有仓库后再推送环境快照')),
                        h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', onClick: () => setTab('github') }, '前往配置'),
                      )
                    : null,

                  // 3 compact Switch toggles (@wgq/workbench-ui standard)
                  h(
                    'div',
                    { className: 'au-grid-3' },
                    h(
                      'div',
                      { className: 'au-subcard au-row au-between' },
                      h(
                        'div',
                        null,
                        h('div', { className: 'au-strong au-xs' }, '插件声明清单'),
                        h('div', { className: 'au-xs au-muted' }, `共 ${totalPlugins} 个 · 可恢复 ${totalPortable} 个`),
                      ),
                      h(Switch, {
                        checked: envPushOpts.includePlugins,
                        onChange: (v) => setEnvPushOpts((o) => ({ ...o, includePlugins: v })),
                        label: '同步插件声明清单',
                      }),
                    ),
                    h(
                      'div',
                      { className: 'au-subcard au-row au-between' },
                      h(
                        'div',
                        null,
                        h('div', { className: 'au-strong au-xs' }, '全局与环境配置'),
                        h('div', { className: 'au-xs au-muted' }, `${totalConfigFiles} 份配置 · 自动去本机路径`),
                      ),
                      h(Switch, {
                        checked: envPushOpts.includeConfigs,
                        onChange: (v) => setEnvPushOpts((o) => ({ ...o, includeConfigs: v })),
                        label: '同步全局与环境配置',
                      }),
                    ),
                    h(
                      'div',
                      { className: 'au-subcard au-row au-between' },
                      h(
                        'div',
                        null,
                        h('div', { className: 'au-strong au-xs' }, 'API 密钥引用'),
                        h('div', { className: 'au-xs au-muted' }, `${localRefs.length} 项 · 严禁同步本机登录态`),
                      ),
                      h(Switch, {
                        checked: envPushOpts.includeCredentialRefs,
                        onChange: (v) => setEnvPushOpts((o) => ({ ...o, includeCredentialRefs: v })),
                        label: '同步 API 密钥引用',
                      }),
                    ),
                  ),

                  // Filter pills bar
                  h(
                    'div',
                    { className: 'au-toolbar' },
                    h(
                      'div',
                      { className: 'au-row' },
                      h('button', { type: 'button', className: `au-filter-pill${envProfileFilter === 'all' ? ' is-active' : ''}`, onClick: () => setEnvProfileFilter('all') }, `全部插件 (${allPluginRows.length})`),
                      activeProfiles.map((prof) => h(
                        'button',
                        {
                          key: prof.name,
                          type: 'button',
                          className: `au-filter-pill${envProfileFilter === prof.name ? ' is-active' : ''}`,
                          onClick: () => setEnvProfileFilter(prof.name),
                        },
                        `${formatProfileShort(prof.name)} (${prof.pluginsCount})`,
                      )),
                      totalLocalOnly > 0
                        ? h('button', { type: 'button', className: `au-filter-pill${envProfileFilter === 'unportable' ? ' is-active' : ''}`, onClick: () => setEnvProfileFilter('unportable') }, `仅缺远端 (${totalLocalOnly})`)
                        : null,
                    ),
                    builtinOnlyProfiles.length > 0
                      ? h('span', { className: 'au-xs au-muted' }, `内置环境：${builtinOnlyProfiles.map((p) => formatProfileShort(p.name)).join('、')}（仅同步配置）`)
                      : null,
                  ),

                  // Sticky-header scrollable plugins table (@wgq/workbench-ui standard)
                  visiblePluginRows.length === 0
                    ? h('div', { className: 'au-empty' }, '当前筛选条件下无第三方插件')
                    : h(
                        'div',
                        { className: 'au-table-wrap au-scroll-table' },
                        h(
                          'table',
                          { className: 'au-table' },
                          h(
                            'thead',
                            null,
                            h(
                              'tr',
                              null,
                              h('th', null, '插件名称'),
                              h('th', null, '运行环境'),
                              h('th', null, '同步来源与版本'),
                              h('th', null, '状态'),
                            ),
                          ),
                          h(
                            'tbody',
                            null,
                            visiblePluginRows.map(({ profileName, pl }) => h(
                              'tr',
                              {
                                key: `${profileName}:${pl.name}`,
                                title: [pl.displayName, pl.name, pl.description, pl.gitUrl || pl.spec || pl.warning].filter(Boolean).join('\n'),
                              },
                              h(
                                'td',
                                null,
                                h('div', { className: 'au-strong' }, pl.displayName || pl.name),
                                h('div', { className: 'au-mono au-xs au-muted' }, pl.name),
                              ),
                              h('td', null, h('span', { className: 'au-chip' }, formatProfileLabel(profileName))),
                              h(
                                'td',
                                null,
                                pl.portable
                                  ? (pl.kind === 'git'
                                    ? h(
                                        'div',
                                        null,
                                        h('div', { className: 'au-mono au-xs' }, shortRepoLabel(pl.gitUrl) || 'Git 仓库'),
                                        h('div', { className: 'au-mono au-xs au-muted' }, [
                                          pl.commit ? `提交 ${pl.commit.slice(0, 7)}` : '',
                                          pl.subdir ? `子目录 ${pl.subdir}` : '',
                                        ].filter(Boolean).join(' · ') || '默认分支'),
                                      )
                                    : h('span', { className: 'au-mono au-xs' }, pl.kind === 'npm' ? `npm v${String(pl.version || pl.spec || '').replace(/^v/i, '')}` : (pl.spec || '-')))
                                  : h('input', {
                                      className: 'au-input au-inline-input au-mono',
                                      placeholder: '可选：补充 Git 仓库地址 (https://github.com/...)',
                                      value: envPushOpts.sourceOverrides?.[pl.name] || '',
                                      onChange: (e) => setEnvPushOpts((o) => ({
                                        ...o,
                                        sourceOverrides: { ...(o.sourceOverrides || {}), [pl.name]: e.target.value },
                                      })),
                                    }),
                              ),
                              h(
                                'td',
                                null,
                                h(
                                  'div',
                                  { className: 'au-row' },
                                  renderSourceBadge(pl),
                                  !pl.enabledInBundles ? h('span', { className: 'au-badge au-badge-subtle' }, '未启用') : null,
                                ),
                              ),
                            )),
                          ),
                        ),
                      ),

                  // Compact 2-column Configs & API Key Refs summary
                  h(
                    'div',
                    { className: 'au-grid-2' },
                    h(
                      'div',
                      { className: 'au-subcard au-stack', style: { gap: '8px' } },
                      h(
                        'div',
                        { className: 'au-row au-between' },
                        h('span', { className: 'au-strong au-xs' }, '将同步的配置文件'),
                        h('span', { className: 'au-badge au-badge-subtle' }, `${totalConfigFiles} 份`),
                      ),
                      h(
                        'div',
                        { className: 'au-chips' },
                        envLocal?.hasSettingsYaml
                          ? h('span', { className: 'au-chip' }, `全局设置 · ${formatBytesZh(envLocal.settingsYamlBytes)}`)
                          : null,
                        sortedProfiles.filter((p) => p.hasCordisPatch).map((p) => h(
                          'span',
                          { key: p.name, className: 'au-chip' },
                          `${formatProfileShort(p.name)}配置 · ${formatBytesZh(p.cordisPatchBytes)}`,
                        )),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'au-subcard au-stack', style: { gap: '8px' } },
                      h(
                        'div',
                        { className: 'au-row au-between' },
                        h('span', { className: 'au-strong au-xs' }, '将同步的 API 密钥引用（已脱敏）'),
                        h('span', { className: 'au-badge au-badge-ok' }, `${localRefs.length} 项`),
                      ),
                      localRefs.length === 0
                        ? h('div', { className: 'au-xs au-muted' }, '未扫描到 API 密钥引用（本机 DSH 登录态已严格排除）')
                        : h(
                            'div',
                            { className: 'au-chips' },
                            localRefs.map((r) => h('span', { key: r.key, className: 'au-chip', title: r.key }, `${r.key} · ${r.masked}`)),
                          ),
                    ),
                  ),
                ))
            : null,

          // Subtab 2: Pull & Restore Diff Preview
          envSubtab === 'restore'
            ? h(
                'div',
                { className: 'au-stack' },
                !restorePlan
                  ? h(
                      'div',
                      { className: 'au-empty au-stack', style: { alignItems: 'center' } },
                      h('div', null, '点击下方按钮从 GitHub 私有仓库拉取并解密环境快照，对比本机差异（不会改动任何本机文件）。'),
                      h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !ghReady, onClick: handlePreviewRestore }, busy ? '拉取中...' : '拉取私库并预览恢复差异'),
                    )
                  : h(
                      'div',
                      { className: 'au-stack' },
                      h(
                        'div',
                        { className: 'au-banner au-banner-ok' },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h('div', { className: 'au-banner-title' }, `云端快照就绪 · 来源主机：${restorePlan.sourceHost || '未知'} (${restorePlan.sourcePlatform || '-'})`),
                          h('div', { className: 'au-sub' }, `快照时间：${formatTime(restorePlan.capturedAt)} · 恢复前会自动备份本机现有配置，支持一键回滚。`),
                        ),
                        h(
                          'div',
                          { className: 'au-actions' },
                          h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', disabled: busy, onClick: handleExecuteRestore }, busy ? '恢复中...' : '自动备份并一键恢复'),
                          h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: handlePreviewRestore }, '重新拉取'),
                        ),
                      ),

                      h(
                        'div',
                        { className: 'au-grid-3' },
                        h('div', { className: 'au-subcard au-row au-between' }, h('span', { className: 'au-xs' }, '恢复已勾选插件'), h(Switch, { checked: restoreOpts.restorePlugins, onChange: (v) => setRestoreOpts((o) => ({ ...o, restorePlugins: v })), label: '恢复已勾选插件' })),
                        h('div', { className: 'au-subcard au-row au-between' }, h('span', { className: 'au-xs' }, '恢复各环境补丁配置'), h(Switch, { checked: restoreOpts.restoreConfigs, onChange: (v) => setRestoreOpts((o) => ({ ...o, restoreConfigs: v })), label: '恢复环境补丁' })),
                        h('div', { className: 'au-subcard au-row au-between' }, h('span', { className: 'au-xs' }, `全局设置 (${formatConfigStatusZh(restorePlan.settingsYaml?.status)})`), h(Switch, { checked: restoreOpts.restoreSettingsYaml, onChange: (v) => setRestoreOpts((o) => ({ ...o, restoreSettingsYaml: v })), label: '恢复全局设置' })),
                        h('div', { className: 'au-subcard au-row au-between' }, h('span', { className: 'au-xs' }, '恢复已勾选 API 密钥'), h(Switch, { checked: restoreOpts.restoreCredentialRefs, onChange: (v) => setRestoreOpts((o) => ({ ...o, restoreCredentialRefs: v })), label: '恢复 API 密钥' })),
                        h('div', { className: 'au-subcard au-row au-between' }, h('span', { className: 'au-xs' }, '锁定源机 Git 提交版本'), h(Switch, { checked: restoreOpts.pinCommits, onChange: (v) => setRestoreOpts((o) => ({ ...o, pinCommits: v })), label: '锁定源机 Git 提交' })),
                      ),

                      restorePluginRows.length > 0
                        ? h(
                            'div',
                            { className: 'au-table-wrap au-scroll-table' },
                            h(
                              'table',
                              { className: 'au-table' },
                              h(
                                'thead',
                                null,
                                h(
                                  'tr',
                                  null,
                                  h('th', { className: 'au-table-check' }, '选'),
                                  h('th', null, '插件名称'),
                                  h('th', null, '运行环境'),
                                  h('th', null, '仓库与版本'),
                                  h('th', null, '差异状态'),
                                ),
                              ),
                              h(
                                'tbody',
                                null,
                                restorePluginRows.map(({ profileName, pl }) => {
                                  const composite = `${profileName}:${pl.name}`;
                                  const checked = restoreOpts.selectedPlugins.includes(composite);
                                  return h(
                                    'tr',
                                    { key: composite },
                                    h(
                                      'td',
                                      { className: 'au-table-check' },
                                      h('input', {
                                        type: 'checkbox',
                                        disabled: !pl.portable || !restoreOpts.restorePlugins,
                                        checked,
                                        onChange: () => toggleRestorePlugin(composite),
                                      }),
                                    ),
                                    h(
                                      'td',
                                      null,
                                      h('div', { className: 'au-strong' }, pl.displayName || pl.name),
                                      h('div', { className: 'au-mono au-xs au-muted' }, pl.name),
                                    ),
                                    h('td', null, h('span', { className: 'au-chip' }, formatProfileLabel(profileName))),
                                    h('td', { className: 'au-mono au-xs au-muted au-break' }, pl.gitUrl ? `${shortRepoLabel(pl.gitUrl)}${pl.subdir ? ` (${pl.subdir})` : ''}${pl.commit ? ` @ ${pl.commit.slice(0, 7)}` : ''}` : (pl.spec || pl.warning || '-')),
                                    h(
                                      'td',
                                      null,
                                      h(
                                        'div',
                                        { className: 'au-row' },
                                        renderDiffBadge(pl.status),
                                        pl.isSelf ? h('span', { className: 'au-badge au-badge-subtle' }, '当前插件') : null,
                                      ),
                                    ),
                                  );
                                }),
                              ),
                            ),
                          )
                        : null,

                      (restorePlan.credentialRefs || []).length > 0
                        ? h(
                            'div',
                            { className: 'au-table-wrap' },
                            h(
                              'table',
                              { className: 'au-table' },
                              h(
                                'thead',
                                null,
                                h(
                                  'tr',
                                  null,
                                  h('th', { className: 'au-table-check' }, '选'),
                                  h('th', null, 'API 密钥引用名'),
                                  h('th', null, '脱敏预览'),
                                  h('th', null, '差异状态'),
                                ),
                              ),
                              h(
                                'tbody',
                                null,
                                restorePlan.credentialRefs.map((ref) => h(
                                  'tr',
                                  { key: ref.key },
                                  h(
                                    'td',
                                    { className: 'au-table-check' },
                                    h('input', {
                                      type: 'checkbox',
                                      disabled: !restoreOpts.restoreCredentialRefs,
                                      checked: restoreOpts.selectedRefKeys.includes(ref.key),
                                      onChange: () => toggleRestoreRef(ref.key),
                                    }),
                                  ),
                                  h('td', { className: 'au-mono' }, ref.key),
                                  h('td', null, h('span', { className: 'au-chip' }, ref.masked)),
                                  h('td', null, renderDiffBadge(ref.status)),
                                )),
                              ),
                            ),
                          )
                        : null,
                    ),

                restoreLog
                  ? h(TerminalBox, {
                      title: `恢复执行日志 · 备份 ID: ${restoreLog.backupId}`,
                      tall: true,
                      content: [
                        ...(restoreLog.steps || []).map((s) => `[${String(s.status || '').toUpperCase()}] (${s.profile}/${s.kind}) ${s.target} — ${s.message}`),
                        restoreLog.restartRecommended ? '\n提示：已变更插件或配置，建议重启 DSH Web 使新插件与补丁完全生效。' : '',
                      ].filter(Boolean).join('\n'),
                      actions: h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setRestoreLog(null) }, '收起'),
                    })
                  : null,
              )
            : null,

          // Subtab 3: Backups & Rollback
          envSubtab === 'backups'
            ? (envBackups.length === 0
              ? h('div', { className: 'au-empty' }, '暂无恢复前备份记录。每次执行一键恢复前，系统都会自动备份本机配置以便随时回滚。')
              : h(
                  'div',
                  { className: 'au-table-wrap au-scroll-table' },
                  h(
                    'table',
                    { className: 'au-table' },
                    h(
                      'thead',
                      null,
                      h(
                        'tr',
                        null,
                        h('th', null, '备份 ID'),
                        h('th', null, '创建时间'),
                        h('th', null, '包含文件'),
                        h('th', null, '操作'),
                      ),
                    ),
                    h(
                      'tbody',
                      null,
                      envBackups.slice(0, 12).map((bk) => h(
                        'tr',
                        { key: bk.id },
                        h('td', { className: 'au-mono au-xs' }, bk.id),
                        h('td', { className: 'au-mono au-xs au-muted' }, formatTime(bk.createdAt)),
                        h('td', { className: 'au-xs au-muted au-break' }, `${bk.fileCount} 份：${(bk.files || []).join(', ')}`),
                        h('td', null, h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => handleRollbackBackup(bk.id) }, '回滚到此快照')),
                      )),
                    ),
                  ),
                ))
            : null,

          // Subtab 4: New Machine 3-Step Bootstrap Guide
          envSubtab === 'guide'
            ? h(
                'div',
                { className: 'au-stack' },
                h(
                  'div',
                  { className: 'au-step-list' },
                  h(
                    'div',
                    { className: 'au-step-card' },
                    h('div', { className: 'au-row' }, h('span', { className: 'au-step-num' }, '1'), h('span', { className: 'au-strong' }, '安装 DSH 与凭据中心')),
                    h('div', { className: 'au-xs au-muted' }, '在新电脑安装好 DSH 后，复制下方一行命令安装 @wgq/dsh-auth。'),
                  ),
                  h(
                    'div',
                    { className: 'au-step-card' },
                    h('div', { className: 'au-row' }, h('span', { className: 'au-step-num' }, '2'), h('span', { className: 'au-strong' }, '绑定同一个私有仓库')),
                    h('div', { className: 'au-xs au-muted' }, '无需额外登录，直接填写同一个 GitHub 私有仓库、PAT Token 与强加密口令。'),
                  ),
                  h(
                    'div',
                    { className: 'au-step-card' },
                    h('div', { className: 'au-row' }, h('span', { className: 'au-step-num' }, '3'), h('span', { className: 'au-strong' }, '预览差异并一键恢复')),
                    h('div', { className: 'au-xs au-muted' }, '切换到「云端拉取恢复」，确认勾选模块后一键装回全部插件、配置与 API 密钥。'),
                  ),
                ),
                h(TerminalBox, {
                  title: '新电脑引导安装命令',
                  content: envBootstrapCmd,
                  actions: h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => copyText(envBootstrapCmd, '引导安装命令') }, '复制命令'),
                }),
              )
            : null,
        );
      };

      const renderSecurityTab = () => h(
        'div',
        { className: 'au-stack' },
        h(
          'div',
          { className: 'au-grid-2' },
          h(
            'form',
            { className: 'au-card au-stack', onSubmit: savePolicy },
            h('h3', { className: 'au-card-title' }, '跨插件注入安全策略'),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '空闲自动暂停注入（分钟，0 = 持续保持不自动暂停）'),
              h('input', {
                type: 'number',
                min: 0,
                max: 1440,
                className: 'au-input au-mono',
                value: policyDraft.autoLockMinutes,
                onChange: (e) => setPolicyDraft((p) => ({ ...p, autoLockMinutes: Math.max(0, Number(e.target.value) || 0) })),
              }),
            ),
            h(
              'div',
              { className: 'au-subcard au-row au-between' },
              h('span', { className: 'au-xs' }, '活跃调用自动续期（定时暂停开启时生效）'),
              h(Switch, {
                checked: policyDraft.lockOnIdle,
                onChange: (v) => setPolicyDraft((p) => ({ ...p, lockOnIdle: v })),
                label: '活跃调用自动续期',
              }),
            ),
            h(
              'div',
              { className: 'au-subcard au-row au-between' },
              h('span', { className: 'au-xs' }, '允许 Agent 直接请求注入机密（高风险，默认关闭）'),
              h(Switch, {
                checked: policyDraft.allowAgentResolve,
                onChange: (v) => setPolicyDraft((p) => ({ ...p, allowAgentResolve: v })),
                label: '允许 Agent 直接解析机密',
              }),
            ),
            h('div', { className: 'au-actions' }, h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, '保存策略')),
          ),
          h(
            'form',
            { className: 'au-card au-stack', onSubmit: handleRotatePassphrase },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, '轮换仓库强加密口令'),
              h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGeneratePassphrase('rotate') }, '随机生成'),
            ),
            h('div', { className: 'au-xs au-muted' }, '更换新口令后将使用全新的 32 字节盐值、scrypt (N=65536) 与 AES-256-GCM 重新加密凭据库，并自动推送更新到 GitHub 私有仓库。'),
            h(
              'div',
              { className: 'au-field' },
              h(
                'div',
                { className: 'au-label-row' },
                h('label', { className: 'au-label' }, '新强加密口令（至少 8 位）'),
                rotateForm.newPassphrase
                  ? h(
                      'div',
                      { className: 'au-actions' },
                      h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setRotateForm((p) => ({ ...p, show: !p.show })) }, rotateForm.show ? '隐藏' : '显示'),
                      h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => copyText(rotateForm.newPassphrase, '新加密口令') }, '复制'),
                    )
                  : null,
              ),
              h('input', {
                type: rotateForm.show ? 'text' : 'password',
                className: 'au-input',
                autoComplete: 'new-password',
                value: rotateForm.newPassphrase,
                onChange: (e) => setRotateForm((p) => ({ ...p, newPassphrase: e.target.value })),
              }),
            ),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '确认新加密口令'),
              h('input', {
                type: rotateForm.show ? 'text' : 'password',
                className: 'au-input',
                autoComplete: 'new-password',
                value: rotateForm.confirmPassphrase,
                onChange: (e) => setRotateForm((p) => ({ ...p, confirmPassphrase: e.target.value })),
              }),
            ),
            h('div', { className: 'au-actions' }, h('button', { type: 'submit', className: 'au-btn', disabled: busy }, '轮换口令并重加密同步')),
          ),
        ),

        legacyVault?.available
          ? h(
              'form',
              { className: 'au-card au-stack', onSubmit: handleImportLegacyVault },
              h('h3', { className: 'au-card-title' }, '迁移旧版主密码凭据库'),
              h('div', { className: 'au-xs au-muted' }, `检测到本机存在旧版主密码加密文件（v${legacyVault.version || 1}，更新于 ${formatTime(legacyVault.updatedAt)}）。输入旧主密码即可一次性解密并合并导入当前 GitHub 私库中。`),
              h(
                'div',
                { className: 'au-input-row' },
                h('input', {
                  type: 'password',
                  className: 'au-input',
                  placeholder: '输入旧版主密码以导入全部 SSH 与账号条目',
                  value: legacyPw,
                  onChange: (e) => setLegacyPw(e.target.value),
                }),
                h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, '导入旧版凭据'),
              ),
            )
          : null,

        h(
          'div',
          { className: 'au-card au-stack' },
          h(
            'div',
            { className: 'au-card-head' },
            h('h3', { className: 'au-card-title' }, '跨插件注入与 GitHub 同步审计日志'),
            h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: handleClearAudit }, '清空日志'),
          ),
          audit.length === 0
            ? h('div', { className: 'au-empty' }, '暂无审计日志')
            : h(
                'div',
                { className: 'au-table-wrap au-scroll-table' },
                h(
                  'table',
                  { className: 'au-table' },
                  h(
                    'thead',
                    null,
                    h(
                      'tr',
                      null,
                      h('th', null, '时间'),
                      h('th', null, '动作'),
                      h('th', null, '调用方'),
                      h('th', null, '用途 / 仓库'),
                      h('th', null, '目标条目'),
                      h('th', null, '结果'),
                    ),
                  ),
                  h(
                    'tbody',
                    null,
                    audit.map((row, idx) => h(
                      'tr',
                      { key: `${row.ts}-${idx}` },
                      h('td', { className: 'au-mono au-xs' }, formatTime(row.ts)),
                      h('td', { className: 'au-mono au-xs' }, row.action),
                      h('td', null, row.consumer),
                      h('td', null, row.purpose || '-'),
                      h('td', null, row.profileName || row.profileId || '-'),
                      h(
                        'td',
                        null,
                        row.ok
                          ? h('span', { className: 'au-badge au-badge-ok' }, '允许')
                          : h('span', { className: 'au-badge au-badge-err' }, row.errorCode || '拒绝'),
                      ),
                    )),
                  ),
                ),
              ),
        ),
      );

      return h(
        'div',
        { className: 'au-scroll-host' },
        h(
          'div',
          { className: 'au-main' },
          // Single-row clean topbar (@wgq/workbench-ui standard)
          h(
            'div',
            { className: 'au-topbar' },
            h(
              'div',
              { className: 'au-brand-box' },
              h('div', { className: 'au-logo' }, h(ShieldSvg, { size: 18 })),
              h(
                'div',
                null,
                h('h1', { className: 'au-title' }, '凭据与鉴权中心'),
                h('p', { className: 'au-sub' }, 'GitHub 私库强加密同步 · 跨插件安全注入与 DSH 环境一键恢复'),
              ),
            ),
            h(
              'div',
              { className: 'au-actions' },
              status?.unlocked
                ? h('span', { className: 'au-badge au-badge-ok' }, h('span', { className: 'au-dot-sm is-ok' }), githubSync?.ready ? '私库已连接' : '待配置私库')
                : h('span', { className: 'au-badge au-badge-warn' }, h('span', { className: 'au-dot-sm is-warn' }), '注入已暂停'),
              status?.unlocked && githubSync?.ready
                ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGitHubSync('sync') }, '同步 GitHub')
                : null,
              h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => loadOverview() }, '刷新'),
              status?.unlocked
                ? h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: handleLock }, '暂停注入')
                : null,
            ),
          ),

          loading
            ? h('div', { className: 'au-empty' }, '正在加载凭据中心与 GitHub 同步状态...')
            : (!status?.unlocked
              ? renderPausedCard()
              : h(
                  'div',
                  { className: 'au-root' },
                  !githubSync?.ready
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-warn' },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h('div', { className: 'au-banner-title' }, '配置 GitHub 私有仓库、Token 与加密口令即可启用云端强加密同步'),
                          h('div', { className: 'au-sub' }, '无需额外登录，SSH 服务器、通用账号与 DSH 环境快照均自动强加密存入私库。'),
                        ),
                        tab !== 'github'
                          ? h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', onClick: () => setTab('github') }, '前往配置')
                          : null,
                      )
                    : null,

                  // 4-Card Operational Overview Hero Strip (@wgq/workbench-ui standard)
                  h(
                    'div',
                    { className: 'au-hero-grid' },
                    h(
                      'div',
                      { className: 'au-hero-card au-hero-clickable', onClick: () => setTab('github'), title: githubSync?.repoUrl || '' },
                      h(
                        'div',
                        { className: 'au-hero-top' },
                        h('span', { className: 'au-hero-label' }, 'GitHub 私库存储'),
                        h('span', { className: `au-dot ${githubSync?.ready ? 'is-ok is-pulse' : 'is-warn'}` }),
                      ),
                      h('div', { className: 'au-hero-val au-mono' }, githubSync?.ready ? githubSync.repo : '待配置'),
                      h('div', { className: 'au-hero-sub' }, githubSync?.ready ? `${githubSync.owner} · rev ${githubSync.remoteRevision}` : '填写私库、Token 与口令即可启用'),
                    ),
                    h(
                      'div',
                      { className: 'au-hero-card au-hero-clickable', onClick: () => setTab('security') },
                      h(
                        'div',
                        { className: 'au-hero-top' },
                        h('span', { className: 'au-hero-label' }, '跨插件注入服务'),
                        h('span', { className: 'au-dot is-ok is-pulse' }),
                      ),
                      h('div', { className: 'au-hero-val' }, '运行中'),
                      h('div', { className: 'au-hero-sub' }, `${formatRemaining(status.expiresAt, nowMs)} · wgqAuth v1`),
                    ),
                    h(
                      'div',
                      { className: 'au-hero-card au-hero-clickable', onClick: () => setTab('ssh') },
                      h(
                        'div',
                        { className: 'au-hero-top' },
                        h('span', { className: 'au-hero-label' }, 'SSH 云服务器'),
                        h('span', { className: `au-badge ${testedOkCount > 0 ? 'au-badge-ok' : 'au-badge-subtle'}` }, `连通 ${testedOkCount}/${sshHosts.length}`),
                      ),
                      h('div', { className: 'au-hero-val au-mono' }, `${sshHosts.length} 台`),
                      h('div', { className: 'au-hero-sub' }, `已备份 ${sshKeys.length} 把私钥 · 点击管理与恢复`),
                    ),
                    h(
                      'div',
                      { className: 'au-hero-card au-hero-clickable', onClick: () => setTab('accounts') },
                      h(
                        'div',
                        { className: 'au-hero-top' },
                        h('span', { className: 'au-hero-label' }, '通用账号条目'),
                        h('span', { className: `au-badge ${status.policy?.allowAgentResolve ? 'au-badge-warn' : 'au-badge-subtle'}` }, status.policy?.allowAgentResolve ? 'Agent 放行' : 'Agent 拦截'),
                      ),
                      h('div', { className: 'au-hero-val au-mono' }, `${accounts.length} 个`),
                      h('div', { className: 'au-hero-sub' }, '多服务按登录字段自动匹配'),
                    ),
                  ),

                  // Segmented Pill Navigation (@wgq/workbench-ui standard)
                  h(
                    'div',
                    { className: 'au-topbar' },
                    h(
                      'div',
                      { className: 'au-seg-tabs', role: 'tablist' },
                      h('button', { type: 'button', role: 'tab', className: `au-seg-tab${tab === 'ssh' ? ' is-active' : ''}`, onClick: () => setTab('ssh') }, 'SSH 服务器', h('span', { className: 'au-pill' }, String(sshHosts.length))),
                      h('button', { type: 'button', role: 'tab', className: `au-seg-tab${tab === 'accounts' ? ' is-active' : ''}`, onClick: () => setTab('accounts') }, '通用账号', h('span', { className: 'au-pill' }, String(accounts.length))),
                      h('button', { type: 'button', role: 'tab', className: `au-seg-tab${tab === 'github' ? ' is-active' : ''}`, onClick: () => setTab('github') }, githubSync?.ready ? 'GitHub 私库同步 ✓' : 'GitHub 私库同步'),
                      h('button', { type: 'button', role: 'tab', className: `au-seg-tab${tab === 'env' ? ' is-active' : ''}`, onClick: () => setTab('env') }, '环境一键恢复'),
                      h('button', { type: 'button', role: 'tab', className: `au-seg-tab${tab === 'security' ? ' is-active' : ''}`, onClick: () => setTab('security') }, '安全与审计'),
                    ),
                  ),

                  tab === 'ssh' ? renderSshTab() : null,
                  tab === 'accounts' ? renderAccountsTab() : null,
                  tab === 'github' ? renderGitHubTab() : null,
                  tab === 'env' ? renderEnvTab() : null,
                  tab === 'security' ? renderSecurityTab() : null,
                )),
        ),

        // SSH Add/Edit Modal
        sshModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setSshModal(null); } },
              h(
                'form',
                { className: 'au-modal is-wide', onSubmit: saveSshHost },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, sshModal.id ? '编辑 SSH 服务器' : '新增 SSH 服务器'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setSshModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h(
                    'div',
                    { className: 'au-grid-2' },
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '显示名称'),
                      h('input', { className: 'au-input', placeholder: '如：阿里云-华东生产', value: sshModal.name, onChange: (e) => setSshModal((m) => ({ ...m, name: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '终端短别名 (Host Alias，可选)'),
                      h('input', { className: 'au-input au-mono', placeholder: '如：aliyun-jump（同步后可直接 ssh aliyun-jump）', value: sshModal.alias, onChange: (e) => setSshModal((m) => ({ ...m, alias: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '服务器 IP / 域名 *'),
                      h('input', { className: 'au-input au-mono', required: true, placeholder: '1.2.3.4 或 example.com', value: sshModal.host, onChange: (e) => setSshModal((m) => ({ ...m, host: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, 'SSH 端口'),
                      h('input', { className: 'au-input au-mono', type: 'number', min: 1, max: 65535, value: sshModal.port, onChange: (e) => setSshModal((m) => ({ ...m, port: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, 'SSH 用户名'),
                      h('input', { className: 'au-input au-mono', placeholder: 'root', value: sshModal.user, onChange: (e) => setSshModal((m) => ({ ...m, user: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '跳板机 (ProxyJump，可选)'),
                      h('input', { className: 'au-input au-mono', placeholder: '如：aliyun-jump 或 root@bastion:22', value: sshModal.proxyJump, onChange: (e) => setSshModal((m) => ({ ...m, proxyJump: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '主机指纹别名 (HostKeyAlias，可选)'),
                      h('input', { className: 'au-input au-mono', placeholder: '隧道转发端口防冲突，如 et-redmibook', value: sshModal.hostKeyAlias, onChange: (e) => setSshModal((m) => ({ ...m, hostKeyAlias: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '关联私钥库（推荐，复用已加密私钥）'),
                      h(
                        'select',
                        {
                          className: 'au-select',
                          value: sshModal.sshKeyId,
                          onChange: (e) => setSshModal((m) => ({ ...m, sshKeyId: e.target.value })),
                        },
                        h('option', { value: '' }, '-- 不关联私钥库（使用下方路径或内联私钥） --'),
                        sshKeys.map((k) => h('option', { key: k.id, value: k.id }, `${k.name} (~/.ssh/${k.filename}${k.keyType ? ` · ${k.keyType}` : ''})`)),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, sshModal.hasPassword ? 'SSH 密码（已保存，留空不变）' : 'SSH 密码（可选）'),
                        sshModal.hasPassword
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.clearPassword, onChange: (e) => setSshModal((m) => ({ ...m, clearPassword: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', placeholder: sshModal.hasPassword ? '留空保持已保存密码' : '输入密码', value: sshModal.password, onChange: (e) => setSshModal((m) => ({ ...m, password: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '本地私钥路径（可选）'),
                      h('input', { className: 'au-input au-mono', placeholder: '~/.ssh/id_ed25519', value: sshModal.keyPath, onChange: (e) => setSshModal((m) => ({ ...m, keyPath: e.target.value })) }),
                      sshModal.keyPath
                        ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(sshModal.captureKeyFromPath), onChange: (e) => setSshModal((m) => ({ ...m, captureKeyFromPath: e.target.checked })) }), '保存时从本机路径读入私钥内容强加密云同步')
                        : null,
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, sshModal.hasInlinePrivateKey ? '托管内联私钥 PEM（已加密保存，留空不变）' : '托管内联私钥 PEM（可选，若上方已关联私钥库则无需填写）'),
                        sshModal.hasInlinePrivateKey
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.clearPrivateKey, onChange: (e) => setSshModal((m) => ({ ...m, clearPrivateKey: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('textarea', { className: 'au-textarea au-mono', rows: 4, placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', value: sshModal.privateKey, onChange: (e) => setSshModal((m) => ({ ...m, privateKey: e.target.value })) }),
                    ),
                    sshModal.knownHostFingerprint
                      ? h(
                          'div',
                          { className: 'au-field au-field-full' },
                          h(
                            'div',
                            { className: 'au-label-row' },
                            h('label', { className: 'au-label' }, '已固定主机指纹 (SHA256)'),
                            h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(sshModal.clearKnownHostFingerprint), onChange: (e) => setSshModal((m) => ({ ...m, clearKnownHostFingerprint: e.target.checked })) }), '清除固定指纹'),
                          ),
                          h('div', { className: 'au-subcard au-mono au-xs au-break' }, sshModal.knownHostFingerprint),
                        )
                      : null,
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, sshModal.hasPassphrase ? '私钥口令（已保存）' : '私钥口令（可选）'),
                        sshModal.hasPassphrase
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.clearPassphrase, onChange: (e) => setSshModal((m) => ({ ...m, clearPassphrase: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', value: sshModal.passphrase, onChange: (e) => setSshModal((m) => ({ ...m, passphrase: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, sshModal.hasSudoPassword ? 'Sudo 密码（已保存）' : 'Sudo 密码（可选）'),
                        sshModal.hasSudoPassword
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.clearSudoPassword, onChange: (e) => setSshModal((m) => ({ ...m, clearSudoPassword: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', value: sshModal.sudoPassword, onChange: (e) => setSshModal((m) => ({ ...m, sudoPassword: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '标签（逗号分隔）'),
                      h('input', { className: 'au-input', placeholder: 'prod, aliyun, cn-hz', value: sshModal.tags, onChange: (e) => setSshModal((m) => ({ ...m, tags: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '允许消费插件白名单（留空表示全部开放）'),
                      h('input', { className: 'au-input au-mono', placeholder: '@wgq/dsh-rustdesk, dsh-frpdeck', value: sshModal.allowedConsumers, onChange: (e) => setSshModal((m) => ({ ...m, allowedConsumers: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '备注'),
                      h('input', { className: 'au-input', placeholder: '用途说明...', value: sshModal.note, onChange: (e) => setSshModal((m) => ({ ...m, note: e.target.value })) }),
                    ),
                  ),
                  h(
                    'div',
                    { className: 'au-row' },
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.useAgent, onChange: (e) => setSshModal((m) => ({ ...m, useAgent: e.target.checked })) }), '允许本机 SSH Agent'),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.isDefault, onChange: (e) => setSshModal((m) => ({ ...m, isDefault: e.target.checked })) }), '设为默认 SSH 服务器'),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.insecureIgnoreHostKey, onChange: (e) => setSshModal((m) => ({ ...m, insecureIgnoreHostKey: e.target.checked })) }), '忽略主机指纹变更检查'),
                  ),
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', disabled: busy || !sshModal.host, onClick: probeDraftSsh }, '先测连通性'),
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setSshModal(null) }, '取消'),
                    h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, busy ? '保存中...' : '保存'),
                  ),
                ),
              ),
            )
          : null,

        // Import ~/.ssh/config Modal
        importModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setImportModal(null); } },
              h(
                'div',
                { className: 'au-modal' },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, '从本地 ~/.ssh/config 导入主机'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setImportModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h('div', { className: 'au-mono au-xs au-muted' }, importModal.configPath),
                  !importModal.exists || importModal.candidates.length === 0
                    ? h('div', { className: 'au-empty' }, '未在本地 SSH 配置文件中发现具体主机别名。')
                    : h(
                        'div',
                        { className: 'au-stack' },
                        importModal.candidates.map((c, idx) => {
                          const isDup = Boolean(c.alreadyImported || c.duplicateInConfig);
                          const dupLabel = c.alreadyImported
                            ? (c.existingName && c.existingName !== c.name ? `已导入 · ${c.existingName}` : '已导入')
                            : (c.duplicateOfName ? `配置重复 · 同 ${c.duplicateOfName}` : '配置重复');
                          return h(
                            'label',
                            { key: `${c.name}-${idx}`, className: 'au-item' },
                            h(
                              'span',
                              { className: 'au-check-row' },
                              h('input', {
                                type: 'checkbox',
                                disabled: isDup,
                                checked: Boolean(c.selected && !isDup),
                                onChange: (e) => setImportModal((m) => ({
                                  ...m,
                                  candidates: m.candidates.map((x, i) => (i === idx ? { ...x, selected: e.target.checked } : x)),
                                })),
                              }),
                              h('strong', null, c.name),
                              h('span', { className: 'au-mono au-xs au-muted' }, `${c.user}@${c.host}:${c.port}${c.proxyJump ? ` via ${c.proxyJump}` : ''}`),
                              c.alreadyImported
                                ? h('span', { className: 'au-badge au-badge-ok' }, dupLabel)
                                : (c.duplicateInConfig
                                  ? h('span', { className: 'au-badge au-badge-warn' }, dupLabel)
                                  : h('span', { className: 'au-badge au-badge-info' }, '可导入')),
                            ),
                            c.keyPath
                              ? h('span', { className: c.keyExists ? 'au-badge au-badge-purple' : 'au-chip' }, c.keyExists ? `${c.keyFilename || c.keyPath} (可加密备份)` : c.keyPath)
                              : null,
                          );
                        }),
                      ),
                  importModal.candidates.some((c) => !c.alreadyImported && !c.duplicateInConfig && c.keyExists)
                    ? h(
                        'div',
                        { className: 'au-subcard au-stack' },
                        h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(importModal.importKeyContent), onChange: (e) => setImportModal((m) => ({ ...m, importKeyContent: e.target.checked })) }), '同时把引用的本机私钥内容加密入库（换电脑后依然可用）'),
                        importModal.importKeyContent
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(importModal.backupKeysToKeyring), onChange: (e) => setImportModal((m) => ({ ...m, backupKeysToKeyring: e.target.checked })) }), '并同步写入「SSH 私钥备份」清单以便一键恢复到 ~/.ssh/')
                          : null,
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setImportModal(null) }, '取消'),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'au-btn au-btn-primary',
                        disabled: busy || !importModal.candidates.some((c) => c.selected && !c.alreadyImported && !c.duplicateInConfig),
                        onClick: confirmImportSshConfig,
                      },
                      importModal.candidates.some((c) => !c.alreadyImported && !c.duplicateInConfig)
                        ? `确认导入选中项 (${importModal.candidates.filter((c) => c.selected && !c.alreadyImported && !c.duplicateInConfig).length})`
                        : '全部已导入',
                    ),
                  ),
                ),
              ),
            )
          : null,

        // Discover Local ~/.ssh Keys Modal
        discoverKeysModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setDiscoverKeysModal(null); } },
              h(
                'div',
                { className: 'au-modal is-wide' },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, '扫描本机 ~/.ssh/ 私钥并加密备份'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setDiscoverKeysModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h('div', { className: 'au-mono au-xs au-muted' }, discoverKeysModal.sshDir),
                  !discoverKeysModal.exists || discoverKeysModal.keys.length === 0
                    ? h('div', { className: 'au-empty' }, '未在本机 ~/.ssh/ 目录中发现有效私钥文件。')
                    : h(
                        'div',
                        { className: 'au-stack' },
                        discoverKeysModal.keys.map((k, idx) => h(
                          'div',
                          { key: k.filename, className: 'au-item' },
                          h(
                            'div',
                            { className: 'au-item-main' },
                            h(
                              'label',
                              { className: 'au-check-row' },
                              h('input', {
                                type: 'checkbox',
                                checked: Boolean(k.selected),
                                onChange: (e) => setDiscoverKeysModal((m) => ({
                                  ...m,
                                  keys: m.keys.map((x, i) => (i === idx ? { ...x, selected: e.target.checked } : x)),
                                })),
                              }),
                              h('strong', { className: 'au-mono' }, k.filename),
                              k.keyType ? h('span', { className: 'au-badge au-badge-info' }, k.bits ? `${k.keyType} ${k.bits}` : k.keyType) : null,
                              k.alreadyBackedUp ? h('span', { className: 'au-badge au-badge-ok' }, '已备份') : h('span', { className: 'au-badge au-badge-warn' }, '未备份'),
                              k.encrypted ? h('span', { className: 'au-badge au-badge-purple' }, '带口令') : null,
                            ),
                            h('div', { className: 'au-mono au-xs au-muted au-break' }, `${k.fingerprint}${k.mode ? ` · 权限 ${k.mode}` : ''}${k.hasPublicKey ? ' · 含 .pub' : ''}`),
                            k.selected && k.encrypted
                              ? h('input', {
                                  type: 'password',
                                  className: 'au-input',
                                  placeholder: '可选：顺带加密保存此私钥口令',
                                  value: k.passphrase || '',
                                  onChange: (e) => setDiscoverKeysModal((m) => ({
                                    ...m,
                                    keys: m.keys.map((x, i) => (i === idx ? { ...x, passphrase: e.target.value } : x)),
                                  })),
                                })
                              : null,
                          ),
                        )),
                      ),
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setDiscoverKeysModal(null) }, '取消'),
                    h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !discoverKeysModal.keys.some((k) => k.selected), onClick: confirmImportLocalKeys }, busy ? '加密备份中...' : '强加密备份选中私钥'),
                  ),
                ),
              ),
            )
          : null,

        // Manual Add/Edit SSH Key Modal
        sshKeyModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setSshKeyModal(null); } },
              h(
                'form',
                { className: 'au-modal is-wide', onSubmit: saveSshKey },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, sshKeyModal.id ? '编辑 SSH 私钥备份' : '手动录入 SSH 私钥备份'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setSshKeyModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h(
                    'div',
                    { className: 'au-grid-2' },
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '显示名称'),
                      h('input', { className: 'au-input', placeholder: '如：主力机通用 Ed25519 私钥', value: sshKeyModal.name, onChange: (e) => setSshKeyModal((m) => ({ ...m, name: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '恢复文件名（位于 ~/.ssh/ 下）*'),
                      h('input', { className: 'au-input au-mono', required: true, placeholder: 'id_ed25519', value: sshKeyModal.filename, onChange: (e) => setSshKeyModal((m) => ({ ...m, filename: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, sshKeyModal.hasPrivateKey ? '私钥 PEM 内容（已加密保存，留空保持不变）' : '私钥 PEM 内容 *'),
                      h('textarea', { className: 'au-textarea au-mono', rows: 5, required: !sshKeyModal.hasPrivateKey, placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', value: sshKeyModal.privateKey, onChange: (e) => setSshKeyModal((m) => ({ ...m, privateKey: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '配套 .pub 公钥（可选，未加密私钥会自动派生）'),
                      h('input', { className: 'au-input au-mono', placeholder: 'ssh-ed25519 AAAA...', value: sshKeyModal.publicKey, onChange: (e) => setSshKeyModal((m) => ({ ...m, publicKey: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, sshKeyModal.hasPassphrase ? '私钥口令（已保存）' : '私钥口令（可选）'),
                        sshKeyModal.hasPassphrase
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshKeyModal.clearPassphrase, onChange: (e) => setSshKeyModal((m) => ({ ...m, clearPassphrase: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', value: sshKeyModal.passphrase, onChange: (e) => setSshKeyModal((m) => ({ ...m, passphrase: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '标签（逗号分隔）'),
                      h('input', { className: 'au-input', placeholder: 'personal, aliyun, backup', value: sshKeyModal.tags, onChange: (e) => setSshKeyModal((m) => ({ ...m, tags: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '备注'),
                      h('input', { className: 'au-input', placeholder: '用途说明...', value: sshKeyModal.note, onChange: (e) => setSshKeyModal((m) => ({ ...m, note: e.target.value })) }),
                    ),
                  ),
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setSshKeyModal(null) }, '取消'),
                    h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, busy ? '保存中...' : '加密保存并同步'),
                  ),
                ),
              ),
            )
          : null,

        // Restore SSH Key to ~/.ssh Modal
        restoreKeyModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setRestoreKeyModal(null); } },
              h(
                'div',
                { className: 'au-modal' },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, `恢复私钥到本机 ~/.ssh/ · ${restoreKeyModal.title}`),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setRestoreKeyModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h('div', { className: 'au-subcard au-xs au-muted' }, '仅允许写入本机 ~/.ssh/ 目录并强制设置 0600 权限；若目标文件名已存在且内容不同，默认拒绝覆盖。'),
                  h(
                    'div',
                    { className: 'au-field' },
                    h('label', { className: 'au-label' }, '目标文件名（位于 ~/.ssh/ 下）*'),
                    h('input', { className: 'au-input au-mono', value: restoreKeyModal.filename, onChange: (e) => setRestoreKeyModal((m) => ({ ...m, filename: e.target.value, conflictMsg: '' })) }),
                  ),
                  h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(restoreKeyModal.writePublicKey), onChange: (e) => setRestoreKeyModal((m) => ({ ...m, writePublicKey: e.target.checked })) }), '同时写入配套 .pub 公钥（0644）'),
                  restoreKeyModal.conflictMsg
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-warn' },
                        h('div', { className: 'au-banner-text' }, h('div', { className: 'au-banner-title' }, '检测到同名不同私钥'), h('div', { className: 'au-sub' }, restoreKeyModal.conflictMsg)),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setRestoreKeyModal(null) }, '取消'),
                    restoreKeyModal.conflictMsg
                      ? h('button', { type: 'button', className: 'au-btn au-btn-danger', disabled: busy || !restoreKeyModal.filename.trim(), onClick: () => confirmRestoreKey('backup-overwrite') }, busy ? '恢复中...' : '备份旧文件并覆盖写入')
                      : h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !restoreKeyModal.filename.trim(), onClick: () => confirmRestoreKey('safe') }, busy ? '恢复中...' : '安全恢复到 ~/.ssh/'),
                  ),
                ),
              ),
            )
          : null,

        // Sync Managed SSH Hosts to ~/.ssh/config.d Modal
        syncConfigModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setSyncConfigModal(null); } },
              h(
                'div',
                { className: 'au-modal is-wide' },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, '反向同步到本机 ~/.ssh/config.d/90-wgq-auth.conf'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setSyncConfigModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h(
                    'div',
                    { className: 'au-banner au-banner-ok' },
                    h(
                      'div',
                      { className: 'au-banner-text' },
                      h('div', { className: 'au-banner-title au-mono' }, syncConfigModal.plan?.targetPath || '~/.ssh/config.d/90-wgq-auth.conf'),
                      h(
                        'div',
                        { className: 'au-sub' },
                        syncConfigModal.plan?.hasInclude
                          ? '本机 ~/.ssh/config 已包含 Include ~/.ssh/config.d/*.conf，写入后终端即可直接 ssh <alias>（不会触碰其他手工配置）。'
                          : '检测到 ~/.ssh/config 尚未配置 Include，执行时将自动备份原文件并在顶部添加 Include ~/.ssh/config.d/*.conf。',
                      ),
                    ),
                  ),
                  syncConfigModal.plan?.warnings?.length > 0
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-warn' },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h('div', { className: 'au-banner-title' }, `注意事项 (${syncConfigModal.plan.warnings.length})`),
                          ...syncConfigModal.plan.warnings.map((w, i) => h('div', { key: i, className: 'au-sub' }, `• ${w}`)),
                        ),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-stack' },
                    h('div', { className: 'au-label' }, `选择要写入的 SSH 主机 (${syncConfigModal.selectedIds.length}/${sshHosts.length})`),
                    h(
                      'div',
                      { className: 'au-chips' },
                      sshHosts.map((item) => {
                        const checked = syncConfigModal.selectedIds.includes(item.id);
                        return h(
                          'label',
                          { key: item.id, className: 'au-check-row' },
                          h('input', {
                            type: 'checkbox',
                            checked,
                            disabled: busy,
                            onChange: (e) => {
                              const next = e.target.checked
                                ? [...syncConfigModal.selectedIds, item.id]
                                : syncConfigModal.selectedIds.filter((id) => id !== item.id);
                              refreshSyncConfigPreview(next);
                            },
                          }),
                          h('span', { className: 'au-mono' }, item.alias || item.name),
                        );
                      }),
                    ),
                  ),
                  h(TerminalBox, {
                    title: `Dry-Run 预览 · ${syncConfigModal.plan?.fileName || '90-wgq-auth.conf'} (${syncConfigModal.plan?.entries?.length || 0} 台主机)`,
                    content: syncConfigModal.plan?.renderedContent || '',
                    tall: true,
                    actions: h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => copyText(syncConfigModal.plan?.renderedContent || '', 'SSH 配置片段') }, '复制配置'),
                  }),
                  syncConfigModal.applyResult
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-ok' },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h('div', { className: 'au-banner-title' }, '已按 0600 权限原子写入本机 SSH 配置'),
                          h('div', { className: 'au-sub au-mono' }, [
                            syncConfigModal.applyResult.targetPath,
                            syncConfigModal.applyResult.targetBackupPath ? `旧配置备份: ${syncConfigModal.applyResult.targetBackupPath}` : '',
                            syncConfigModal.applyResult.updatedMainConfig ? '已更新 ~/.ssh/config Include 指令' : '',
                          ].filter(Boolean).join(' · ')),
                        ),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setSyncConfigModal(null) }, '关闭'),
                    h('button', {
                      type: 'button',
                      className: 'au-btn au-btn-primary',
                      disabled: busy || syncConfigModal.selectedIds.length === 0,
                      onClick: applySyncConfig,
                    }, busy ? '写入中...' : '确认写入 ~/.ssh/config.d/'),
                  ),
                ),
              ),
            )
          : null,

        // Push Public Key to Remote authorized_keys Modal
        pushKeyModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setPushKeyModal(null); } },
              h(
                'form',
                { className: 'au-modal', onSubmit: submitPushKey },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, `推送公钥到远端免密 · ${pushKeyModal.hostItem.name}`),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setPushKeyModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h('div', { className: 'au-subcard au-mono au-xs' }, `${pushKeyModal.hostItem.user}@${pushKeyModal.hostItem.host}:${pushKeyModal.hostItem.port}${pushKeyModal.hostItem.proxyJump ? ` (via ${pushKeyModal.hostItem.proxyJump})` : ''}`),
                  h(
                    'div',
                    { className: 'au-row' },
                    h('label', { className: 'au-check-row' }, h('input', { type: 'radio', name: 'push-key-mode', checked: pushKeyModal.mode === 'vault', disabled: sshKeys.length === 0, onChange: () => setPushKeyModal((m) => ({ ...m, mode: 'vault', sshKeyId: m.sshKeyId || sshKeys[0]?.id || '' })) }), `从私钥库选择 (${sshKeys.length})`),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'radio', name: 'push-key-mode', checked: pushKeyModal.mode === 'custom', onChange: () => setPushKeyModal((m) => ({ ...m, mode: 'custom' })) }), '粘贴自定义 .pub 公钥'),
                  ),
                  pushKeyModal.mode === 'vault'
                    ? h(
                        'div',
                        { className: 'au-field' },
                        h('label', { className: 'au-label' }, '选择要推送公钥的密钥 *'),
                        h(
                          'select',
                          {
                            className: 'au-select',
                            required: true,
                            value: pushKeyModal.sshKeyId,
                            onChange: (e) => setPushKeyModal((m) => ({ ...m, sshKeyId: e.target.value })),
                          },
                          sshKeys.map((k) => h('option', { key: k.id, value: k.id }, `${k.name} (~/.ssh/${k.filename}${k.hasPublicKey ? '' : ' · 需无口令派生'})`)),
                        ),
                      )
                    : h(
                        'div',
                        { className: 'au-field' },
                        h('label', { className: 'au-label' }, 'OpenSSH 单行公钥 (.pub) *'),
                        h('textarea', {
                          className: 'au-textarea au-mono',
                          rows: 3,
                          required: true,
                          placeholder: 'ssh-ed25519 AAAA... user@host',
                          value: pushKeyModal.customPublicKey,
                          onChange: (e) => setPushKeyModal((m) => ({ ...m, customPublicKey: e.target.value })),
                        }),
                      ),
                  pushKeyModal.mode === 'vault'
                    ? h(
                        'div',
                        { className: 'au-stack' },
                        h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(pushKeyModal.verifyAfterPush), onChange: (e) => setPushKeyModal((m) => ({ ...m, verifyAfterPush: e.target.checked })) }), '推送后自动验证公钥免密登录'),
                        h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(pushKeyModal.bindKeyAfterPush), onChange: (e) => setPushKeyModal((m) => ({ ...m, bindKeyAfterPush: e.target.checked })) }), '推送成功后将该私钥自动绑定到此主机（sshKeyId）'),
                      )
                    : null,
                  pushKeyModal.result
                    ? h(
                        'div',
                        { className: `au-banner ${pushKeyModal.result.ok ? 'au-banner-ok' : 'au-banner-err'}` },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h(
                            'div',
                            { className: 'au-banner-title' },
                            pushKeyModal.result.ok
                              ? (pushKeyModal.result.status === 'already-present'
                                ? '远端 authorized_keys 已包含该公钥（幂等跳过）'
                                : '已安全写入远端 ~/.ssh/authorized_keys (0600)')
                              : '公钥推送失败',
                          ),
                          h(
                            'div',
                            { className: 'au-sub' },
                            pushKeyModal.result.ok
                              ? [
                                  pushKeyModal.result.authMethodUsed ? `登录方式: ${pushKeyModal.result.authMethodUsed}` : '',
                                  pushKeyModal.result.verifiedPublicKeyLogin === true ? '免密登录验证: PASS' : (pushKeyModal.result.verifiedPublicKeyLogin === false ? `免密验证失败: ${pushKeyModal.result.verifyError}` : ''),
                                  pushKeyModal.result.boundSshKeyId ? '已绑定主机私钥库' : '',
                                ].filter(Boolean).join(' · ')
                              : (pushKeyModal.result.error || '请检查网络连通性或当前主机凭据'),
                          ),
                        ),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setPushKeyModal(null) }, '关闭'),
                    h('button', {
                      type: 'submit',
                      className: 'au-btn au-btn-primary',
                      disabled: busy || (pushKeyModal.mode === 'vault' ? !pushKeyModal.sshKeyId : !pushKeyModal.customPublicKey.trim()),
                    }, busy ? '推送中...' : '一键推送公钥'),
                  ),
                ),
              ),
            )
          : null,

        // Generate New SSH Keypair Modal
        genKeyModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setGenKeyModal(null); } },
              h(
                'form',
                { className: 'au-modal is-wide', onSubmit: submitGenKey },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, '生成新 SSH 密钥对（自动加密入库并同步）'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setGenKeyModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h(
                    'div',
                    { className: 'au-grid-2' },
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '密钥算法'),
                      h(
                        'select',
                        {
                          className: 'au-select',
                          value: genKeyModal.type === 'rsa' ? `rsa-${genKeyModal.bits}` : 'ed25519',
                          onChange: (e) => {
                            const v = e.target.value;
                            if (v === 'ed25519') {
                              setGenKeyModal((m) => ({ ...m, type: 'ed25519', bits: 256, filename: m.filename === 'id_rsa_wgq' ? 'id_ed25519_wgq' : m.filename }));
                            } else {
                              const bits = Number(v.split('-')[1]) || 4096;
                              setGenKeyModal((m) => ({ ...m, type: 'rsa', bits, filename: m.filename === 'id_ed25519_wgq' ? 'id_rsa_wgq' : m.filename }));
                            }
                          },
                        },
                        h('option', { value: 'ed25519' }, 'Ed25519（推荐，高安全且连接快）'),
                        h('option', { value: 'rsa-4096' }, 'RSA 4096 位（兼容旧版 sshd）'),
                        h('option', { value: 'rsa-2048' }, 'RSA 2048 位'),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '文件名（位于 ~/.ssh/ 下）*'),
                      h('input', { className: 'au-input au-mono', required: true, placeholder: 'id_ed25519_wgq', value: genKeyModal.filename, onChange: (e) => setGenKeyModal((m) => ({ ...m, filename: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '显示名称（可选）'),
                      h('input', { className: 'au-input', placeholder: '如：生产服务器专用 Ed25519', value: genKeyModal.name, onChange: (e) => setGenKeyModal((m) => ({ ...m, name: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '公钥注释 Comment（可选）'),
                      h('input', { className: 'au-input au-mono', placeholder: '留空默认 wgq-auth@主机名', value: genKeyModal.comment, onChange: (e) => setGenKeyModal((m) => ({ ...m, comment: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '私钥保护口令 Passphrase（可选）'),
                      h('input', { type: 'password', className: 'au-input', placeholder: '留空生成无口令私钥（便于自动登录）', value: genKeyModal.passphrase, onChange: (e) => setGenKeyModal((m) => ({ ...m, passphrase: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '标签（逗号分隔）'),
                      h('input', { className: 'au-input', placeholder: 'generated, prod', value: genKeyModal.tags, onChange: (e) => setGenKeyModal((m) => ({ ...m, tags: e.target.value })) }),
                    ),
                  ),
                  h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(genKeyModal.writeToLocal), onChange: (e) => setGenKeyModal((m) => ({ ...m, writeToLocal: e.target.checked })) }), '同时按严格 0600 权限写入本机 ~/.ssh/（含配套 .pub 公钥，遇同名冲突自动跳过不覆盖）'),
                  genKeyModal.created
                    ? h(
                        'div',
                        { className: 'au-stack' },
                        h(
                          'div',
                          { className: 'au-banner au-banner-ok' },
                          h(
                            'div',
                            { className: 'au-banner-text' },
                            h('div', { className: 'au-banner-title' }, `已生成并加密入库：${genKeyModal.created.item?.name}`),
                            h('div', { className: 'au-sub au-mono' }, `指纹: ${genKeyModal.created.item?.fingerprint || '-'}${genKeyModal.created.localRestore?.path ? ` · 已写入 ${genKeyModal.created.localRestore.path}` : ''}`),
                          ),
                        ),
                        genKeyModal.created.item?.publicKey
                          ? h(TerminalBox, {
                              title: `已生成公钥 (${genKeyModal.created.item.filename}.pub)`,
                              content: genKeyModal.created.item.publicKey,
                              actions: h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', onClick: () => copyText(genKeyModal.created.item.publicKey, '新生成的 SSH 公钥') }, '复制公钥'),
                            })
                          : null,
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setGenKeyModal(null) }, '关闭'),
                    h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy || !genKeyModal.filename.trim() }, busy ? '生成中...' : '生成并强加密入库'),
                  ),
                ),
              ),
            )
          : null,

        // New-Machine One-Click SSH Bootstrap Modal
        bootstrapModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setBootstrapModal(null); } },
              h(
                'div',
                { className: 'au-modal is-wide' },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, '新机一键恢复本机 SSH 环境'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setBootstrapModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h('div', { className: 'au-subcard au-xs au-muted' }, '组合执行：① 将加密备份的 SSH 私钥批量落盘到 ~/.ssh/（0600 权限 + .pub 公钥）；② 渲染所有托管主机到 ~/.ssh/config.d/90-wgq-auth.conf 并自动在 ~/.ssh/config 添加 Include。'),
                  h(
                    'div',
                    { className: 'au-subcard au-stack' },
                    h(
                      'div',
                      { className: 'au-row au-between' },
                      h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(bootstrapModal.restoreKeys), disabled: sshKeys.length === 0, onChange: (e) => setBootstrapModal((m) => ({ ...m, restoreKeys: e.target.checked })) }), h('strong', null, `① 恢复加密私钥到 ~/.ssh/ (${bootstrapModal.selectedKeyIds.length}/${sshKeys.length})`)),
                      h(
                        'select',
                        {
                          className: 'au-select au-select-compact',
                          disabled: !bootstrapModal.restoreKeys,
                          value: bootstrapModal.keyRestoreMode,
                          onChange: (e) => setBootstrapModal((m) => ({ ...m, keyRestoreMode: e.target.value })),
                        },
                        h('option', { value: 'safe' }, '安全模式（同名不同私钥时跳过）'),
                        h('option', { value: 'backup-overwrite' }, '冲突时备份旧文件并覆盖'),
                      ),
                    ),
                    bootstrapModal.restoreKeys && sshKeys.length > 0
                      ? h(
                          'div',
                          { className: 'au-chips' },
                          sshKeys.map((k) => {
                            const checked = bootstrapModal.selectedKeyIds.includes(k.id);
                            return h(
                              'label',
                              { key: k.id, className: 'au-check-row' },
                              h('input', {
                                type: 'checkbox',
                                checked,
                                onChange: (e) => setBootstrapModal((m) => ({
                                  ...m,
                                  selectedKeyIds: e.target.checked
                                    ? [...m.selectedKeyIds, k.id]
                                    : m.selectedKeyIds.filter((id) => id !== k.id),
                                })),
                              }),
                              h('span', { className: 'au-mono' }, k.filename),
                            );
                          }),
                        )
                      : null,
                  ),
                  h(
                    'div',
                    { className: 'au-subcard au-stack' },
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: Boolean(bootstrapModal.syncConfig), disabled: sshHosts.length === 0, onChange: (e) => setBootstrapModal((m) => ({ ...m, syncConfig: e.target.checked })) }), h('strong', null, `② 写入 ~/.ssh/config.d/90-wgq-auth.conf (${bootstrapModal.selectedHostIds.length}/${sshHosts.length})`)),
                    bootstrapModal.syncConfig && sshHosts.length > 0
                      ? h(
                          'div',
                          { className: 'au-chips' },
                          sshHosts.map((item) => {
                            const checked = bootstrapModal.selectedHostIds.includes(item.id);
                            return h(
                              'label',
                              { key: item.id, className: 'au-check-row' },
                              h('input', {
                                type: 'checkbox',
                                checked,
                                onChange: (e) => setBootstrapModal((m) => ({
                                  ...m,
                                  selectedHostIds: e.target.checked
                                    ? [...m.selectedHostIds, item.id]
                                    : m.selectedHostIds.filter((id) => id !== item.id),
                                })),
                              }),
                              h('span', { className: 'au-mono' }, item.alias || item.name),
                            );
                          }),
                        )
                      : null,
                  ),
                  bootstrapModal.result
                    ? h(TerminalBox, {
                        title: '一键恢复执行报告',
                        content: [
                          ...(bootstrapModal.result.keyResults || []).map((k) => `[KEY ${k.ok ? 'OK' : 'SKIP'}] ~/.ssh/${k.filename} -> ${k.ok ? (k.status || 'restored') : k.error}`),
                          bootstrapModal.result.configSync
                            ? `[CONFIG OK] ${bootstrapModal.result.configSync.targetPath} (${bootstrapModal.result.configSync.entries?.length || 0} 台主机)${bootstrapModal.result.configSync.updatedMainConfig ? ' · 已补充 ~/.ssh/config Include' : ''}`
                            : null,
                          ...((bootstrapModal.result.configSync?.warnings || []).map((w) => `[WARN] ${w}`)),
                        ].filter(Boolean).join('\n'),
                      })
                    : null,
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setBootstrapModal(null) }, '关闭'),
                    h('button', {
                      type: 'button',
                      className: 'au-btn au-btn-primary',
                      disabled: busy || ((!bootstrapModal.restoreKeys || bootstrapModal.selectedKeyIds.length === 0) && (!bootstrapModal.syncConfig || bootstrapModal.selectedHostIds.length === 0)),
                      onClick: submitBootstrapLocalSsh,
                    }, busy ? '恢复中...' : '立即执行一键恢复'),
                  ),
                ),
              ),
            )
          : null,

        // Account Add/Edit Modal
        accModal
          ? h(
              'div',
              { className: 'au-modal-mask', onClick: (e) => { if (e.target === e.currentTarget) setAccModal(null); } },
              h(
                'form',
                { className: 'au-modal is-wide', onSubmit: saveAccount },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, accModal.id ? '编辑通用账号' : '新增通用账号'),
                  h('button', { type: 'button', className: 'au-btn au-btn-ghost au-btn-xs', onClick: () => setAccModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body au-stack' },
                  h(
                    'div',
                    { className: 'au-grid-2' },
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '账号别名 *'),
                      h('input', { className: 'au-input', required: true, placeholder: '如：RustDesk 自建主服 (admin)', value: accModal.name, onChange: (e) => setAccModal((m) => ({ ...m, name: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '服务类型'),
                      h(
                        'select',
                        { className: 'au-select', value: accModal.service, onChange: (e) => setAccModal((m) => ({ ...m, service: e.target.value })) },
                        SERVICE_PRESETS.map((p) => h('option', { key: p.value, value: p.value }, p.label)),
                        h('option', { value: '__custom__' }, '自定义服务标识...'),
                      ),
                    ),
                    accModal.service === '__custom__'
                      ? h(
                          'div',
                          { className: 'au-field au-field-full' },
                          h('label', { className: 'au-label' }, '自定义服务标识（小写字母/数字/-）'),
                          h('input', { className: 'au-input au-mono', placeholder: 'my-service', value: accModal.customService, onChange: (e) => setAccModal((m) => ({ ...m, customService: e.target.value })) }),
                        )
                      : null,
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '服务端地址 / Endpoint（可选，如 http://1.2.3.4:21114）'),
                      h('input', { className: 'au-input au-mono', placeholder: 'http://1.2.3.4:21114 或域名', value: accModal.endpoint, onChange: (e) => setAccModal((m) => ({ ...m, endpoint: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '用户名 / 账号'),
                      h('input', { className: 'au-input', placeholder: 'admin', value: accModal.username, onChange: (e) => setAccModal((m) => ({ ...m, username: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, accModal.hasPassword ? '登录密码（已保存，留空不变）' : '登录密码（可选）'),
                        accModal.hasPassword
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: accModal.clearPassword, onChange: (e) => setAccModal((m) => ({ ...m, clearPassword: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', value: accModal.password, onChange: (e) => setAccModal((m) => ({ ...m, password: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h(
                        'div',
                        { className: 'au-label-row' },
                        h('label', { className: 'au-label' }, accModal.hasToken ? 'Token / API Key（已保存，留空不变）' : 'Token / API Key（可选）'),
                        accModal.hasToken
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: accModal.clearToken, onChange: (e) => setAccModal((m) => ({ ...m, clearToken: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('input', { type: 'password', className: 'au-input', value: accModal.token, onChange: (e) => setAccModal((m) => ({ ...m, token: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '标签（逗号分隔）'),
                      h('input', { className: 'au-input', placeholder: 'prod, team', value: accModal.tags, onChange: (e) => setAccModal((m) => ({ ...m, tags: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '允许消费插件白名单（留空开放）'),
                      h('input', { className: 'au-input au-mono', placeholder: '@wgq/dsh-rustdesk, dsh-frpdeck', value: accModal.allowedConsumers, onChange: (e) => setAccModal((m) => ({ ...m, allowedConsumers: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '备注'),
                      h('input', { className: 'au-input', value: accModal.note, onChange: (e) => setAccModal((m) => ({ ...m, note: e.target.value })) }),
                    ),
                  ),
                  h(
                    'label',
                    { className: 'au-check-row' },
                    h('input', { type: 'checkbox', checked: accModal.isDefault, onChange: (e) => setAccModal((m) => ({ ...m, isDefault: e.target.checked })) }),
                    '设为该服务类型的默认账号',
                  ),
                  h(
                    'div',
                    { className: 'au-modal-foot' },
                    h('button', { type: 'button', className: 'au-btn', onClick: () => setAccModal(null) }, '取消'),
                    h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, busy ? '保存中...' : '保存'),
                  ),
                ),
              ),
            )
          : null,

        // Toast (@wgq/workbench-ui standard)
        toast
          ? h(
              'div',
              { className: 'au-toast' },
              h('span', { className: `au-dot ${toast.type === 'err' ? 'is-err' : 'is-ok'}` }),
              h('span', null, toast.text),
            )
          : null,
      );
    }

    function apply(ctx) {
      try {
        ctx.slots.inject('main', () =>
          ctx.slots.register({ name: 'main', key: PANEL_KEY }, AuthWorkbenchPanel),
        );
      } catch (err) {
        console.warn('[wgq-auth] main panel not registered:', err);
      }
      try {
        ctx.slots.inject('sidebar.panellist', () =>
          ctx.slots.register(
            { name: 'sidebar.panellist', id: PANEL_KEY, order: 23, label: () => PANEL_LABEL },
            SidebarIcon,
          ),
        );
      } catch (err) {
        console.warn('[wgq-auth] sidebar entry not registered:', err);
      }
      try {
        ctx.slots.inject('plugins.bundle.config', () =>
          ctx.slots.register(
            { name: 'plugins.bundle.config', key: PKG_NAME },
            AuthWorkbenchPanel,
          ),
        );
      } catch (err) {
        console.warn('[wgq-auth] plugin manager config slot not registered:', err);
      }
      try {
        ctx.slots.inject('plugins.detail.badge', () =>
          ctx.slots.register(
            { name: 'plugins.detail.badge', id: 'wgq-auth-badge' },
            DetailBadge,
          ),
        );
      } catch (err) {
        console.warn('[wgq-auth] plugin detail badge not registered:', err);
      }
    }

    return { inject: ['slots'], apply, AuthWorkbenchPanel };
  },
});
