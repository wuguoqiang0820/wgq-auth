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
:root {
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
  --wb-raw-shadow-lg: 0 24px 60px rgba(15, 23, 42, 0.22);

  --wb-term-bg: #0d1117;
  --wb-term-bar: #161b22;
  --wb-term-border: rgba(148, 163, 184, 0.22);
  --wb-term-fg: #dbe7f3;
  --wb-term-muted: #94a3b8;
  --wb-term-dot-r: #f87171;
  --wb-term-dot-y: #fbbf24;
  --wb-term-dot-g: #34d399;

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
  --wb-elevation: var(--dsw-elevation-prominent, var(--wb-raw-shadow-lg));
  --wb-shadow-sm: var(--wb-raw-shadow-sm);
  --wb-mask-bg: rgba(15, 23, 42, 0.52);

  --wb-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans CJK SC", sans-serif;
  --wb-mono: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  --wb-radius-xs: var(--dsw-radius-xs, 7px);
  --wb-radius-sm: var(--dsw-radius-sm, 8px);
  --wb-radius-md: var(--dsw-radius-md, 10px);
  --wb-radius-lg: var(--dsw-radius-lg, 14px);
  --wb-radius-xl: var(--dsw-radius-xl, 16px);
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
    --wb-raw-shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.56);
  }
}

.au-root {
  box-sizing: border-box;
  width: 100%;
  height: 100%;
  overflow-y: auto;
  background: var(--wb-bg);
  color: var(--wb-text-1);
  font-family: var(--wb-sans);
  font-size: 13.5px;
  line-height: 1.5;
  padding: 20px 22px 44px;
}

.au-root *,
.au-root *::before,
.au-root *::after {
  box-sizing: border-box;
}

.au-wrap {
  max-width: 1080px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.au-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.au-brand-box {
  display: flex;
  align-items: center;
  gap: 12px;
}

.au-logo {
  width: 40px;
  height: 40px;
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
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--wb-text-1);
}

.au-sub {
  margin: 2px 0 0;
  font-size: 12.5px;
  color: var(--wb-text-2);
}

.au-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.au-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 15px;
  border-radius: var(--wb-radius-lg);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-1);
}

.au-banner-warn {
  background: var(--wb-warn-soft);
  border-color: var(--wb-warn);
}

.au-banner-err {
  background: var(--wb-err-soft);
  border-color: var(--wb-err);
}

.au-banner-ok {
  background: var(--wb-ok-soft);
  border-color: var(--wb-ok);
}

.au-banner-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1;
  min-width: 220px;
}

.au-banner-title {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.au-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.au-stat {
  background: var(--wb-card-bg);
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-lg);
  padding: 13px 15px;
  box-shadow: var(--wb-shadow-sm);
}

.au-stat-label {
  font-size: 12px;
  color: var(--wb-text-3);
  margin-bottom: 6px;
  display: flex;
  align-items: center;
  gap: 6px;
}

.au-stat-val {
  font-size: 16px;
  font-weight: 700;
  color: var(--wb-text-1);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.au-stat-sub {
  margin-top: 3px;
  font-size: 11.5px;
  color: var(--wb-text-2);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.au-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}

.au-dot-ok {
  background: var(--wb-ok);
  box-shadow: 0 0 0 3px var(--wb-ok-soft);
}

.au-dot-warn {
  background: var(--wb-warn);
  box-shadow: 0 0 0 3px var(--wb-warn-soft);
}

.au-dot-err {
  background: var(--wb-err);
  box-shadow: 0 0 0 3px var(--wb-err-soft);
}

.au-tabs {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  width: fit-content;
  max-width: 100%;
  overflow-x: auto;
}

.au-tab {
  appearance: none;
  border: 0;
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  padding: 7px 14px;
  border-radius: var(--wb-radius-sm);
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s, color 0.14s;
}

.au-tab:hover {
  color: var(--wb-text-1);
  background: var(--wb-hover);
}

.au-tab-active {
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  box-shadow: var(--wb-shadow-sm);
}

.au-card {
  background: var(--wb-card-bg);
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-lg);
  padding: 16px 18px;
  box-shadow: var(--wb-shadow-sm);
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
  max-width: 100%;
}

.au-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.au-card-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.au-gate-card {
  max-width: 540px;
  width: 100%;
  margin: 24px auto;
  background: var(--wb-card-bg);
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-xl);
  padding: 24px;
  box-shadow: var(--wb-shadow-sm);
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.au-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.au-filter-group {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  flex: 1;
  min-width: 200px;
}

.au-input,
.au-select,
.au-textarea {
  width: 100%;
  background: var(--wb-input-bg);
  color: var(--wb-text-1);
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-sm);
  padding: 8px 10px;
  font: inherit;
  font-size: 13px;
  outline: none;
  transition: border-color 0.14s, box-shadow 0.14s;
}

.au-input:focus,
.au-select:focus,
.au-textarea:focus {
  border-color: var(--wb-brand);
  box-shadow: 0 0 0 2px var(--wb-focus-ring);
}

.au-input-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.au-textarea {
  min-height: 92px;
  resize: vertical;
  font-family: var(--wb-mono);
  font-size: 12px;
}

.au-search {
  max-width: 260px;
}

.au-select-compact {
  width: auto;
  min-width: 140px;
}

.au-btn {
  appearance: none;
  border: 1px solid var(--wb-border-2);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  padding: 7px 12px;
  border-radius: var(--wb-radius-sm);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  white-space: nowrap;
  text-decoration: none;
  transition: background 0.14s, border-color 0.14s, opacity 0.14s;
}

.au-btn:hover:not(:disabled) {
  background: var(--wb-hover);
  border-color: var(--wb-border-3);
}

.au-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.au-btn-primary {
  background: var(--wb-btn-primary);
  border-color: var(--wb-btn-primary);
  color: var(--wb-btn-primary-fg);
}

.au-btn-primary:hover:not(:disabled) {
  background: var(--wb-btn-primary-hover);
  border-color: var(--wb-btn-primary-hover);
}

.au-btn-danger {
  color: var(--wb-err);
  border-color: var(--wb-err-soft);
}

.au-btn-danger:hover:not(:disabled) {
  background: var(--wb-hover-danger);
  border-color: var(--wb-err);
}

.au-btn-xs {
  padding: 4px 9px;
  font-size: 12px;
  border-radius: var(--wb-radius-xs);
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

.au-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  background: var(--wb-surface-2);
  color: var(--wb-text-2);
  border: 1px solid var(--wb-border-1);
  white-space: nowrap;
}

.au-pill-brand {
  background: var(--wb-brand-soft);
  color: var(--wb-brand);
  border-color: transparent;
}

.au-pill-ok {
  background: var(--wb-ok-soft);
  color: var(--wb-ok);
  border-color: transparent;
}

.au-pill-warn {
  background: var(--wb-warn-soft);
  color: var(--wb-warn);
  border-color: transparent;
}

.au-pill-err {
  background: var(--wb-err-soft);
  color: var(--wb-err);
  border-color: transparent;
}

.au-pill-purple {
  background: var(--wb-purple-soft);
  color: var(--wb-purple);
  border-color: transparent;
}

.au-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
  max-width: 100%;
}

.au-item {
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-1);
  border-radius: var(--wb-radius-md);
  padding: 13px 15px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  min-width: 0;
  max-width: 100%;
}

.au-item-main {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  flex: 1 1 240px;
  max-width: 100%;
}

.au-profile-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  flex-wrap: wrap;
}

.au-profile-compact-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 10px;
}

.au-plugin-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 8px;
  width: 100%;
}

.au-plugin-tile {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 10px 12px;
  border-radius: var(--wb-radius-md);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-2);
  min-width: 0;
}

.au-plugin-tile-warn {
  border-color: var(--wb-err);
  background: var(--wb-err-soft);
}

.au-plugin-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.au-plugin-name {
  font-size: 13px;
  font-weight: 700;
  color: var(--wb-text-1);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}

.au-plugin-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
  font-size: 11.5px;
  color: var(--wb-text-2);
}

.au-plugin-pkg {
  font-family: var(--wb-mono);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}

.au-plugin-src {
  white-space: nowrap;
  flex-shrink: 0;
  color: var(--wb-text-3);
}

.au-env-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.au-env-metric {
  padding: 10px 12px;
  border-radius: var(--wb-radius-md);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-2);
  min-width: 0;
}

.au-env-metric-label {
  font-size: 11.5px;
  color: var(--wb-text-3);
  margin-bottom: 3px;
}

.au-env-metric-val {
  font-size: 15px;
  font-weight: 700;
  color: var(--wb-text-1);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.au-env-metric-sub {
  margin-top: 2px;
  font-size: 11.5px;
  color: var(--wb-text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.au-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12.5px;
  font-weight: 700;
  color: var(--wb-text-2);
  margin-top: 2px;
}

.au-option-card {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--wb-radius-md);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-1);
  cursor: pointer;
  min-width: 0;
  transition: border-color 0.14s, background 0.14s;
}

.au-option-card:hover {
  background: var(--wb-hover);
}

.au-option-card-on {
  border-color: var(--wb-brand);
}

.au-option-card input[type="checkbox"] {
  margin-top: 3px;
  flex-shrink: 0;
}

.au-option-body {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}

.au-option-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.au-option-title {
  font-size: 13px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.au-ref-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 8px;
}

.au-ref-tile {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--wb-radius-sm);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-1);
  min-width: 0;
}

.au-subpanel {
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-2);
  border-radius: var(--wb-radius-md);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}

.au-subpanel-warn {
  border-color: var(--wb-warn);
}

.au-check-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.au-check-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 16px;
}

.au-diff-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--wb-radius-sm);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-surface-2);
  cursor: pointer;
  min-width: 0;
}

.au-diff-main {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1;
}

.au-item-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.au-item-name {
  font-size: 14px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.au-mono {
  font-family: var(--wb-mono);
  font-size: 12.5px;
  color: var(--wb-text-2);
  word-break: break-all;
}

.au-pills-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.au-item-ops {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.au-empty {
  text-align: center;
  padding: 28px 16px;
  border: 1px dashed var(--wb-border-2);
  border-radius: var(--wb-radius-md);
  color: var(--wb-text-3);
  font-size: 13px;
}

.au-hint {
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-sm);
  padding: 10px 12px;
  font-size: 12.5px;
  color: var(--wb-text-2);
}

.au-code-box {
  flex: 1;
  min-width: 220px;
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-sm);
  padding: 8px 11px;
  font-family: var(--wb-mono);
  font-size: 12.5px;
  color: var(--wb-text-1);
  word-break: break-all;
}

.au-details {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 10px 12px;
  background: var(--wb-surface-2);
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

.au-term {
  background: var(--wb-term-bg);
  color: var(--wb-term-fg);
  border: 1px solid var(--wb-term-border);
  border-radius: var(--wb-radius-md);
  overflow: hidden;
  font-family: var(--wb-mono);
  font-size: 12px;
}

.au-term-bar {
  background: var(--wb-term-bar);
  border-bottom: 1px solid var(--wb-term-border);
  padding: 7px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  color: var(--wb-term-muted);
}

.au-term-dots {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.au-term-dot-r { width: 9px; height: 9px; border-radius: 50%; background: var(--wb-term-dot-r); }
.au-term-dot-y { width: 9px; height: 9px; border-radius: 50%; background: var(--wb-term-dot-y); }
.au-term-dot-g { width: 9px; height: 9px; border-radius: 50%; background: var(--wb-term-dot-g); }

.au-term-body {
  margin: 0;
  padding: 12px;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 220px;
  overflow-y: auto;
  line-height: 1.55;
}

.au-table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
}

.au-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

.au-table th,
.au-table td {
  text-align: left;
  padding: 9px 11px;
  border-bottom: 1px solid var(--wb-border-1);
}

.au-table th {
  background: var(--wb-surface-2);
  color: var(--wb-text-2);
  font-weight: 600;
  white-space: nowrap;
}

.au-table tr:last-child td {
  border-bottom: 0;
}

.au-form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.au-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.au-field-full {
  grid-column: 1 / -1;
}

.au-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--wb-text-2);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.au-check-row {
  display: inline-flex;
  align-items: flex-start;
  gap: 7px;
  font-size: 12.5px;
  color: var(--wb-text-2);
  cursor: pointer;
  min-width: 0;
}

.au-check-row input[type="checkbox"],
.au-diff-row input[type="checkbox"] {
  margin-top: 3px;
  flex-shrink: 0;
}

.au-policy-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.au-modal-mask {
  position: fixed;
  inset: 0;
  background: var(--wb-mask-bg);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 18px;
  z-index: 1200;
}

.au-modal {
  width: 100%;
  max-width: 640px;
  max-height: 88vh;
  background: var(--wb-surface-1);
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-xl);
  box-shadow: var(--wb-elevation);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.au-modal-head {
  padding: 14px 18px;
  border-bottom: 1px solid var(--wb-border-1);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.au-modal-body {
  padding: 16px 18px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.au-modal-foot {
  padding: 12px 18px;
  border-top: 1px solid var(--wb-border-1);
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

.au-toast {
  position: fixed;
  right: 18px;
  bottom: 18px;
  z-index: 1400;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-surface-1);
  border: 1px solid var(--wb-border-2);
  box-shadow: var(--wb-elevation);
  font-size: 13px;
  font-weight: 600;
  color: var(--wb-text-1);
  max-width: min(460px, calc(100vw - 36px));
}

.au-toast-ok {
  border-color: var(--wb-ok);
}

.au-toast-err {
  border-color: var(--wb-err);
}

.au-badge-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: var(--wb-brand-soft);
  color: var(--wb-brand);
}

@media (max-width: 820px) {
  .au-stats,
  .au-env-metrics {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .au-policy-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .au-root {
    padding: 14px 12px 32px;
  }
  .au-form-grid,
  .au-check-grid {
    grid-template-columns: 1fr;
  }
  .au-search {
    max-width: 100%;
  }
  .au-input-row {
    flex-wrap: wrap;
  }
  .au-modal-mask {
    align-items: flex-end;
    padding: 0;
  }
  .au-modal {
    max-width: 100%;
    max-height: 90vh;
    border-radius: var(--wb-radius-xl) var(--wb-radius-xl) 0 0;
    padding-bottom: env(safe-area-inset-bottom);
  }
}

@media (max-width: 640px) and (pointer: coarse) {
  .au-input,
  .au-select,
  .au-textarea {
    font-size: 16px;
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
          host: '',
          port: '22',
          user: 'root',
          password: '',
          privateKey: '',
          keyPath: '',
          passphrase: '',
          sudoPassword: '',
          useAgent: false,
          insecureIgnoreHostKey: false,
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
          hasPassphrase: false,
          hasSudoPassword: false,
        };
      }
      return {
        id: item.id,
        name: item.name || '',
        host: item.host || '',
        port: String(item.port || 22),
        user: item.user || 'root',
        password: '',
        privateKey: '',
        keyPath: item.keyPath || '',
        passphrase: '',
        sudoPassword: '',
        useAgent: Boolean(item.useAgent),
        insecureIgnoreHostKey: Boolean(item.insecureIgnoreHostKey),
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
        hasPassphrase: Boolean(item.hasPassphrase),
        hasSudoPassword: Boolean(item.hasSudoPassword),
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
      return h('span', { className: 'au-badge-pill' }, 'GitHub 私库强加密 · 免登录');
    }

    function AuthWorkbenchPanel() {
      ensureStyle();

      const [loading, setLoading] = useState(true);
      const [busy, setBusy] = useState(false);
      const [status, setStatus] = useState(null);
      const [githubSync, setGithubSync] = useState(null);
      const [legacyVault, setLegacyVault] = useState({ available: false });
      const [sshHosts, setSshHosts] = useState([]);
      const [accounts, setAccounts] = useState([]);
      const [audit, setAudit] = useState([]);
      const [tab, setTab] = useState('github');
      const [nowMs, setNowMs] = useState(() => Date.now());
      const [toast, setToast] = useState(null);

      // Filters
      const [sshQuery, setSshQuery] = useState('');
      const [accQuery, setAccQuery] = useState('');
      const [accServiceFilter, setAccServiceFilter] = useState('all');

      // Modals
      const [sshModal, setSshModal] = useState(null);
      const [accModal, setAccModal] = useState(null);
      const [importModal, setImportModal] = useState(null);
      const [probeLog, setProbeLog] = useState(null);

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
            host: sshModal.host,
            port: Number(sshModal.port) || 22,
            user: sshModal.user || 'root',
            password: sshModal.password,
            privateKey: sshModal.privateKey,
            keyPath: sshModal.keyPath,
            passphrase: sshModal.passphrase,
            sudoPassword: sshModal.sudoPassword,
            useAgent: sshModal.useAgent,
            insecureIgnoreHostKey: sshModal.insecureIgnoreHostKey,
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
          setProbeLog({ title: `${item.name} (${item.user}@${item.host}:${item.port})`, result: res.result });
          notify(res.result?.ok ? 'ok' : 'err', res.result?.ok ? `连通成功 (${res.result.latencyMs}ms)` : (res.result?.error || '测试失败'));
          await loadOverview({ silent: true });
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
          const candidates = (res.candidates || []).map((c) => ({ ...c, selected: true }));
          setImportModal({ configPath: res.configPath, exists: res.exists, candidates });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const confirmImportSshConfig = async () => {
        if (!importModal) return;
        const selected = importModal.candidates.filter((c) => c.selected);
        if (selected.length === 0) {
          notify('err', '请至少勾选一台主机');
          return;
        }
        setBusy(true);
        try {
          const res = await apiFetch('/ssh/import-config', {
            method: 'POST',
            body: JSON.stringify({ items: selected }),
          });
          setImportModal(null);
          reportWriteSync(`已导入 ${(res.imported || []).length} 台 SSH 主机`, res.sync);
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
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
          [x.name, x.host, x.user, ...(x.tags || []), x.note].join(' ').toLowerCase().includes(q),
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

        return h(
          'div',
          { className: 'au-term' },
          h(
            'div',
            { className: 'au-term-bar' },
            h(
              'span',
              { className: 'au-term-dots' },
              h('span', { className: 'au-term-dot-r' }),
              h('span', { className: 'au-term-dot-y' }),
              h('span', { className: 'au-term-dot-g' }),
              h('span', null, probeLog.title),
            ),
            h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setProbeLog(null) }, '收起'),
          ),
          h('pre', { className: 'au-term-body' }, lines.join('\n')),
        );
      };

      const renderPausedCard = () => h(
        'div',
        { className: 'au-gate-card' },
        h(
          'div',
          { className: 'au-brand-box' },
          h('div', { className: 'au-logo' }, h(ShieldSvg, { size: 22 })),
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
          { className: 'au-list' },
          // Status overview card
          h(
            'div',
            { className: `au-banner ${gh.ready ? 'au-banner-ok' : 'au-banner-warn'}` },
            h(
              'div',
              { className: 'au-banner-text' },
              h(
                'div',
                { className: 'au-item-title-row' },
                h('span', { className: 'au-banner-title' }, gh.ready ? `已绑定 GitHub 私有仓库：${gh.repoUrl}` : '尚未完成 GitHub 私有仓库绑定'),
                gh.repoPrivateVerified ? h('span', { className: 'au-pill au-pill-ok' }, 'Private 私库已校验') : null,
                gh.githubLogin ? h('span', { className: 'au-pill au-pill-brand' }, `@${gh.githubLogin}`) : null,
                gh.tokenPreview ? h('span', { className: 'au-pill' }, `Token: ${gh.tokenPreview}`) : null,
              ),
              h(
                'div',
                { className: 'au-sub' },
                gh.ready
                  ? `分支 ${gh.branch} · 文件 ${gh.filePath} · 本地 rev ${gh.localRevision} / 远端 rev ${gh.remoteRevision} · 最近同步：${formatTime(gh.lastSyncAt)}${gh.lastCommitSha ? ` (${gh.lastCommitSha.slice(0, 7)})` : ''}`
                  : '参考 Magpie 同步方案：填写私有仓库地址（github://owner/repo）、GitHub Token 授权和强加密口令，所有账号与密码仅以 AES-256-GCM 密文存入私库。',
              ),
              gh.lastSyncError
                ? h('div', { className: 'au-mono' }, `上次同步错误：${gh.lastSyncError}`)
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

          // Conflict resolution banner
          syncConflict
            ? h(
                'div',
                { className: 'au-banner au-banner-err' },
                h(
                  'div',
                  { className: 'au-banner-text' },
                  h('div', { className: 'au-banner-title' }, '检测到 GitHub 远端私有仓库有并发更新（SHA 冲突）'),
                  h('div', { className: 'au-sub' }, '其他设备已推送了更新的加密凭据库。请选择处理方式：推荐「智能合并」自动按条目最新更新时间合并并重新加密推送。'),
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

          // Magpie-style GitHub & Token Configuration Card
          h(
            'div',
            { className: 'au-card' },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, 'GitHub 私有仓库与 Token 授权（Magpie 风格）'),
              h('span', { className: 'au-pill au-pill-purple' }, gh.cipherInfo || 'scrypt (N=65536) + HKDF-SHA256 + AES-256-GCM'),
            ),
            h(
              'div',
              { className: 'au-form-grid' },
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'label',
                  { className: 'au-label' },
                  h('span', null, 'GitHub 私有仓库地址 *'),
                  h('span', { className: 'au-pill' }, '支持 github://owner/repo · owner/repo · HTTPS URL'),
                ),
                h('input', {
                  className: 'au-input',
                  placeholder: 'github://your-github-name/dsh-auth-vault',
                  value: ghForm.repoUrl,
                  onChange: (e) => setGhForm((f) => ({ ...f, repoUrl: e.target.value })),
                }),
              ),
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'label',
                  { className: 'au-label' },
                  h('span', null, gh.hasToken ? `GitHub Token 授权（已保存 ${gh.tokenPreview || '••••'}，留空保持不变）` : 'GitHub Personal Access Token (PAT) *'),
                  gh.hasToken
                    ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: ghForm.clearToken, onChange: (e) => setGhForm((f) => ({ ...f, clearToken: e.target.checked })) }), '清除已存 Token')
                    : null,
                ),
                h('input', {
                  type: 'password',
                  className: 'au-input',
                  autoComplete: 'off',
                  placeholder: gh.hasToken ? '留空沿用当前已授权 Token，或粘贴新 Token 替换' : 'github_pat_... 或 ghp_...',
                  value: ghForm.token,
                  onChange: (e) => setGhForm((f) => ({ ...f, token: e.target.value })),
                }),
                h(
                  'div',
                  { className: 'au-link-row' },
                  h('span', { className: 'au-sub' }, '最小权限建议：Fine-grained PAT 仅授权目标私库 Contents: Read & Write（或 Classic PAT 勾选 repo）'),
                  h('a', { className: 'au-link', href: FINE_GRAINED_PAT_URL, target: '_blank', rel: 'noreferrer' }, '打开 GitHub 创建 Fine-grained Token ↗'),
                  h('a', { className: 'au-link', href: CLASSIC_PAT_URL, target: '_blank', rel: 'noreferrer' }, '创建 Classic Token (repo) ↗'),
                ),
              ),
              h(
                'div',
                { className: 'au-field au-field-full' },
                h(
                  'label',
                  { className: 'au-label' },
                  h('span', null, gh.hasPassphrase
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
                h('div', { className: 'au-sub' }, '所有 SSH 密码、私钥和通用账号在离开本机前均用此口令进行 scrypt + AES-256-GCM 强加密；GitHub 私库中只存密文。口令本身经 AES-256-GCM 封装保存在本机（0600），本机无需重复输入。'),
              ),
            ),

            h(
              'div',
              { className: 'au-pills-row' },
              h(
                'label',
                { className: 'au-check-row' },
                h('input', {
                  type: 'checkbox',
                  checked: ghForm.autoSyncOnWrite,
                  onChange: (e) => setGhForm((f) => ({ ...f, autoSyncOnWrite: e.target.checked })),
                }),
                '修改 SSH / 账号后自动强加密推送至 GitHub 私有仓库',
              ),
              h(
                'label',
                { className: 'au-check-row' },
                h('input', {
                  type: 'checkbox',
                  checked: ghForm.autoPullOnOpen,
                  onChange: (e) => setGhForm((f) => ({ ...f, autoPullOnOpen: e.target.checked })),
                }),
                '进入面板时自动检查并拉取远端更新',
              ),
            ),

            h(
              'details',
              { className: 'au-details' },
              h('summary', { className: 'au-details-summary' }, '高级选项（分支、密文路径、代理、自建 GitHub Enterprise API）'),
              h(
                'div',
                { className: 'au-form-grid au-details-body' },
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '分支名 (Branch)'),
                  h('input', { className: 'au-input', placeholder: 'main', value: ghForm.branch, onChange: (e) => setGhForm((f) => ({ ...f, branch: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '密文文件路径'),
                  h('input', { className: 'au-input', placeholder: 'vault.enc.json', value: ghForm.filePath, onChange: (e) => setGhForm((f) => ({ ...f, filePath: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, 'HTTP / SOCKS5 代理（留空自动继承环境变量，TLS 异常自动降级直连；填 direct 强制直连）'),
                  h('input', { className: 'au-input', placeholder: '留空自动 / direct / http://127.0.0.1:7890 / socks5://127.0.0.1:1080', value: ghForm.proxy, onChange: (e) => setGhForm((f) => ({ ...f, proxy: e.target.value })) }),
                ),
                h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, 'GitHub API Base URL'),
                  h('input', { className: 'au-input', placeholder: 'https://api.github.com', value: ghForm.apiBaseUrl, onChange: (e) => setGhForm((f) => ({ ...f, apiBaseUrl: e.target.value })) }),
                ),
              ),
            ),

            // Diagnostic result terminal/card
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
                      { className: 'au-pills-row' },
                      ghTestResult.githubLogin ? h('span', { className: 'au-pill au-pill-brand' }, `GitHub: @${ghTestResult.githubLogin}`) : null,
                      ghTestResult.tokenType ? h('span', { className: 'au-pill' }, `Token 类型: ${ghTestResult.tokenType}`) : null,
                      ghTestResult.isPrivate === true ? h('span', { className: 'au-pill au-pill-ok' }, '仓库可见性: Private 私库') : null,
                      ghTestResult.isPrivate === false ? h('span', { className: 'au-pill au-pill-err' }, '仓库可见性: Public 公开库（已拦截）') : null,
                      ghTestResult.repoExists === false ? h('span', { className: 'au-pill au-pill-warn' }, '仓库尚未创建') : null,
                      ghTestResult.remoteFileExists ? h('span', { className: 'au-pill au-pill-purple' }, `远端已有密文 (v${ghTestResult.remoteHeader?.version || '?'} · rev ${ghTestResult.remoteHeader?.revision ?? '?'})`) : null,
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
              h('button', { type: 'button', className: 'au-btn', disabled: busy || !ghForm.repoUrl, onClick: () => handleSaveGitHubConfig('pull') }, '保存并从私库拉取解密'),
              h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !ghForm.repoUrl, onClick: () => handleSaveGitHubConfig('sync') }, busy ? '处理中...' : '保存并加密同步到私库'),
            ),
          ),
        );
      };

      const renderSshTab = () => h(
        'div',
        { className: 'au-card' },
        h(
          'div',
          { className: 'au-toolbar' },
          h(
            'div',
            { className: 'au-filter-group' },
            h('input', {
              type: 'search',
              className: 'au-input au-search',
              placeholder: '搜索名称 / IP / 用户 / 标签...',
              value: sshQuery,
              onChange: (e) => setSshQuery(e.target.value),
            }),
          ),
          h(
            'div',
            { className: 'au-actions' },
            h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: openImportSshConfig }, '从 ~/.ssh/config 导入'),
            h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: () => setSshModal(emptySshForm()) }, '+ 新增 SSH 主机'),
          ),
        ),
        renderProbeTerminal(),
        filteredSsh.length === 0
          ? h('div', { className: 'au-empty' }, '暂无 SSH 云服务器记录。点击「新增 SSH 主机」、从本地 ~/.ssh/config 导入，或从 GitHub 私有仓库拉取已同步的加密凭据。')
          : h(
              'div',
              { className: 'au-list' },
              filteredSsh.map((item) => h(
                'div',
                { key: item.id, className: 'au-item' },
                h(
                  'div',
                  { className: 'au-item-main' },
                  h(
                    'div',
                    { className: 'au-item-title-row' },
                    h('span', { className: 'au-item-name' }, item.name),
                    item.isDefault ? h('span', { className: 'au-pill au-pill-brand' }, '默认') : null,
                    item.lastTestOk === true
                      ? h('span', { className: 'au-pill au-pill-ok' }, '连通正常')
                      : (item.lastTestOk === false ? h('span', { className: 'au-pill au-pill-err' }, '上次测试失败') : null),
                  ),
                  h('div', { className: 'au-mono' }, `${item.user}@${item.host}:${item.port}`),
                  h(
                    'div',
                    { className: 'au-pills-row' },
                    item.hasPrivateKey ? h('span', { className: 'au-pill au-pill-purple' }, '托管私钥') : null,
                    item.hasKeyPath ? h('span', { className: 'au-pill' }, `密钥路径: ${item.keyPath}`) : null,
                    item.hasPassword ? h('span', { className: 'au-pill' }, 'SSH 密码') : null,
                    item.hasSudoPassword ? h('span', { className: 'au-pill' }, 'Sudo 密码') : null,
                    item.useAgent ? h('span', { className: 'au-pill' }, 'SSH Agent') : null,
                    ...(item.tags || []).map((t) => h('span', { key: t, className: 'au-pill' }, `#${t}`)),
                    item.allowedConsumers?.length > 0
                      ? h('span', { className: 'au-pill au-pill-warn' }, `仅限: ${item.allowedConsumers.join(', ')}`)
                      : h('span', { className: 'au-pill' }, '所有插件可选'),
                  ),
                  item.lastTestSummary || item.note
                    ? h('div', { className: 'au-sub' }, [item.lastTestSummary, item.note].filter(Boolean).join(' · '))
                    : null,
                ),
                h(
                  'div',
                  { className: 'au-item-ops' },
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => testSavedSsh(item) }, '测试连通'),
                  !item.isDefault
                    ? h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setDefaultSsh(item) }, '设为默认')
                    : null,
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => setSshModal(emptySshForm(item)) }, '编辑'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => deleteSsh(item) }, '删除'),
                ),
              )),
            ),
      );

      const renderAccountsTab = () => h(
        'div',
        { className: 'au-card' },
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
          { className: 'au-hint' },
          '跨插件匹配规则：消费插件会按自身登录所需字段（例如服务端地址 + 用户名 + 密码）自动筛选。所有账号与密码均强加密存储在 GitHub 私有仓库中，永不明文落盘或传给浏览器。',
        ),
        filteredAccounts.length === 0
          ? h('div', { className: 'au-empty' }, '暂无通用账号条目。可录入多个 RustDesk、FRP Hub 或通用服务端账号供插件随时切换登录。')
          : h(
              'div',
              { className: 'au-list' },
              filteredAccounts.map((item) => h(
                'div',
                { key: item.id, className: 'au-item' },
                h(
                  'div',
                  { className: 'au-item-main' },
                  h(
                    'div',
                    { className: 'au-item-title-row' },
                    h('span', { className: 'au-item-name' }, item.name),
                    h('span', { className: 'au-pill au-pill-brand' }, item.service),
                    item.isDefault ? h('span', { className: 'au-pill au-pill-ok' }, '默认') : null,
                  ),
                  h('div', { className: 'au-mono' }, [item.username || '(无用户名)', item.endpoint || '(无服务端地址)'].join(' @ ')),
                  h(
                    'div',
                    { className: 'au-pills-row' },
                    (item.fieldsPresent || []).map((f) => h('span', { key: f, className: 'au-pill au-pill-purple' }, f)),
                    ...(item.tags || []).map((t) => h('span', { key: t, className: 'au-pill' }, `#${t}`)),
                    item.allowedConsumers?.length > 0
                      ? h('span', { className: 'au-pill au-pill-warn' }, `仅限: ${item.allowedConsumers.join(', ')}`)
                      : h('span', { className: 'au-pill' }, '所有插件可选'),
                  ),
                  item.note ? h('div', { className: 'au-sub' }, item.note) : null,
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
        const unportableEntries = sortedProfiles.flatMap((prof) =>
          (prof.plugins || []).filter((pl) => !pl.portable).map((pl) => ({ prof, pl })),
        );
        const localRefs = envLocal?.credentialRefs || [];

        const totalPlugins = profiles.reduce((s, p) => s + (p.pluginsCount || 0), 0);
        const totalPortable = profiles.reduce((s, p) => s + (p.portableCount || 0), 0);
        const totalLocalOnly = profiles.reduce((s, p) => s + (p.localOnlyCount || 0), 0);
        const totalPatches = profiles.filter((p) => p.hasCordisPatch).length;

        const PROFILE_LABELS = {
          web: '网页版工作台',
          tui: '终端界面',
          headless: '无头后台模式',
          acp: 'ACP 协议模式',
          cli: '命令行模式',
          default: '默认运行环境',
        };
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

        const renderStatusPill = (st) => {
          if (st === 'install' || st === 'new') return h('span', { className: 'au-pill au-pill-brand' }, st === 'install' ? '待安装' : '新增');
          if (st === 'update' || st === 'changed') return h('span', { className: 'au-pill au-pill-warn' }, st === 'update' ? '待更新' : '有变更');
          if (st === 'installed' || st === 'same') return h('span', { className: 'au-pill au-pill-ok' }, st === 'installed' ? '已安装' : '与本机一致');
          if (st === 'unportable') return h('span', { className: 'au-pill au-pill-err' }, '仅本地无远端');
          return h('span', { className: 'au-pill' }, st || '-');
        };

        const renderPluginBadge = (pl) => {
          if (!pl.portable) return h('span', { className: 'au-pill au-pill-err' }, '缺远端');
          if (pl.kind === 'git') return h('span', { className: 'au-pill au-pill-purple' }, 'Git 同步');
          if (pl.kind === 'npm') return h('span', { className: 'au-pill au-pill-ok' }, 'npm 安装');
          return h('span', { className: 'au-pill au-pill-brand' }, '远端安装');
        };

        const formatPluginSourceDetail = (pl) => {
          if (!pl.portable) return '需补充仓库地址';
          if (pl.kind === 'git') {
            const parts = [];
            if (pl.commit) parts.push(`提交 ${pl.commit.slice(0, 7)}`);
            if (pl.subdir) parts.push(`子目录 ${pl.subdir}`);
            return parts.join(' · ') || 'Git 仓库';
          }
          if (pl.kind === 'npm') return `版本 v${String(pl.version || pl.spec || '').replace(/^v/i, '')}`;
          return pl.spec || '远端源';
        };

        return h(
          'div',
          { className: 'au-list' },
          // Bootstrap guide for fresh machine
          h(
            'div',
            { className: 'au-card' },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, '新电脑一键恢复引导（3 步迁移整套 DSH 环境）'),
              h('span', { className: 'au-pill au-pill-purple' }, '分片强加密 · 插件清单 + 配置文件分离存储'),
            ),
            h('div', { className: 'au-sub' }, '1) 新机安装好 DSH → 2) 运行下方一行命令安装凭据中心 → 3) 无需登录，直接配置同一个 GitHub 私有仓库、Token 与加密口令，点击下方「拉取私库并预览恢复差异」即可一键装回全部插件、配置与 API 密钥。'),
            h(
              'div',
              { className: 'au-input-row' },
              h('div', { className: 'au-code-box' }, envBootstrapCmd),
              h('button', { type: 'button', className: 'au-btn', onClick: () => copyText(envBootstrapCmd, '引导安装命令') }, '复制命令'),
            ),
          ),

          // Local DSH environment snapshot & Push to private repo
          h(
            'div',
            { className: 'au-card' },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, '本机 DSH 环境快照（加密推送至私有仓库）'),
              h(
                'div',
                { className: 'au-actions' },
                envSyncState?.lastPushAt
                  ? h('span', { className: 'au-pill au-pill-ok' }, `上次推送：${formatTime(envSyncState.lastPushAt)}`)
                  : null,
                h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy || envLoading, onClick: () => loadEnvInspect() }, envLoading ? '扫描中...' : '重新扫描本机'),
              ),
            ),
            envLoading && !envLocal
              ? h('div', { className: 'au-empty' }, '正在扫描本机 DSH 运行环境、已装插件与配置文件...')
              : h(
                  'div',
                  { className: 'au-list' },
                  // 4-column high-level Chinese overview strip
                  h(
                    'div',
                    { className: 'au-env-metrics' },
                    h(
                      'div',
                      { className: 'au-env-metric' },
                      h('div', { className: 'au-env-metric-label' }, '已扫描插件'),
                      h('div', { className: 'au-env-metric-val' }, `${totalPlugins} 个`),
                      h('div', { className: 'au-env-metric-sub' }, totalLocalOnly > 0 ? `可恢复 ${totalPortable} · 缺远端 ${totalLocalOnly}` : `全部 ${totalPortable} 个可跨机恢复`),
                    ),
                    h(
                      'div',
                      { className: 'au-env-metric' },
                      h('div', { className: 'au-env-metric-label' }, '运行环境'),
                      h('div', { className: 'au-env-metric-val' }, `${profiles.length} 个`),
                      h('div', { className: 'au-env-metric-sub' }, `含自定义插件 ${activeProfiles.length} · 仅内置 ${builtinOnlyProfiles.length}`),
                    ),
                    h(
                      'div',
                      { className: 'au-env-metric' },
                      h('div', { className: 'au-env-metric-label' }, '配置文件'),
                      h('div', { className: 'au-env-metric-val' }, `${(envLocal?.hasSettingsYaml ? 1 : 0) + totalPatches} 份`),
                      h('div', { className: 'au-env-metric-sub' }, envLocal?.hasSettingsYaml ? `全局设置 (${formatBytesZh(envLocal.settingsYamlBytes)}) + ${totalPatches} 份环境补丁` : `${totalPatches} 份环境补丁`),
                    ),
                    h(
                      'div',
                      { className: 'au-env-metric' },
                      h('div', { className: 'au-env-metric-label' }, 'API 密钥引用'),
                      h('div', { className: 'au-env-metric-val' }, `${localRefs.length} 项`),
                      h('div', { className: 'au-env-metric-sub' }, '仅同步密钥引用，不含本机登录态'),
                    ),
                  ),

                  // Step 1: Select what to sync (clear Chinese cards)
                  h('div', { className: 'au-section-head' }, h('span', null, '一、选择要加密同步的内容')),
                  h(
                    'div',
                    { className: 'au-check-list' },
                    h(
                      'label',
                      { className: `au-option-card ${envPushOpts.includePlugins ? 'au-option-card-on' : ''}` },
                      h('input', {
                        type: 'checkbox',
                        checked: envPushOpts.includePlugins,
                        onChange: (e) => setEnvPushOpts((o) => ({ ...o, includePlugins: e.target.checked })),
                      }),
                      h(
                        'div',
                        { className: 'au-option-body' },
                        h(
                          'div',
                          { className: 'au-option-top' },
                          h('span', { className: 'au-option-title' }, '已安装插件清单'),
                          h('span', { className: 'au-pill au-pill-brand' }, `共 ${totalPlugins} 个（可恢复 ${totalPortable} 个）`),
                        ),
                        h('div', { className: 'au-sub' }, '自动解析各插件的 Git 仓库地址、提交记录或 npm 版本号，新电脑一键重新拉取安装（不上传依赖包体积）。'),
                      ),
                    ),
                    h(
                      'label',
                      { className: `au-option-card ${envPushOpts.includeConfigs ? 'au-option-card-on' : ''}` },
                      h('input', {
                        type: 'checkbox',
                        checked: envPushOpts.includeConfigs,
                        onChange: (e) => setEnvPushOpts((o) => ({ ...o, includeConfigs: e.target.checked })),
                      }),
                      h(
                        'div',
                        { className: 'au-option-body' },
                        h(
                          'div',
                          { className: 'au-option-top' },
                          h('span', { className: 'au-option-title' }, '全局设置与各环境配置'),
                          h('span', { className: 'au-pill' }, `${envLocal?.hasSettingsYaml ? '全局设置 + ' : ''}${totalPatches} 份环境配置`),
                        ),
                        h('div', { className: 'au-sub' }, '同步全局设置（settings.yaml）与各环境补丁（cordis.patch.yml），自动剔除仅限本机的 Orca 绝对路径。'),
                      ),
                    ),
                    h(
                      'label',
                      { className: `au-option-card ${envPushOpts.includeCredentialRefs ? 'au-option-card-on' : ''}` },
                      h('input', {
                        type: 'checkbox',
                        checked: envPushOpts.includeCredentialRefs,
                        onChange: (e) => setEnvPushOpts((o) => ({ ...o, includeCredentialRefs: e.target.checked })),
                      }),
                      h(
                        'div',
                        { className: 'au-option-body' },
                        h(
                          'div',
                          { className: 'au-option-top' },
                          h('span', { className: 'au-option-title' }, 'API 密钥引用'),
                          h('span', { className: 'au-pill au-pill-ok' }, `${localRefs.length} 项 · 严禁同步本机登录态`),
                        ),
                        h('div', { className: 'au-sub' }, '仅加密同步 .credentials.yaml 中的 API 密钥引用（refs），严格排除本机 DSH 登录凭证、Cookie 与设备 ID。'),
                      ),
                    ),
                  ),

                  // Step 2: Per-environment plugin inventory
                  h(
                    'div',
                    { className: 'au-section-head' },
                    h('span', null, '二、按运行环境查看已装插件与配置'),
                    envLocal?.sourceHost ? h('span', { className: 'au-pill' }, `当前主机：${envLocal.sourceHost}`) : null,
                  ),
                  sortedProfiles.length === 0
                    ? h('div', { className: 'au-empty' }, '未在本机 ~/.dsh/profiles 下扫描到运行环境')
                    : h(
                        'div',
                        { className: 'au-list' },
                        activeProfiles.map((prof) => {
                          const orderedPlugins = [...(prof.plugins || [])].sort((a, b) => {
                            const ap = a.portable ? 0 : 1;
                            const bp = b.portable ? 0 : 1;
                            if (ap !== bp) return ap - bp;
                            return String(a.displayName || a.name || '').localeCompare(String(b.displayName || b.name || ''), 'zh-Hans-CN');
                          });
                          return h(
                            'div',
                            { key: prof.name, className: 'au-item' },
                            h(
                              'div',
                              { className: 'au-item-main' },
                              h(
                                'div',
                                { className: 'au-profile-head' },
                                h('span', { className: 'au-item-name' }, formatProfileLabel(prof.name)),
                                h(
                                  'div',
                                  { className: 'au-pills-row' },
                                  h('span', { className: 'au-pill au-pill-brand' }, `启用组件 ${prof.bundlesCount}`),
                                  h('span', { className: 'au-pill au-pill-ok' }, `可跨机恢复 ${prof.portableCount}`),
                                  prof.localOnlyCount > 0 ? h('span', { className: 'au-pill au-pill-err' }, `缺远端 ${prof.localOnlyCount}`) : null,
                                  prof.hasCordisPatch ? h('span', { className: 'au-pill' }, `环境配置 ${formatBytesZh(prof.cordisPatchBytes)}`) : null,
                                ),
                              ),
                              h(
                                'div',
                                { className: 'au-plugin-grid' },
                                orderedPlugins.map((pl) => h(
                                  'div',
                                  {
                                    key: pl.name,
                                    className: `au-plugin-tile ${pl.portable ? '' : 'au-plugin-tile-warn'}`,
                                    title: [pl.displayName, pl.name, pl.description, pl.gitUrl || pl.spec || pl.warning].filter(Boolean).join('\n'),
                                  },
                                  h(
                                    'div',
                                    { className: 'au-plugin-top' },
                                    h('span', { className: 'au-plugin-name' }, pl.displayName || pl.name),
                                    h(
                                      'div',
                                      { className: 'au-pills-row' },
                                      !pl.enabledInBundles ? h('span', { className: 'au-pill' }, '未启用') : null,
                                      renderPluginBadge(pl),
                                    ),
                                  ),
                                  h(
                                    'div',
                                    { className: 'au-plugin-meta' },
                                    h('span', { className: 'au-plugin-pkg' }, pl.name),
                                    h('span', { className: 'au-plugin-src' }, formatPluginSourceDetail(pl)),
                                  ),
                                )),
                              ),
                            ),
                          );
                        }),
                        builtinOnlyProfiles.length > 0
                          ? h(
                              React.Fragment,
                              null,
                              h('div', { className: 'au-section-head' }, h('span', null, '仅含官方内置组件的环境（仅同步配置文件，无需安装第三方插件）')),
                              h(
                                'div',
                                { className: 'au-profile-compact-grid' },
                                builtinOnlyProfiles.map((prof) => h(
                                  'div',
                                  { key: prof.name, className: 'au-item' },
                                  h(
                                    'div',
                                    { className: 'au-item-main' },
                                    h(
                                      'div',
                                      { className: 'au-profile-head' },
                                      h('span', { className: 'au-item-name' }, formatProfileLabel(prof.name)),
                                      h(
                                        'div',
                                        { className: 'au-pills-row' },
                                        h('span', { className: 'au-pill au-pill-brand' }, `内置组件 ${prof.bundlesCount}`),
                                        prof.hasCordisPatch ? h('span', { className: 'au-pill' }, `配置 ${formatBytesZh(prof.cordisPatchBytes)}`) : null,
                                      ),
                                    ),
                                    h('div', { className: 'au-sub' }, '仅含官方内置组件，无额外安装插件'),
                                  ),
                                )),
                              ),
                            )
                          : null,
                      ),
                  unportableEntries.length > 0
                    ? h(
                        'div',
                        { className: 'au-subpanel au-subpanel-warn' },
                        h(
                          'div',
                          { className: 'au-profile-head' },
                          h('span', { className: 'au-item-name' }, '补充缺失的 Git 仓库地址（可选）'),
                          h('span', { className: 'au-pill au-pill-warn' }, `${unportableEntries.length} 个仅本地插件`),
                        ),
                        h('div', { className: 'au-sub' }, '以下插件当前以本地目录软链安装且未关联 Git 远端；填入其 Git 仓库地址后即可随快照在新电脑自动安装，留空则恢复时自动跳过。'),
                        h(
                          'div',
                          { className: 'au-list' },
                          unportableEntries.map(({ prof, pl }) => h(
                            'div',
                            { key: `${prof.name}:${pl.name}`, className: 'au-field' },
                            h(
                              'label',
                              { className: 'au-label' },
                              h('span', null, `${pl.displayName ? `${pl.displayName} · ` : ''}${pl.name}`),
                              h('span', { className: 'au-pill' }, formatProfileLabel(prof.name)),
                            ),
                            h('input', {
                              className: 'au-input',
                              placeholder: 'https://github.com/owner/repo.git',
                              value: envPushOpts.sourceOverrides?.[pl.name] || '',
                              onChange: (e) => setEnvPushOpts((o) => ({
                                ...o,
                                sourceOverrides: { ...(o.sourceOverrides || {}), [pl.name]: e.target.value },
                              })),
                            }),
                          )),
                        ),
                      )
                    : null,
                  localRefs.length > 0
                    ? h(
                        'div',
                        { className: 'au-subpanel' },
                        h(
                          'div',
                          { className: 'au-profile-head' },
                          h('span', { className: 'au-item-name' }, '三、待同步的 API 密钥引用（已脱敏展示）'),
                          h('span', { className: 'au-pill au-pill-ok' }, `共 ${localRefs.length} 项`),
                        ),
                        h(
                          'div',
                          { className: 'au-ref-grid' },
                          localRefs.map((r) => h(
                            'div',
                            { key: r.key, className: 'au-ref-tile' },
                            h('span', { className: 'au-plugin-pkg', title: r.key }, r.key),
                            h('span', { className: 'au-pill' }, r.masked),
                          )),
                        ),
                      )
                    : null,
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
                      busy ? '加密推送中...' : '强加密推送本机环境到 GitHub 私库',
                    ),
                    !ghReady
                      ? h('button', { type: 'button', className: 'au-btn', onClick: () => setTab('github') }, '先配置 GitHub 私库')
                      : null,
                  ),
                ),
          ),

          // Pull Dry-Run Preview & One-Click Restore
          h(
            'div',
            { className: 'au-card' },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, '从 GitHub 私有仓库拉取并一键恢复（先预览差异 + 自动备份）'),
              h(
                'button',
                { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !ghReady, onClick: handlePreviewRestore },
                busy ? '拉取中...' : '拉取私库并预览恢复差异',
              ),
            ),
            !restorePlan
              ? h('div', { className: 'au-empty' }, '点击右上角「拉取私库并预览恢复差异」即可对比云端与本机插件、配置和 API 密钥的差异；确认勾选后再执行一键恢复。')
              : h(
                  'div',
                  { className: 'au-list' },
                  h(
                    'div',
                    { className: 'au-banner au-banner-ok' },
                    h(
                      'div',
                      { className: 'au-banner-text' },
                      h('div', { className: 'au-banner-title' }, `云端环境快照就绪 · 来源主机：${restorePlan.sourceHost || '未知'} (${restorePlan.sourcePlatform || '-'})`),
                      h('div', { className: 'au-sub' }, `快照时间：${formatTime(restorePlan.capturedAt)} · 恢复前会自动将本机现有 DSH 配置快照备份，支持随时回滚。`),
                    ),
                  ),
                  h(
                    'div',
                    { className: 'au-check-grid' },
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: restoreOpts.restorePlugins, onChange: (e) => setRestoreOpts((o) => ({ ...o, restorePlugins: e.target.checked })) }), h('span', null, '恢复已勾选插件')),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: restoreOpts.restoreConfigs, onChange: (e) => setRestoreOpts((o) => ({ ...o, restoreConfigs: e.target.checked })) }), h('span', null, '恢复各运行环境补丁配置')),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: restoreOpts.restoreSettingsYaml, onChange: (e) => setRestoreOpts((o) => ({ ...o, restoreSettingsYaml: e.target.checked })) }), h('span', null, `恢复全局设置（${formatConfigStatusZh(restorePlan.settingsYaml?.status)}）`)),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: restoreOpts.restoreCredentialRefs, onChange: (e) => setRestoreOpts((o) => ({ ...o, restoreCredentialRefs: e.target.checked })) }), h('span', null, '恢复已勾选 API 密钥引用')),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: restoreOpts.pinCommits, onChange: (e) => setRestoreOpts((o) => ({ ...o, pinCommits: e.target.checked })) }), h('span', null, '锁定源机 Git 提交版本（防漂移，推荐）')),
                  ),
                  // Per-profile plugins diff list
                  [...(restorePlan.profiles || [])].sort((a, b) => {
                    const aHas = (a.plugins || []).length > 0 ? 1 : 0;
                    const bHas = (b.plugins || []).length > 0 ? 1 : 0;
                    if (aHas !== bHas) return bHas - aHas;
                    if (a.name === 'web' && b.name !== 'web') return -1;
                    if (b.name === 'web' && a.name !== 'web') return 1;
                    return String(a.name || '').localeCompare(String(b.name || ''));
                  }).map((prof) => h(
                    'div',
                    { key: prof.name, className: 'au-item' },
                    h(
                      'div',
                      { className: 'au-item-main' },
                      h(
                        'div',
                        { className: 'au-profile-head' },
                        h('span', { className: 'au-item-name' }, formatProfileLabel(prof.name)),
                        prof.cordisPatch?.status !== 'absent'
                          ? h('span', { className: 'au-pill' }, `环境配置：${formatConfigStatusZh(prof.cordisPatch.status)}`)
                          : null,
                      ),
                      (prof.plugins || []).length === 0
                        ? h('div', { className: 'au-sub' }, '无第三方插件条目')
                        : h(
                            'div',
                            { className: 'au-list' },
                            prof.plugins.map((pl) => {
                              const composite = `${prof.name}:${pl.name}`;
                              const checked = restoreOpts.selectedPlugins.includes(composite);
                              return h(
                                'label',
                                { key: composite, className: 'au-diff-row' },
                                h('input', {
                                  type: 'checkbox',
                                  disabled: !pl.portable || !restoreOpts.restorePlugins,
                                  checked,
                                  onChange: () => toggleRestorePlugin(composite),
                                }),
                                h(
                                  'div',
                                  { className: 'au-diff-main' },
                                  h(
                                    'div',
                                    { className: 'au-item-title-row' },
                                    h('strong', null, pl.displayName || pl.name),
                                    pl.displayName ? h('span', { className: 'au-mono' }, pl.name) : null,
                                    renderStatusPill(pl.status),
                                    pl.isSelf ? h('span', { className: 'au-pill' }, '当前运行插件，默认跳过') : null,
                                  ),
                                  h('span', { className: 'au-mono' }, pl.gitUrl ? `${pl.gitUrl}${pl.subdir ? ` (${pl.subdir})` : ''}${pl.commit ? ` @ ${pl.commit.slice(0, 7)}` : ''}` : (pl.spec || pl.warning || '')),
                                ),
                              );
                            }),
                          ),
                    ),
                  )),
                  // Credential refs diff list
                  (restorePlan.credentialRefs || []).length > 0
                    ? h(
                        'div',
                        { className: 'au-item' },
                        h(
                          'div',
                          { className: 'au-item-main' },
                          h('div', { className: 'au-item-name' }, 'API 密钥引用（~/.dsh/.credentials.yaml）'),
                          h(
                            'div',
                            { className: 'au-list' },
                            restorePlan.credentialRefs.map((ref) => h(
                              'label',
                              { key: ref.key, className: 'au-diff-row' },
                              h('input', {
                                type: 'checkbox',
                                disabled: !restoreOpts.restoreCredentialRefs,
                                checked: restoreOpts.selectedRefKeys.includes(ref.key),
                                onChange: () => toggleRestoreRef(ref.key),
                              }),
                              h(
                                'div',
                                { className: 'au-item-title-row' },
                                h('span', { className: 'au-mono' }, ref.key),
                                h('span', { className: 'au-pill' }, ref.masked),
                                renderStatusPill(ref.status),
                              ),
                            )),
                          ),
                        ),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-actions' },
                    h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy, onClick: handleExecuteRestore }, busy ? '恢复执行中...' : '自动备份本机并一键恢复所选模块'),
                    h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => setRestorePlan(null) }, '收起预览'),
                  ),
                ),

            // Execution step log terminal
            restoreLog
              ? h(
                  'div',
                  { className: 'au-term' },
                  h(
                    'div',
                    { className: 'au-term-bar' },
                    h(
                      'span',
                      { className: 'au-term-dots' },
                      h('span', { className: 'au-term-dot-r' }),
                      h('span', { className: 'au-term-dot-y' }),
                      h('span', { className: 'au-term-dot-g' }),
                      h('span', null, `恢复执行日志 · 备份 ID: ${restoreLog.backupId}`),
                    ),
                    h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setRestoreLog(null) }, '收起'),
                  ),
                  h(
                    'pre',
                    { className: 'au-term-body' },
                    [
                      ...(restoreLog.steps || []).map((s) => `[${String(s.status || '').toUpperCase()}] (${s.profile}/${s.kind}) ${s.target} — ${s.message}`),
                      restoreLog.restartRecommended ? '\n提示：已变更插件或 Profile 配置，建议重启 DSH Web 使新插件与补丁完全生效。' : '',
                    ].filter(Boolean).join('\n'),
                  ),
                )
              : null,
          ),

          // Backup history & 1-click rollback
          envBackups.length > 0
            ? h(
                'div',
                { className: 'au-card' },
                h('h3', { className: 'au-card-title' }, '本机恢复前备份与一键回滚'),
                h(
                  'div',
                  { className: 'au-list' },
                  envBackups.slice(0, 8).map((bk) => h(
                    'div',
                    { key: bk.id, className: 'au-item' },
                    h(
                      'div',
                      { className: 'au-item-main' },
                      h('div', { className: 'au-item-name' }, bk.id),
                      h('div', { className: 'au-sub' }, `${formatTime(bk.createdAt)} · 已备份 ${bk.fileCount} 个文件：${(bk.files || []).join(', ')}`),
                    ),
                    h(
                      'div',
                      { className: 'au-item-ops' },
                      h('button', { type: 'button', className: 'au-btn au-btn-xs au-btn-danger', disabled: busy, onClick: () => handleRollbackBackup(bk.id) }, '回滚到此快照'),
                    ),
                  )),
                ),
              )
            : null,
        );
      };

      const renderSecurityTab = () => h(
        'div',
        { className: 'au-list' },
        h(
          'div',
          { className: 'au-policy-grid' },
          h(
            'form',
            { className: 'au-card', onSubmit: savePolicy },
            h('h3', { className: 'au-card-title' }, '跨插件注入安全策略'),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '空闲自动暂停注入（分钟，0 = 持续保持不自动暂停）'),
              h('input', {
                type: 'number',
                min: 0,
                max: 1440,
                className: 'au-input',
                value: policyDraft.autoLockMinutes,
                onChange: (e) => setPolicyDraft((p) => ({ ...p, autoLockMinutes: Math.max(0, Number(e.target.value) || 0) })),
              }),
            ),
            h(
              'label',
              { className: 'au-check-row' },
              h('input', {
                type: 'checkbox',
                checked: policyDraft.lockOnIdle,
                onChange: (e) => setPolicyDraft((p) => ({ ...p, lockOnIdle: e.target.checked })),
              }),
              '活跃调用自动续期（仅在设置定时暂停时生效）',
            ),
            h(
              'label',
              { className: 'au-check-row' },
              h('input', {
                type: 'checkbox',
                checked: policyDraft.allowAgentResolve,
                onChange: (e) => setPolicyDraft((p) => ({ ...p, allowAgentResolve: e.target.checked })),
              }),
              '允许 Agent 工具直接请求注入机密（默认关闭，高风险）',
            ),
            h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, '保存策略'),
          ),
          h(
            'form',
            { className: 'au-card', onSubmit: handleRotatePassphrase },
            h(
              'div',
              { className: 'au-card-head' },
              h('h3', { className: 'au-card-title' }, '轮换仓库强加密口令'),
              h('button', { type: 'button', className: 'au-btn au-btn-xs', disabled: busy, onClick: () => handleGeneratePassphrase('rotate') }, '随机生成'),
            ),
            h('div', { className: 'au-sub' }, '更换新口令后将使用全新的 32 字节盐值、scrypt (N=65536) 与 AES-256-GCM 重新加密凭据库，并自动推送更新到 GitHub 私有仓库。'),
            h(
              'div',
              { className: 'au-field' },
              h(
                'label',
                { className: 'au-label' },
                h('span', null, '新强加密口令（至少 8 位）'),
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
            h('button', { type: 'submit', className: 'au-btn', disabled: busy }, '轮换口令并重加密同步'),
          ),
        ),

        // Legacy v1 vault migration card (only shown when old ~/.dsh-auth/vault.enc.json exists)
        legacyVault?.available
          ? h(
              'form',
              { className: 'au-card', onSubmit: handleImportLegacyVault },
              h('h3', { className: 'au-card-title' }, '迁移旧版主密码凭据库'),
              h('div', { className: 'au-sub' }, `检测到本机存在旧版主密码加密文件（v${legacyVault.version || 1}，更新于 ${formatTime(legacyVault.updatedAt)}）。输入旧主密码即可一次性解密并合并导入当前 GitHub 私库中。`),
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

        // Audit table
        h(
          'div',
          { className: 'au-card' },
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
                      h('td', { className: 'au-mono' }, formatTime(row.ts)),
                      h('td', { className: 'au-mono' }, row.action),
                      h('td', null, row.consumer),
                      h('td', null, row.purpose || '-'),
                      h('td', null, row.profileName || row.profileId || '-'),
                      h(
                        'td',
                        null,
                        row.ok
                          ? h('span', { className: 'au-pill au-pill-ok' }, '允许')
                          : h('span', { className: 'au-pill au-pill-err' }, row.errorCode || '拒绝'),
                      ),
                    )),
                  ),
                ),
              ),
        ),
      );

      return h(
        'div',
        { className: 'au-root' },
        h(
          'div',
          { className: 'au-wrap' },
          h(
            'div',
            { className: 'au-header' },
            h(
              'div',
              { className: 'au-brand-box' },
              h('div', { className: 'au-logo' }, h(ShieldSvg, { size: 22 })),
              h(
                'div',
                null,
                h('h1', { className: 'au-title' }, '凭据与鉴权中心'),
                h('p', { className: 'au-sub' }, '免登录直入 · 配置 GitHub 私有仓库强加密同步（scrypt + AES-256-GCM）· 跨插件安全注入与环境一键恢复'),
              ),
            ),
            h(
              'div',
              { className: 'au-actions' },
              status?.unlocked
                ? h('span', { className: 'au-pill au-pill-ok' }, h('span', { className: 'au-dot au-dot-ok' }), githubSync?.ready ? `GitHub 私库已连 · ${formatRemaining(status.expiresAt, nowMs)}` : `服务运行中 · 待配置 GitHub`)
                : h('span', { className: 'au-pill au-pill-warn' }, h('span', { className: 'au-dot au-dot-warn' }), '注入已暂停'),
              status?.unlocked && githubSync?.ready
                ? h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => handleGitHubSync('sync') }, '同步 GitHub')
                : null,
              h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => loadOverview() }, '刷新'),
              status?.unlocked
                ? h('button', { type: 'button', className: 'au-btn au-btn-danger', disabled: busy, onClick: handleLock }, '暂停注入')
                : null,
            ),
          ),

          loading
            ? h('div', { className: 'au-empty' }, '正在加载凭据中心与 GitHub 同步状态...')
            : (!status?.unlocked
              ? renderPausedCard()
              : h(
                  React.Fragment,
                  null,
                  !githubSync?.ready
                    ? h(
                        'div',
                        { className: 'au-banner au-banner-warn' },
                        h(
                          'div',
                          { className: 'au-banner-text' },
                          h('div', { className: 'au-banner-title' }, '只需配置好 GitHub 私有仓库、Token 与加密口令即可启用云端强加密同步'),
                          h('div', { className: 'au-sub' }, '无需任何额外账号登录。配置私有仓库后，您的所有 SSH 服务器、通用账号与 DSH 环境快照都会自动强加密保存在私有 GitHub 仓库中。'),
                        ),
                        tab !== 'github'
                          ? h('button', { type: 'button', className: 'au-btn au-btn-primary au-btn-xs', onClick: () => setTab('github') }, '前往配置 GitHub 私库')
                          : null,
                      )
                    : null,
                  h(
                    'div',
                    { className: 'au-stats' },
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, h('span', { className: `au-dot ${githubSync?.ready ? 'au-dot-ok' : 'au-dot-warn'}` }), 'GitHub 私库存储'),
                      h('div', { className: 'au-stat-val' }, githubSync?.ready ? `${githubSync.owner}/${githubSync.repo}` : '待配置'),
                      h('div', { className: 'au-stat-sub' }, githubSync?.ready ? `AES-256-GCM · rev ${githubSync.remoteRevision}` : '填写私库、Token 与口令即可启用'),
                    ),
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, h('span', { className: 'au-dot au-dot-ok' }), '跨插件注入服务'),
                      h('div', { className: 'au-stat-val' }, '运行中'),
                      h('div', { className: 'au-stat-sub' }, `${formatRemaining(status.expiresAt, nowMs)} · wgqAuth v1`),
                    ),
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, 'SSH 云服务器'),
                      h('div', { className: 'au-stat-val' }, `${sshHosts.length} 台`),
                      h('div', { className: 'au-stat-sub' }, `最近测试通过 ${testedOkCount} 台`),
                    ),
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, '通用账号条目'),
                      h('div', { className: 'au-stat-val' }, `${accounts.length} 个`),
                      h('div', { className: 'au-stat-sub' }, status.policy?.allowAgentResolve ? '已放行 Agent 解析' : 'Agent 解析已拦截'),
                    ),
                  ),
                  h(
                    'div',
                    { className: 'au-tabs' },
                    h('button', { type: 'button', className: `au-tab ${tab === 'ssh' ? 'au-tab-active' : ''}`, onClick: () => setTab('ssh') }, `SSH 服务器 (${sshHosts.length})`),
                    h('button', { type: 'button', className: `au-tab ${tab === 'accounts' ? 'au-tab-active' : ''}`, onClick: () => setTab('accounts') }, `通用账号 (${accounts.length})`),
                    h('button', { type: 'button', className: `au-tab ${tab === 'github' ? 'au-tab-active' : ''}`, onClick: () => setTab('github') }, githubSync?.ready ? 'GitHub 私库同步 ✓' : 'GitHub 私库同步'),
                    h('button', { type: 'button', className: `au-tab ${tab === 'env' ? 'au-tab-active' : ''}`, onClick: () => setTab('env') }, '环境一键恢复'),
                    h('button', { type: 'button', className: `au-tab ${tab === 'security' ? 'au-tab-active' : ''}`, onClick: () => setTab('security') }, '安全与审计'),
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
                { className: 'au-modal', onSubmit: saveSshHost },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, sshModal.id ? '编辑 SSH 服务器' : '新增 SSH 服务器'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setSshModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body' },
                  h(
                    'div',
                    { className: 'au-form-grid' },
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '显示名称'),
                      h('input', { className: 'au-input', placeholder: '如：阿里云-华东生产', value: sshModal.name, onChange: (e) => setSshModal((m) => ({ ...m, name: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, '服务器 IP / 域名 *'),
                      h('input', { className: 'au-input', required: true, placeholder: '1.2.3.4 或 example.com', value: sshModal.host, onChange: (e) => setSshModal((m) => ({ ...m, host: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, 'SSH 端口'),
                      h('input', { className: 'au-input', type: 'number', min: 1, max: 65535, value: sshModal.port, onChange: (e) => setSshModal((m) => ({ ...m, port: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h('label', { className: 'au-label' }, 'SSH 用户名'),
                      h('input', { className: 'au-input', placeholder: 'root', value: sshModal.user, onChange: (e) => setSshModal((m) => ({ ...m, user: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'label',
                        { className: 'au-label' },
                        h('span', null, sshModal.hasPassword ? 'SSH 密码（已保存，留空不变）' : 'SSH 密码（可选）'),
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
                      h('input', { className: 'au-input', placeholder: '~/.ssh/id_ed25519', value: sshModal.keyPath, onChange: (e) => setSshModal((m) => ({ ...m, keyPath: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h(
                        'label',
                        { className: 'au-label' },
                        h('span', null, sshModal.hasPrivateKey ? '托管私钥 PEM 内容（已加密保存，留空不变）' : '托管私钥 PEM 内容（可选，直接强加密存入私库）'),
                        sshModal.hasPrivateKey
                          ? h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.clearPrivateKey, onChange: (e) => setSshModal((m) => ({ ...m, clearPrivateKey: e.target.checked })) }), '清空')
                          : null,
                      ),
                      h('textarea', { className: 'au-textarea', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', value: sshModal.privateKey, onChange: (e) => setSshModal((m) => ({ ...m, privateKey: e.target.value })) }),
                    ),
                    h(
                      'div',
                      { className: 'au-field' },
                      h(
                        'label',
                        { className: 'au-label' },
                        h('span', null, sshModal.hasPassphrase ? '私钥口令（已保存）' : '私钥口令（可选）'),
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
                        'label',
                        { className: 'au-label' },
                        h('span', null, sshModal.hasSudoPassword ? 'Sudo 密码（已保存）' : 'Sudo 密码（可选）'),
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
                      h('input', { className: 'au-input', placeholder: '@wgq/dsh-rustdesk, dsh-frpdeck', value: sshModal.allowedConsumers, onChange: (e) => setSshModal((m) => ({ ...m, allowedConsumers: e.target.value })) }),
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
                    { className: 'au-pills-row' },
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.useAgent, onChange: (e) => setSshModal((m) => ({ ...m, useAgent: e.target.checked })) }), '允许本机 SSH Agent'),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.isDefault, onChange: (e) => setSshModal((m) => ({ ...m, isDefault: e.target.checked })) }), '设为默认 SSH 服务器'),
                    h('label', { className: 'au-check-row' }, h('input', { type: 'checkbox', checked: sshModal.insecureIgnoreHostKey, onChange: (e) => setSshModal((m) => ({ ...m, insecureIgnoreHostKey: e.target.checked })) }), '忽略主机指纹变更检查'),
                  ),
                ),
                h(
                  'div',
                  { className: 'au-modal-foot' },
                  h('button', { type: 'button', className: 'au-btn', disabled: busy || !sshModal.host, onClick: probeDraftSsh }, '先测连通性'),
                  h('button', { type: 'button', className: 'au-btn', onClick: () => setSshModal(null) }, '取消'),
                  h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, busy ? '保存中...' : '保存'),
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
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setImportModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body' },
                  h('div', { className: 'au-mono' }, importModal.configPath),
                  !importModal.exists || importModal.candidates.length === 0
                    ? h('div', { className: 'au-empty' }, '未在本地 SSH 配置文件中发现具体主机别名。')
                    : h(
                        'div',
                        { className: 'au-list' },
                        importModal.candidates.map((c, idx) => h(
                          'label',
                          { key: `${c.name}-${idx}`, className: 'au-item' },
                          h(
                            'span',
                            { className: 'au-check-row' },
                            h('input', {
                              type: 'checkbox',
                              checked: Boolean(c.selected),
                              onChange: (e) => setImportModal((m) => ({
                                ...m,
                                candidates: m.candidates.map((x, i) => (i === idx ? { ...x, selected: e.target.checked } : x)),
                              })),
                            }),
                            h('strong', null, c.name),
                            h('span', { className: 'au-mono' }, `${c.user}@${c.host}:${c.port}`),
                          ),
                          c.keyPath ? h('span', { className: 'au-pill' }, c.keyPath) : null,
                        )),
                      ),
                ),
                h(
                  'div',
                  { className: 'au-modal-foot' },
                  h('button', { type: 'button', className: 'au-btn', onClick: () => setImportModal(null) }, '取消'),
                  h('button', { type: 'button', className: 'au-btn au-btn-primary', disabled: busy || !importModal.candidates.length, onClick: confirmImportSshConfig }, '确认导入选中项'),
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
                { className: 'au-modal', onSubmit: saveAccount },
                h(
                  'div',
                  { className: 'au-modal-head' },
                  h('h3', { className: 'au-card-title' }, accModal.id ? '编辑通用账号' : '新增通用账号'),
                  h('button', { type: 'button', className: 'au-btn au-btn-xs', onClick: () => setAccModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'au-modal-body' },
                  h(
                    'div',
                    { className: 'au-form-grid' },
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
                          h('input', { className: 'au-input', placeholder: 'my-service', value: accModal.customService, onChange: (e) => setAccModal((m) => ({ ...m, customService: e.target.value })) }),
                        )
                      : null,
                    h(
                      'div',
                      { className: 'au-field au-field-full' },
                      h('label', { className: 'au-label' }, '服务端地址 / Endpoint（可选，如 http://1.2.3.4:21114）'),
                      h('input', { className: 'au-input', placeholder: 'http://1.2.3.4:21114 或域名', value: accModal.endpoint, onChange: (e) => setAccModal((m) => ({ ...m, endpoint: e.target.value })) }),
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
                        'label',
                        { className: 'au-label' },
                        h('span', null, accModal.hasPassword ? '登录密码（已保存，留空不变）' : '登录密码（可选）'),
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
                        'label',
                        { className: 'au-label' },
                        h('span', null, accModal.hasToken ? 'Token / API Key（已保存，留空不变）' : 'Token / API Key（可选）'),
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
                      h('input', { className: 'au-input', placeholder: '@wgq/dsh-rustdesk, dsh-frpdeck', value: accModal.allowedConsumers, onChange: (e) => setAccModal((m) => ({ ...m, allowedConsumers: e.target.value })) }),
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
                ),
                h(
                  'div',
                  { className: 'au-modal-foot' },
                  h('button', { type: 'button', className: 'au-btn', onClick: () => setAccModal(null) }, '取消'),
                  h('button', { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy }, busy ? '保存中...' : '保存'),
                ),
              ),
            )
          : null,

        // Toast
        toast
          ? h(
              'div',
              { className: `au-toast ${toast.type === 'err' ? 'au-toast-err' : 'au-toast-ok'}` },
              h('span', { className: `au-dot ${toast.type === 'err' ? 'au-dot-err' : 'au-dot-ok'}` }),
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
