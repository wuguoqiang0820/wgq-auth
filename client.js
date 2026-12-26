/**
 * @wgq/dsh-auth — DSH Web Client half (lazy-CJS, zero external dependencies).
 *
 * - Styled natively with `@wgq/workbench-ui` tokens + automatic `--dsw-alias-*` DSH host bridge.
 * - Zero boot overhead: CSS & API calls only run when the user opens the panel.
 * - Zero plaintext secret rendering: forms submit secrets write-only; responses carry summaries only.
 */
window.__ModuleLoader__.load({
  id: '@wgq/dsh-auth',
  factory: (require) => {
    const React = require('react');
    const { useCallback, useEffect, useMemo, useState } = React;
    const h = React.createElement;

    const PKG_NAME = '@wgq/dsh-auth';
    const PANEL_KEY = 'wgq-auth';
    const PANEL_LABEL = '凭据中心';
    const STYLE_ID = 'wgq-auth-workbench-css';
    const API_BASE = '/auth/api';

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
  max-width: 1060px;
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
  max-width: 480px;
  width: 100%;
  margin: 24px auto;
  background: var(--wb-card-bg);
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-xl);
  padding: 24px;
  box-shadow: var(--wb-shadow-sm);
  display: flex;
  flex-direction: column;
  gap: 14px;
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
}

.au-item-main {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 240px;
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
}

.au-check-row {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--wb-text-2);
  cursor: pointer;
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
  .au-stats {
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
  .au-form-grid {
    grid-template-columns: 1fr;
  }
  .au-search {
    max-width: 100%;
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
        throw err;
      }
      return data;
    }

    function formatRemaining(expiresAt, nowMs) {
      if (!expiresAt) return '未解锁';
      const diff = Math.max(0, Math.floor((expiresAt - nowMs) / 1000));
      if (diff <= 0) return '即将锁定';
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
      return h('span', { className: 'au-badge-pill' }, 'AES-256-GCM · wgqAuth v1');
    }

    function AuthWorkbenchPanel() {
      ensureStyle();

      const [loading, setLoading] = useState(true);
      const [busy, setBusy] = useState(false);
      const [status, setStatus] = useState(null);
      const [sshHosts, setSshHosts] = useState([]);
      const [accounts, setAccounts] = useState([]);
      const [audit, setAudit] = useState([]);
      const [tab, setTab] = useState('ssh');
      const [nowMs, setNowMs] = useState(() => Date.now());
      const [toast, setToast] = useState(null);

      // Gate form
      const [masterPw, setMasterPw] = useState('');
      const [masterPwConfirm, setMasterPwConfirm] = useState('');

      // Filters
      const [sshQuery, setSshQuery] = useState('');
      const [accQuery, setAccQuery] = useState('');
      const [accServiceFilter, setAccServiceFilter] = useState('all');

      // Modals
      const [sshModal, setSshModal] = useState(null);
      const [accModal, setAccModal] = useState(null);
      const [importModal, setImportModal] = useState(null);
      const [probeLog, setProbeLog] = useState(null);

      // Security tab forms
      const [policyDraft, setPolicyDraft] = useState({ autoLockMinutes: 30, lockOnIdle: true, allowAgentResolve: false });
      const [pwForm, setPwForm] = useState({ currentPassword: '', newPassword: '', confirmPassword: '' });

      const notify = useCallback((type, text) => {
        setToast({ type, text, id: Date.now() });
      }, []);

      useEffect(() => {
        if (!toast) return undefined;
        const t = setTimeout(() => setToast(null), 3600);
        return () => clearTimeout(t);
      }, [toast]);

      const loadOverview = useCallback(async ({ silent = false } = {}) => {
        if (!silent) setLoading(true);
        try {
          const data = await apiFetch('/overview');
          setStatus(data.status || null);
          setSshHosts(Array.isArray(data.sshHosts) ? data.sshHosts : []);
          setAccounts(Array.isArray(data.accounts) ? data.accounts : []);
          setAudit(Array.isArray(data.audit) ? data.audit : []);
          if (data.status?.policy) {
            setPolicyDraft({
              autoLockMinutes: data.status.policy.autoLockMinutes || 30,
              lockOnIdle: Boolean(data.status.policy.lockOnIdle),
              allowAgentResolve: Boolean(data.status.policy.allowAgentResolve),
            });
          }
        } catch (err) {
          notify('err', err.message || '加载凭据中心状态失败');
        } finally {
          if (!silent) setLoading(false);
        }
      }, [notify]);

      useEffect(() => {
        loadOverview();
      }, [loadOverview]);

      useEffect(() => {
        if (!status?.unlocked && !(status?.backoffRemainingMs > 0)) return undefined;
        const timer = setInterval(() => setNowMs(Date.now()), 1000);
        return () => clearInterval(timer);
      }, [status?.unlocked, status?.backoffRemainingMs]);

      const handleInit = async (e) => {
        e.preventDefault();
        if (masterPw.length < 8) {
          notify('err', '主密码长度至少为 8 位');
          return;
        }
        if (masterPw !== masterPwConfirm) {
          notify('err', '两次输入的主密码不一致');
          return;
        }
        setBusy(true);
        try {
          await apiFetch('/vault/init', {
            method: 'POST',
            body: JSON.stringify({ masterPassword: masterPw }),
          });
          setMasterPw('');
          setMasterPwConfirm('');
          notify('ok', '凭据中心初始化完成，已自动登录解锁');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleUnlock = async (e) => {
        e.preventDefault();
        if (!masterPw) {
          notify('err', '请输入主密码');
          return;
        }
        setBusy(true);
        try {
          await apiFetch('/vault/unlock', {
            method: 'POST',
            body: JSON.stringify({ masterPassword: masterPw }),
          });
          setMasterPw('');
          notify('ok', '已解锁凭据中心，支持注入的插件现可直接选用凭证');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
          await loadOverview({ silent: true });
        } finally {
          setBusy(false);
        }
      };

      const handleLock = async () => {
        setBusy(true);
        try {
          await apiFetch('/vault/lock', { method: 'POST', body: '{}' });
          setProbeLog(null);
          notify('ok', '已锁定并清空内存密钥');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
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
          if (sshModal.id) {
            await apiFetch(`/ssh/${sshModal.id}`, { method: 'PATCH', body: JSON.stringify(payload) });
            notify('ok', '已更新 SSH 服务器配置');
          } else {
            await apiFetch('/ssh', { method: 'POST', body: JSON.stringify(payload) });
            notify('ok', '已添加 SSH 服务器');
          }
          setSshModal(null);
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
          await apiFetch(`/ssh/${item.id}`, { method: 'PATCH', body: JSON.stringify({ isDefault: true }) });
          notify('ok', `已将「${item.name}」设为默认 SSH 主机`);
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
          await apiFetch(`/ssh/${item.id}`, { method: 'DELETE' });
          notify('ok', `已删除「${item.name}」`);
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
          notify('ok', `已导入 ${(res.imported || []).length} 台 SSH 主机`);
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
          if (accModal.id) {
            await apiFetch(`/accounts/${accModal.id}`, { method: 'PATCH', body: JSON.stringify(payload) });
            notify('ok', '已更新通用账号');
          } else {
            await apiFetch('/accounts', { method: 'POST', body: JSON.stringify(payload) });
            notify('ok', '已添加通用账号');
          }
          setAccModal(null);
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
          await apiFetch(`/accounts/${item.id}`, { method: 'PATCH', body: JSON.stringify({ isDefault: true }) });
          notify('ok', `已将「${item.name}」设为 ${item.service} 默认账号`);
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
          await apiFetch(`/accounts/${item.id}`, { method: 'DELETE' });
          notify('ok', `已删除「${item.name}」`);
          await loadOverview({ silent: true });
        } catch (err) {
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
          notify('ok', '已更新安全策略');
          await loadOverview({ silent: true });
        } catch (err) {
          notify('err', err.message);
        } finally {
          setBusy(false);
        }
      };

      const handleChangePassword = async (e) => {
        e.preventDefault();
        if (pwForm.newPassword.length < 8) {
          notify('err', '新主密码长度至少为 8 位');
          return;
        }
        if (pwForm.newPassword !== pwForm.confirmPassword) {
          notify('err', '两次输入的新主密码不一致');
          return;
        }
        setBusy(true);
        try {
          await apiFetch('/vault/change-password', {
            method: 'POST',
            body: JSON.stringify({
              currentPassword: pwForm.currentPassword,
              newPassword: pwForm.newPassword,
            }),
          });
          setPwForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
          notify('ok', '主密码已轮换并重新加密凭据库');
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

      const renderGate = () => {
        const isInit = status?.state === 'uninitialized';
        return h(
          'div',
          { className: 'au-gate-card' },
          h(
            'div',
            { className: 'au-brand-box' },
            h('div', { className: 'au-logo' }, h(ShieldSvg, { size: 22 })),
            h(
              'div',
              null,
              h('h2', { className: 'au-card-title' }, isInit ? '初始化凭据与鉴权中心' : '登录解锁凭据中心'),
              h('p', { className: 'au-sub' }, isInit
                ? '首次使用请设置主密码。所有 SSH 密码/私钥与账号将使用 scrypt + AES-256-GCM 加密落盘。'
                : '解锁后，其他支持注入的 DSH 插件（如 RustDesk、FRPDeck）可直接按需选用已保存的 SSH 与通用账号。'),
            ),
          ),
          h(
            'form',
            { onSubmit: isInit ? handleInit : handleUnlock, className: 'au-list' },
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, isInit ? '设置主密码（至少 8 位）' : '主密码'),
              h('input', {
                type: 'password',
                className: 'au-input',
                autoComplete: isInit ? 'new-password' : 'current-password',
                placeholder: isInit ? '请输入强主密码（至少 8 位）' : '请输入主密码以解锁',
                value: masterPw,
                onChange: (e) => setMasterPw(e.target.value),
              }),
            ),
            isInit
              ? h(
                  'div',
                  { className: 'au-field' },
                  h('label', { className: 'au-label' }, '确认主密码'),
                  h('input', {
                    type: 'password',
                    className: 'au-input',
                    autoComplete: 'new-password',
                    placeholder: '请再次输入主密码',
                    value: masterPwConfirm,
                    onChange: (e) => setMasterPwConfirm(e.target.value),
                  }),
                )
              : null,
            status?.backoffRemainingMs > 0
              ? h('div', { className: 'au-hint' }, `安全限流生效中，请稍候约 ${Math.ceil(status.backoffRemainingMs / 1000)} 秒再试。`)
              : null,
            h(
              'button',
              { type: 'submit', className: 'au-btn au-btn-primary', disabled: busy },
              busy ? '处理中...' : (isInit ? '创建加密凭据库并解锁' : '登录解锁'),
            ),
          ),
          h(
            'div',
            { className: 'au-hint' },
            '安全保障：密码与私钥仅在 Host 进程内存中按需解析注入，浏览器端永不回传明文；默认禁止 Agent 直接读取明文凭据。',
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
          ? h('div', { className: 'au-empty' }, '暂无 SSH 云服务器记录。点击「新增 SSH 主机」或从本地 ~/.ssh/config 导入，解锁后所有运维插件均可选择注入。')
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
          '跨插件匹配规则：消费插件会按自身登录所需字段（例如服务端地址 + 用户名 + 密码）自动筛选。专属服务类型条目置顶，通用账号（generic）或其它满足字段的条目同样可以直接选来登录。',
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

      const renderSecurityTab = () => h(
        'div',
        { className: 'au-list' },
        h(
          'div',
          { className: 'au-policy-grid' },
          h(
            'form',
            { className: 'au-card', onSubmit: savePolicy },
            h('h3', { className: 'au-card-title' }, '解锁与注入策略'),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '自动锁定时间（分钟，1-1440）'),
              h('input', {
                type: 'number',
                min: 1,
                max: 1440,
                className: 'au-input',
                value: policyDraft.autoLockMinutes,
                onChange: (e) => setPolicyDraft((p) => ({ ...p, autoLockMinutes: Number(e.target.value) || 30 })),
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
              '活跃调用自动续期（空闲超时才锁定）',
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
            { className: 'au-card', onSubmit: handleChangePassword },
            h('h3', { className: 'au-card-title' }, '修改主密码'),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '当前主密码'),
              h('input', {
                type: 'password',
                className: 'au-input',
                value: pwForm.currentPassword,
                onChange: (e) => setPwForm((p) => ({ ...p, currentPassword: e.target.value })),
              }),
            ),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '新主密码（至少 8 位）'),
              h('input', {
                type: 'password',
                className: 'au-input',
                value: pwForm.newPassword,
                onChange: (e) => setPwForm((p) => ({ ...p, newPassword: e.target.value })),
              }),
            ),
            h(
              'div',
              { className: 'au-field' },
              h('label', { className: 'au-label' }, '确认新主密码'),
              h('input', {
                type: 'password',
                className: 'au-input',
                value: pwForm.confirmPassword,
                onChange: (e) => setPwForm((p) => ({ ...p, confirmPassword: e.target.value })),
              }),
            ),
            h('button', { type: 'submit', className: 'au-btn', disabled: busy }, '轮换主密码并重加密'),
          ),
        ),
        h(
          'div',
          { className: 'au-card' },
          h(
            'div',
            { className: 'au-card-head' },
            h('h3', { className: 'au-card-title' }, '跨插件鉴权与注入审计日志'),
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
                      h('th', null, '调用插件'),
                      h('th', null, '用途'),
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
                h('p', { className: 'au-sub' }, '主密码登录一次，多台 SSH 云服务器与通用账号可在其他 DSH 插件中按需安全注入'),
              ),
            ),
            h(
              'div',
              { className: 'au-actions' },
              status?.unlocked
                ? h('span', { className: 'au-pill au-pill-ok' }, h('span', { className: 'au-dot au-dot-ok' }), `已解锁 · ${formatRemaining(status.expiresAt, nowMs)}`)
                : h('span', { className: 'au-pill au-pill-warn' }, h('span', { className: 'au-dot au-dot-warn' }), status?.state === 'uninitialized' ? '未初始化' : '已锁定'),
              h('button', { type: 'button', className: 'au-btn', disabled: busy, onClick: () => loadOverview() }, '刷新'),
              status?.unlocked
                ? h('button', { type: 'button', className: 'au-btn au-btn-danger', disabled: busy, onClick: handleLock }, '立即锁定')
                : null,
            ),
          ),

          loading
            ? h('div', { className: 'au-empty' }, '正在加载凭据中心状态...')
            : (!status?.unlocked
              ? renderGate()
              : h(
                  React.Fragment,
                  null,
                  h(
                    'div',
                    { className: 'au-stats' },
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, h('span', { className: 'au-dot au-dot-ok' }), '鉴权服务状态'),
                      h('div', { className: 'au-stat-val' }, '已登录解锁'),
                      h('div', { className: 'au-stat-sub' }, `剩余 ${formatRemaining(status.expiresAt, nowMs)} · 服务 wgqAuth v1`),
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
                      h('div', { className: 'au-stat-sub' }, '满足字段即可被插件选用'),
                    ),
                    h(
                      'div',
                      { className: 'au-stat' },
                      h('div', { className: 'au-stat-label' }, '安全审计'),
                      h('div', { className: 'au-stat-val' }, `${audit.length} 条`),
                      h('div', { className: 'au-stat-sub' }, status.policy?.allowAgentResolve ? '已放行 Agent 解析' : 'Agent 解析已拦截'),
                    ),
                  ),
                  h(
                    'div',
                    { className: 'au-tabs' },
                    h('button', { type: 'button', className: `au-tab ${tab === 'ssh' ? 'au-tab-active' : ''}`, onClick: () => setTab('ssh') }, `SSH 服务器 (${sshHosts.length})`),
                    h('button', { type: 'button', className: `au-tab ${tab === 'accounts' ? 'au-tab-active' : ''}`, onClick: () => setTab('accounts') }, `通用账号 (${accounts.length})`),
                    h('button', { type: 'button', className: `au-tab ${tab === 'security' ? 'au-tab-active' : ''}`, onClick: () => setTab('security') }, '安全与审计'),
                  ),
                  tab === 'ssh' ? renderSshTab() : null,
                  tab === 'accounts' ? renderAccountsTab() : null,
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
                        h('span', null, sshModal.hasPrivateKey ? '托管私钥 PEM 内容（已加密保存，留空不变）' : '托管私钥 PEM 内容（可选，直接加密存入 Vault）'),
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
