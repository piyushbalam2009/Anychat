//! Embedded modern dark-mode CSS stylesheet for AnytimeChat.

/// Complete dark-mode stylesheet injected into the Dioxus webview on startup so
/// AnytimeChat renders polished, high-contrast surfaces immediately on first run.
pub const APP_STYLESHEET: &str = r#"
:root {
    --bg-root: #090d14;
    --bg-sidebar: #0e1420;
    --bg-surface: #131b2b;
    --bg-elevated: #192438;
    --bg-hover: #1e2b42;
    --bg-bubble-in: #172133;
    --bg-bubble-out: #0e3a53;
    --border-subtle: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(148, 163, 184, 0.28);
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --accent-cyan: #38bdf8;
    --accent-cyan-dim: rgba(56, 189, 248, 0.14);
    --accent-emerald: #10b981;
    --accent-emerald-dim: rgba(16, 185, 129, 0.15);
    --accent-amber: #f59e0b;
    --accent-amber-dim: rgba(245, 158, 11, 0.16);
    --accent-rose: #f43f5e;
    --accent-rose-dim: rgba(244, 63, 94, 0.16);
    --radius-sm: 8px;
    --radius-md: 12px;
    --radius-lg: 16px;
    --shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.55);
    --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace;
}

* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

html, body, #main {
    width: 100%;
    height: 100%;
    background-color: var(--bg-root);
    color: var(--text-primary);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.5;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
}

button {
    font-family: inherit;
    cursor: pointer;
    border: none;
    background: none;
    color: inherit;
}

button:disabled {
    opacity: 0.48;
    cursor: not-allowed;
}

input, textarea {
    font-family: inherit;
    color: var(--text-primary);
}

::-webkit-scrollbar {
    width: 6px;
    height: 6px;
}
::-webkit-scrollbar-track {
    background: transparent;
}
::-webkit-scrollbar-thumb {
    background: rgba(148, 163, 184, 0.22);
    border-radius: 999px;
}
::-webkit-scrollbar-thumb:hover {
    background: rgba(148, 163, 184, 0.38);
}

/* ==================== ONBOARDING / VAULT UNLOCK ==================== */

.onboarding-shell {
    width: 100%;
    height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background:
        radial-gradient(circle at 18% 20%, rgba(56, 189, 248, 0.12), transparent 44%),
        radial-gradient(circle at 84% 78%, rgba(16, 185, 129, 0.10), transparent 46%),
        var(--bg-root);
}

.onboarding-card {
    width: 100%;
    max-width: 440px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
    padding: 32px;
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    gap: 20px;
}

.brand-header {
    display: flex;
    align-items: center;
    gap: 14px;
}

.brand-emblem {
    width: 46px;
    height: 46px;
    border-radius: 12px;
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.22), rgba(16, 185, 129, 0.22));
    border: 1px solid rgba(56, 189, 248, 0.35);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 20px;
    color: var(--accent-cyan);
    flex-shrink: 0;
}

.brand-title {
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text-primary);
}

.brand-subtitle {
    font-size: 12.5px;
    color: var(--text-secondary);
    margin-top: 2px;
}

.vault-spec-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.spec-chip {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: 6px;
    padding: 3px 8px;
}

.form-group {
    display: flex;
    flex-direction: column;
    gap: 7px;
}

.form-label {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-secondary);
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.text-input {
    width: 100%;
    padding: 11px 13px;
    background: var(--bg-root);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-size: 14px;
    outline: none;
    transition: border-color 140ms ease, box-shadow 140ms ease;
}

.text-input:focus {
    border-color: var(--accent-cyan);
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.14);
}

.text-input.mono {
    font-family: var(--font-mono);
    font-size: 12.5px;
}

.strength-meter {
    display: flex;
    flex-direction: column;
    gap: 6px;
}

.strength-bars {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 6px;
    height: 5px;
}

.strength-segment {
    border-radius: 999px;
    background: var(--bg-elevated);
    transition: background-color 180ms ease;
}

.strength-segment.weak { background: var(--accent-rose); }
.strength-segment.fair { background: var(--accent-amber); }
.strength-segment.good { background: var(--accent-cyan); }
.strength-segment.strong { background: var(--accent-emerald); }

.strength-meta {
    display: flex;
    justify-content: space-between;
    font-size: 11.5px;
    color: var(--text-secondary);
}

.primary-btn {
    width: 100%;
    padding: 11px 16px;
    border-radius: var(--radius-sm);
    background: linear-gradient(135deg, #0ea5e9, #10b981);
    color: #061019;
    font-weight: 700;
    font-size: 14px;
    letter-spacing: 0.01em;
    transition: filter 140ms ease, transform 100ms ease;
}

.primary-btn:hover:not(:disabled) {
    filter: brightness(1.08);
}

.primary-btn:active:not(:disabled) {
    transform: translateY(1px);
}

.secondary-btn {
    padding: 8px 13px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    font-size: 12.5px;
    font-weight: 600;
    transition: background-color 140ms ease, border-color 140ms ease;
}

.secondary-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
}

.alert-error {
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--accent-rose-dim);
    border: 1px solid rgba(244, 63, 94, 0.35);
    color: #fda4af;
    font-size: 12.5px;
}

.alert-info {
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--accent-cyan-dim);
    border: 1px solid rgba(56, 189, 248, 0.32);
    color: #bae6fd;
    font-size: 12.5px;
}

/* ==================== MAIN WORKSPACE LAYOUT ==================== */

.app-shell {
    width: 100%;
    height: 100vh;
    display: grid;
    grid-template-columns: 310px minmax(0, 1fr);
    background: var(--bg-root);
}

.sidebar {
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    height: 100vh;
    min-width: 0;
}

.sidebar-header {
    padding: 18px 16px 14px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 12px;
}

.sidebar-top-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
}

.sidebar-brand {
    display: flex;
    align-items: center;
    gap: 9px;
    font-weight: 700;
    font-size: 16px;
    letter-spacing: -0.02em;
}

.node-id-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
}

.node-id-text {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.contact-list {
    flex: 1;
    overflow-y: auto;
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
}

.contact-row {
    width: 100%;
    text-align: left;
    padding: 11px 12px;
    border-radius: var(--radius-md);
    border: 1px solid transparent;
    display: flex;
    align-items: center;
    gap: 11px;
    transition: background-color 120ms ease, border-color 120ms ease;
}

.contact-row:hover {
    background: var(--bg-surface);
}

.contact-row.active {
    background: var(--bg-elevated);
    border-color: rgba(56, 189, 248, 0.32);
}

.avatar-wrap {
    position: relative;
    width: 40px;
    height: 40px;
    border-radius: 12px;
    background: linear-gradient(135deg, #1d2c46, #142235);
    border: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    font-size: 14px;
    color: var(--accent-cyan);
    flex-shrink: 0;
}

.presence-dot {
    position: absolute;
    right: -2px;
    bottom: -2px;
    width: 11px;
    height: 11px;
    border-radius: 999px;
    border: 2px solid var(--bg-sidebar);
}

.presence-dot.online {
    background: var(--accent-emerald);
    box-shadow: 0 0 8px rgba(16, 185, 129, 0.7);
}

.presence-dot.offline {
    background: var(--text-muted);
}

.contact-meta {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
}

.contact-name-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
}

.contact-name {
    font-weight: 600;
    font-size: 13.5px;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.contact-preview {
    font-size: 12px;
    color: var(--text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.unread-badge {
    min-width: 20px;
    height: 20px;
    padding: 0 6px;
    border-radius: 999px;
    background: var(--accent-cyan);
    color: #05111b;
    font-size: 11px;
    font-weight: 700;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
}

.verified-tag {
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 6px;
    background: var(--accent-emerald-dim);
    color: #6ee7b7;
    border: 1px solid rgba(16, 185, 129, 0.3);
}

.unverified-tag {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 6px;
    border-radius: 6px;
    background: var(--accent-amber-dim);
    color: #fcd34d;
    border: 1px solid rgba(245, 158, 11, 0.3);
}

/* ==================== CHAT MAIN PANE ==================== */

.chat-pane {
    display: flex;
    flex-direction: column;
    height: 100vh;
    min-width: 0;
    background: var(--bg-root);
}

.chat-header {
    padding: 14px 22px;
    border-bottom: 1px solid var(--border-subtle);
    background: rgba(14, 20, 32, 0.85);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
}

.chat-header-peer {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
}

.chat-peer-title {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 15px;
    font-weight: 700;
}

.chat-peer-sub {
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    gap: 8px;
}

.chat-header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
}

.message-stream {
    flex: 1;
    overflow-y: auto;
    padding: 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 12px;
}

.empty-state {
    margin: auto;
    max-width: 390px;
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    color: var(--text-secondary);
}

.empty-state-icon {
    width: 56px;
    height: 56px;
    border-radius: 16px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 24px;
    color: var(--accent-cyan);
}

.msg-row {
    display: flex;
    flex-direction: column;
    max-width: 72%;
}

.msg-row.incoming {
    align-self: flex-start;
}

.msg-row.outgoing {
    align-self: flex-end;
}

.msg-bubble {
    padding: 11px 14px;
    border-radius: 14px;
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
    word-break: break-word;
}

.msg-row.incoming .msg-bubble {
    background: var(--bg-bubble-in);
    border-bottom-left-radius: 4px;
}

.msg-row.outgoing .msg-bubble {
    background: var(--bg-bubble-out);
    border-color: rgba(56, 189, 248, 0.25);
    border-bottom-right-radius: 4px;
}

.msg-text {
    font-size: 14px;
    color: var(--text-primary);
    white-space: pre-wrap;
}

.msg-footer {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    font-size: 11px;
    color: var(--text-secondary);
}

.ratchet-lock {
    color: var(--accent-emerald);
    font-size: 11px;
    display: inline-flex;
    align-items: center;
    gap: 3px;
}

.delivery-status {
    font-weight: 600;
}

.delivery-status.queued { color: var(--accent-amber); }
.delivery-status.sent { color: var(--accent-cyan); }
.delivery-status.delivered { color: var(--accent-emerald); }
.delivery-status.failed { color: var(--accent-rose); }

/* ==================== INLINE MEDIA PREVIEW & TRANSFER PROGRESS ==================== */

.media-card {
    width: 300px;
    max-width: 100%;
    border-radius: 10px;
    overflow: hidden;
    background: rgba(9, 13, 20, 0.55);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
}

.media-preview-frame {
    position: relative;
    width: 100%;
    min-height: 140px;
    max-height: 240px;
    background: #070b11;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
}

.media-preview-img {
    width: 100%;
    height: 100%;
    max-height: 240px;
    object-fit: cover;
    display: block;
    transition: filter 360ms ease, transform 360ms ease;
}

.media-preview-img.blurred {
    filter: blur(14px);
    transform: scale(1.08);
}

.media-preview-img.sharp {
    filter: blur(0);
    transform: scale(1);
}

.media-video-placeholder {
    padding: 28px 16px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    color: var(--text-secondary);
    text-align: center;
}

.media-overlay-badge {
    position: absolute;
    top: 8px;
    left: 8px;
    padding: 3px 8px;
    border-radius: 6px;
    background: rgba(9, 13, 20, 0.78);
    border: 1px solid rgba(148, 163, 184, 0.24);
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-primary);
}

.media-card-body {
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.media-file-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
}

.media-file-name {
    font-size: 12.5px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.media-file-size {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
    flex-shrink: 0;
}

.transfer-progress-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
}

.progress-track {
    width: 100%;
    height: 6px;
    border-radius: 999px;
    background: var(--bg-elevated);
    overflow: hidden;
}

.progress-fill {
    height: 100%;
    border-radius: 999px;
    background: linear-gradient(90deg, var(--accent-cyan), var(--accent-emerald));
    transition: width 160ms linear;
}

.progress-stats {
    display: flex;
    justify-content: space-between;
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
}

/* ==================== COMPOSER BAR ==================== */

.composer-bar {
    padding: 14px 20px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-sidebar);
    display: flex;
    align-items: center;
    gap: 10px;
}

.file-picker-label {
    width: 40px;
    height: 40px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 17px;
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 140ms ease, border-color 140ms ease;
}

.file-picker-label:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
}

.hidden-file-input {
    display: none;
}

.composer-input {
    flex: 1;
    padding: 10px 14px;
    border-radius: var(--radius-sm);
    background: var(--bg-root);
    border: 1px solid var(--border-subtle);
    font-size: 14px;
    outline: none;
}

.composer-input:focus {
    border-color: var(--accent-cyan);
}

.send-btn {
    padding: 10px 18px;
    border-radius: var(--radius-sm);
    background: var(--accent-cyan);
    color: #05111b;
    font-weight: 700;
    font-size: 13.5px;
    flex-shrink: 0;
}

.send-btn:hover:not(:disabled) {
    filter: brightness(1.08);
}

/* ==================== CONTACT & SAFETY NUMBER MODAL ==================== */

.modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(5, 8, 14, 0.78);
    backdrop-filter: blur(6px);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    z-index: 50;
}

.modal-card {
    width: 100%;
    max-width: 560px;
    max-height: 90vh;
    overflow-y: auto;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    padding: 24px;
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    gap: 20px;
}

.modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.modal-title {
    font-size: 17px;
    font-weight: 700;
}

.modal-section {
    background: var(--bg-sidebar);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
}

.section-title {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-secondary);
}

.qr-identity-layout {
    display: flex;
    gap: 16px;
    align-items: center;
}

.qr-box {
    width: 164px;
    height: 164px;
    padding: 10px;
    border-radius: 12px;
    background: #ffffff;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
}

.qr-box svg {
    width: 100%;
    height: 100%;
    display: block;
}

.endpoint-copy-box {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.endpoint-code {
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--accent-cyan);
    background: var(--bg-root);
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 10px;
    word-break: break-all;
}

.safety-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
    padding: 12px;
    border-radius: 10px;
    background: var(--bg-root);
    border: 1px solid var(--border-subtle);
}

.safety-group {
    font-family: var(--font-mono);
    font-size: 14px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-align: center;
    color: var(--text-primary);
}

.verify-toggle-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
}

.toggle-btn {
    padding: 7px 14px;
    border-radius: 8px;
    font-size: 12.5px;
    font-weight: 700;
    transition: background-color 140ms ease;
}

.toggle-btn.verified {
    background: var(--accent-emerald);
    color: #041711;
}

.toggle-btn.unverified {
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    color: var(--text-primary);
}
"#;
