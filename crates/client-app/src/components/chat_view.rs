//! Main two-pane E2EE chat workspace: contacts sidebar with P2P presence & unread
//! badges, encrypted message stream with Double Ratchet delivery statuses, blurred-to-sharp
//! inline media previews, and live MB/s resumable transfer progress bars.

use crypto_core::MessageDirection;
use dioxus::prelude::*;

use crate::state::{
    APP_STATE, MediaAttachmentCard, UiMessage, UiTransferProgress, UiTransferStage,
    abbreviate_endpoint_id, format_bytes, format_hh_mm, send_encrypted_media, send_encrypted_text,
    start_media_download,
};

/// Primary chat workspace rendered after the encrypted SQLCipher vault is unlocked.
#[component]
pub fn ChatView() -> Element {
    let mut draft_text = use_signal(String::new);
    let mut sending = use_signal(|| false);

    let (our_short_id, contacts, active_contact, active_messages, transfers, status_banner) = {
        let state = APP_STATE.read();
        let short_id = state
            .our_endpoint_id
            .map(|id| abbreviate_endpoint_id(&id.to_string()))
            .unwrap_or_else(|| "binding...".to_owned());
        let active_contact = state.active_contact().cloned();
        let active_msgs = active_contact
            .as_ref()
            .and_then(|c| state.messages.get(&c.peer_id).cloned())
            .unwrap_or_default();
        (
            short_id,
            state.contacts.clone(),
            active_contact,
            active_msgs,
            state.transfers.clone(),
            state.status_banner.clone(),
        )
    };

    let active_peer_id = active_contact.as_ref().map(|c| c.peer_id.clone());
    let active_peer_for_send = active_peer_id.clone();
    let active_peer_for_file = active_peer_id.clone();

    let on_send_text = move |evt: FormEvent| {
        evt.prevent_default();
        if *sending.read() {
            return;
        }
        let Some(peer_id) = active_peer_for_send.clone() else {
            return;
        };
        let body = draft_text.read().trim().to_owned();
        if body.is_empty() {
            return;
        }

        draft_text.set(String::new());
        sending.set(true);

        spawn(async move {
            match send_encrypted_text(peer_id.clone(), body).await {
                Ok(ui_msg) => {
                    let preview = ui_msg.body.clone();
                    let mut state = APP_STATE.write();
                    state
                        .messages
                        .entry(peer_id.clone())
                        .or_default()
                        .push(ui_msg);
                    if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id)
                    {
                        contact.last_preview = Some(preview);
                    }
                    state.status_banner = None;
                }
                Err(err) => {
                    APP_STATE.write().status_banner = Some(format!("Send failed: {err}"));
                }
            }
            sending.set(false);
        });
    };

    let on_pick_file = move |evt: FormEvent| {
        let Some(peer_id) = active_peer_for_file.clone() else {
            return;
        };
        let files = evt.files();
        let Some(first_file) = files.into_iter().next() else {
            return;
        };
        let path = first_file.path();

        spawn(async move {
            APP_STATE.write().status_banner = Some(
                "Sanitizing EXIF metadata and encrypting file in 64 KiB chunks...".to_owned(),
            );
            match send_encrypted_media(peer_id.clone(), path).await {
                Ok(ui_msg) => {
                    let preview = ui_msg.body.clone();
                    let mut state = APP_STATE.write();
                    state
                        .messages
                        .entry(peer_id.clone())
                        .or_default()
                        .push(ui_msg);
                    if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id)
                    {
                        contact.last_preview = Some(preview);
                    }
                    state.status_banner = None;
                }
                Err(err) => {
                    APP_STATE.write().status_banner = Some(format!("Media send failed: {err}"));
                }
            }
        });
    };

    rsx! {
        div { class: "app-shell",
            // ==================== LEFT SIDEBAR ====================
            aside { class: "sidebar",
                div { class: "sidebar-header",
                    div { class: "sidebar-top-row",
                        div { class: "sidebar-brand",
                            span { "🔐" }
                            span { "AnytimeChat" }
                        }
                        button {
                            class: "secondary-btn",
                            r#type: "button",
                            onclick: move |_| {
                                let mut state = APP_STATE.write();
                                state.modal_inspect_peer = None;
                                state.show_contact_modal = true;
                            },
                            "+ Contact / QR"
                        }
                    }

                    button {
                        class: "node-id-strip",
                        r#type: "button",
                        onclick: move |_| {
                            let mut state = APP_STATE.write();
                            state.show_contact_modal = true;
                        },
                        span { class: "node-id-text", "ID: {our_short_id}" }
                        span { "QR ↗" }
                    }
                }

                div { class: "contact-list",
                    if contacts.is_empty() {
                        div {
                            style: "padding: 20px 14px; color: var(--text-secondary); font-size: 12.5px; text-align: center;",
                            "No contacts yet. Click \"+ Contact / QR\" to share your EndpointId or add a friend."
                        }
                    } else {
                        for contact in contacts {
                            {
                                let peer_key = contact.peer_id.clone();
                                let peer_id = contact.peer_id.clone();
                                let is_active = active_peer_id.as_deref() == Some(peer_id.as_str());
                                let display_name = contact.display_name();
                                let initials = contact.initials();
                                let preview = contact
                                    .last_preview
                                    .clone()
                                    .unwrap_or_else(|| "Double Ratchet ready".to_owned());

                                rsx! {
                                    button {
                                        key: "{peer_key}",
                                        r#type: "button",
                                        class: if is_active { "contact-row active" } else { "contact-row" },
                                        onclick: move |_| {
                                            APP_STATE.write().select_peer(&peer_id);
                                        },
                                        div { class: "avatar-wrap",
                                            "{initials}"
                                            span {
                                                class: if contact.online {
                                                    "presence-dot online"
                                                } else {
                                                    "presence-dot offline"
                                                },
                                                title: if contact.online { "P2P Online" } else { "Offline (Outbox Ready)" },
                                            }
                                        }
                                        div { class: "contact-meta",
                                            div { class: "contact-name-row",
                                                span { class: "contact-name", "{display_name}" }
                                                if contact.unread_count > 0 {
                                                    span { class: "unread-badge", "{contact.unread_count}" }
                                                } else if contact.verified {
                                                    span { class: "verified-tag", "E2EE ✓" }
                                                }
                                            }
                                            div { class: "contact-preview", "{preview}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // ==================== MAIN CHAT PANE ====================
            section { class: "chat-pane",
                if let Some(peer) = active_contact {
                    {
                        let inspect_peer_id = peer.peer_id.clone();
                        let short_peer = abbreviate_endpoint_id(&peer.peer_id);
                        rsx! {
                            header { class: "chat-header",
                                div { class: "chat-header-peer",
                                    div { class: "chat-peer-title",
                                        span { "{peer.display_name()}" }
                                        if peer.verified {
                                            span { class: "verified-tag", "Verified E2EE" }
                                        } else {
                                            span { class: "unverified-tag", "Verify Safety Number" }
                                        }
                                    }
                                    div { class: "chat-peer-sub",
                                        span { "{short_peer}" }
                                        span { "·" }
                                        span {
                                            if peer.online {
                                                "● Direct P2P Online"
                                            } else {
                                                "○ Offline (Store & Forward Active)"
                                            }
                                        }
                                    }
                                }
                                div { class: "chat-header-actions",
                                    button {
                                        class: "secondary-btn",
                                        r#type: "button",
                                        onclick: move |_| {
                                            let mut state = APP_STATE.write();
                                            state.modal_inspect_peer = Some(inspect_peer_id.clone());
                                            state.show_contact_modal = true;
                                        },
                                        "🛡️ Safety Number"
                                    }
                                }
                            }
                        }
                    }

                    if let Some(notice) = status_banner {
                        div {
                            style: "padding: 8px 20px; background: var(--accent-cyan-dim); border-bottom: 1px solid var(--border-subtle); font-size: 12px; color: #bae6fd;",
                            "{notice}"
                        }
                    }

                    div { class: "message-stream",
                        if active_messages.is_empty() {
                            div { class: "empty-state",
                                div { class: "empty-state-icon", "🔒" }
                                h3 { "End-to-End Encrypted Session" }
                                p {
                                    "Messages and 64 KiB chunked media streams are encrypted with Double Ratchet and ChaCha20-Poly1305 directly between peers."
                                }
                            }
                        } else {
                            for msg in active_messages {
                                {
                                    let msg_key = msg.msg_id.clone();
                                    let transfer = msg
                                        .media
                                        .as_ref()
                                        .and_then(|m| transfers.get(&m.transfer_id_hex).cloned());
                                    rsx! {
                                        MessageBubble {
                                            key: "{msg_key}",
                                            message: msg,
                                            transfer: transfer,
                                        }
                                    }
                                }
                            }
                        }
                    }

                    form { class: "composer-bar", onsubmit: on_send_text,
                        label {
                            class: "file-picker-label",
                            r#for: "media-file-picker",
                            title: "Attach encrypted image, video, or file (EXIF auto-stripped)",
                            "📎"
                        }
                        input {
                            id: "media-file-picker",
                            class: "hidden-file-input",
                            r#type: "file",
                            onchange: on_pick_file,
                        }
                        input {
                            class: "composer-input",
                            r#type: "text",
                            placeholder: "Write an encrypted message...",
                            value: "{draft_text}",
                            disabled: *sending.read(),
                            oninput: move |evt| draft_text.set(evt.value()),
                        }
                        button {
                            class: "send-btn",
                            r#type: "submit",
                            disabled: *sending.read() || draft_text.read().trim().is_empty(),
                            "Send"
                        }
                    }
                } else {
                    div { class: "empty-state",
                        div { class: "empty-state-icon", "🌐" }
                        h2 { "Welcome to AnytimeChat" }
                        p {
                            "Select a contact from the sidebar or add a peer via their Iroh EndpointId QR code to start a serverless Double Ratchet conversation."
                        }
                        button {
                            class: "primary-btn",
                            style: "max-width: 240px; margin-top: 6px;",
                            r#type: "button",
                            onclick: move |_| {
                                APP_STATE.write().show_contact_modal = true;
                            },
                            "Open My QR & Add Contact"
                        }
                    }
                }
            }
        }
    }
}

/// Renders a single E2EE chat bubble with Double Ratchet lock badge, delivery state,
/// and optional blurred-to-sharp media attachment + real-time MB/s progress bar.
#[component]
fn MessageBubble(message: UiMessage, transfer: Option<UiTransferProgress>) -> Element {
    let is_outgoing = message.direction == MessageDirection::Outgoing;
    let row_class = if is_outgoing {
        "msg-row outgoing"
    } else {
        "msg-row incoming"
    };
    let time_label = format_hh_mm(message.timestamp_ms);

    rsx! {
        div { class: "{row_class}",
            div { class: "msg-bubble",
                if let Some(media) = message.media {
                    MediaPreviewCard {
                        peer_id: message.peer_id.clone(),
                        media: media,
                        transfer: transfer,
                    }
                } else {
                    div { class: "msg-text", "{message.body}" }
                }

                div { class: "msg-footer",
                    span { class: "ratchet-lock", title: "Protected by Olm Double Ratchet", "🔒 E2EE" }
                    span { "{time_label}" }
                    if is_outgoing {
                        span {
                            class: format!("delivery-status {}", message.status.css_class()),
                            "{message.status.label()}"
                        }
                    }
                }
            }
        }
    }
}

/// Renders an inline blurred-to-sharp image/video preview card with resumable
/// 64 KiB chunk download controls and a real-time MB/s progress bar.
#[component]
fn MediaPreviewCard(
    peer_id: String,
    media: MediaAttachmentCard,
    transfer: Option<UiTransferProgress>,
) -> Element {
    let offer_for_dl = media.offer.clone();
    let peer_for_dl = peer_id.clone();
    let size_label = format_bytes(media.offer.total_size_bytes);
    let is_downloaded = media.local_decrypted_path.is_some();

    let (active_stage, pct, speed_label, chunk_label, error_text) = match transfer.as_ref() {
        Some(t) => (
            Some(t.stage),
            t.percent(),
            format!("{:.2} MB/s", t.speed_mb_per_sec),
            format!("{}/{} chunks", t.completed_chunks, t.total_chunks),
            t.error.clone(),
        ),
        None => (None, 0.0, String::new(), String::new(), None),
    };

    let is_busy = matches!(
        active_stage,
        Some(UiTransferStage::Downloading | UiTransferStage::DecryptingAndVerifying)
    );

    rsx! {
        div { class: "media-card",
            div { class: "media-preview-frame",
                if media.is_image {
                    if let Some(sharp_uri) = media.full_media_data_uri.as_ref() {
                        img {
                            class: "media-preview-img sharp",
                            src: "{sharp_uri}",
                            alt: "{media.offer.file_name}",
                        }
                        span { class: "media-overlay-badge", "✓ Decrypted · EXIF Stripped" }
                    } else if let Some(thumb_uri) = media.thumbnail_data_uri.as_ref() {
                        img {
                            class: "media-preview-img blurred",
                            src: "{thumb_uri}",
                            alt: "{media.offer.file_name}",
                        }
                        span { class: "media-overlay-badge", "Blurred Preview · Tap Download" }
                    } else {
                        div { class: "media-video-placeholder",
                            span { style: "font-size: 24px;", "🖼️" }
                            span { "Encrypted Image" }
                        }
                    }
                } else if media.is_video {
                    div { class: "media-video-placeholder",
                        span { style: "font-size: 26px;", "🎬" }
                        span { style: "font-weight: 600; color: var(--text-primary);", "Encrypted Video Stream" }
                        span { style: "font-size: 11.5px;",
                            if is_downloaded {
                                "Verified BLAKE3 & Decrypted"
                            } else {
                                "64 KiB Resumable ChaCha20-Poly1305"
                            }
                        }
                    }
                } else {
                    div { class: "media-video-placeholder",
                        span { style: "font-size: 26px;", "📄" }
                        span { style: "font-weight: 600; color: var(--text-primary);", "Encrypted Attachment" }
                    }
                }
            }

            div { class: "media-card-body",
                div { class: "media-file-header",
                    span { class: "media-file-name", "{media.offer.file_name}" }
                    span { class: "media-file-size", "{size_label}" }
                }

                if let Some(stage) = active_stage {
                    if stage != UiTransferStage::Completed {
                        {
                            let stage_label = match stage {
                                UiTransferStage::Downloading => {
                                    format!("{pct:.0}% · {speed_label}")
                                }
                                UiTransferStage::DecryptingAndVerifying => {
                                    "Verifying BLAKE3 & decrypting...".to_owned()
                                }
                                UiTransferStage::Failed => {
                                    "Paused — checkpoint saved".to_owned()
                                }
                                UiTransferStage::Completed => "100% Complete".to_owned(),
                            };
                            rsx! {
                                div { class: "transfer-progress-block",
                                    div { class: "progress-track",
                                        div {
                                            class: "progress-fill",
                                            style: format!("width: {pct:.1}%;"),
                                        }
                                    }
                                    div { class: "progress-stats",
                                        span { "{stage_label}" }
                                        span { "{chunk_label}" }
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(err) = error_text {
                    div { class: "alert-error", "{err}" }
                }

                if is_downloaded {
                    div {
                        style: "font-size: 11.5px; color: #6ee7b7; font-weight: 600;",
                        "✓ Verified & saved locally"
                    }
                } else {
                    button {
                        class: "secondary-btn",
                        r#type: "button",
                        disabled: is_busy,
                        onclick: move |_| {
                            let peer = peer_for_dl.clone();
                            let offer = offer_for_dl.clone();
                            spawn(async move {
                                let _ = start_media_download(peer, offer).await;
                            });
                        },
                        if is_busy {
                            "Downloading Encrypted Chunks..."
                        } else if active_stage == Some(UiTransferStage::Failed) {
                            "Resume Download"
                        } else {
                            "Download & Decrypt ({size_label})"
                        }
                    }
                }
            }
        }
    }
}
