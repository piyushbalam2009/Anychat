//! Contact discovery, scannable EndpointId SVG QR code, and 60-digit Safety Number
//! out-of-band MITM verification modal.

use dioxus::prelude::*;

use crate::state::{
    APP_STATE, add_or_handshake_contact, render_endpoint_qr_svg, set_contact_verified,
};

/// Modal dialog for sharing our EndpointId QR code, adding a peer, and verifying
/// 60-digit cryptographic Safety Numbers.
#[component]
pub fn ContactModal() -> Element {
    let mut peer_input = use_signal(String::new);
    let mut alias_input = use_signal(String::new);
    let mut copied = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut feedback = use_signal(|| Option::<(bool, String)>::None);

    let (our_endpoint_str, inspect_contact) = {
        let state = APP_STATE.read();
        let endpoint = state
            .our_endpoint_id
            .map(|id| id.to_string())
            .unwrap_or_default();
        let target_peer = state
            .modal_inspect_peer
            .clone()
            .or_else(|| state.active_peer.clone());
        let contact = target_peer
            .as_deref()
            .and_then(|pid| state.contacts.iter().find(|c| c.peer_id == pid).cloned());
        (endpoint, contact)
    };

    let qr_svg = render_endpoint_qr_svg(&our_endpoint_str);
    let endpoint_for_copy = our_endpoint_str.clone();

    let on_close = move |_| {
        let mut state = APP_STATE.write();
        state.show_contact_modal = false;
        state.modal_inspect_peer = None;
    };

    let on_copy = move |_| {
        let id_to_copy = endpoint_for_copy.clone();
        // EndpointId is strictly ASCII alphanumeric; filter defensively before JS eval.
        let safe_id: String = id_to_copy
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        copied.set(true);
        spawn(async move {
            let js = format!(r#"navigator.clipboard.writeText("{safe_id}");"#);
            let _ = document::eval(&js).await;
        });
    };

    let on_add_contact = move |evt: FormEvent| {
        evt.prevent_default();
        if *busy.read() {
            return;
        }
        let target = peer_input.read().trim().to_owned();
        if target.is_empty() {
            feedback.set(Some((false, "Paste a friend's EndpointId first.".to_owned())));
            return;
        }
        let alias = alias_input.read().trim().to_owned();
        let alias_opt = if alias.is_empty() { None } else { Some(alias) };

        busy.set(true);
        feedback.set(None);

        spawn(async move {
            match add_or_handshake_contact(target, alias_opt).await {
                Ok(contact) => {
                    let added_id = contact.peer_id.clone();
                    let mut state = APP_STATE.write();
                    if let Some(existing) =
                        state.contacts.iter_mut().find(|c| c.peer_id == added_id)
                    {
                        existing.alias = contact.alias.or_else(|| existing.alias.clone());
                        existing.online = contact.online;
                        if existing.safety_number.is_empty() {
                            existing.safety_number = contact.safety_number;
                        }
                    } else {
                        state.contacts.push(contact);
                    }
                    state.select_peer(&added_id);
                    state.modal_inspect_peer = Some(added_id);
                    peer_input.set(String::new());
                    alias_input.set(String::new());
                    feedback.set(Some((
                        true,
                        "Contact added & signed PreKeyBundle dispatched. Verify the 60-digit Safety Number below."
                            .to_owned(),
                    )));
                }
                Err(err) => {
                    feedback.set(Some((false, err)));
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        div {
            class: "modal-backdrop",
            onclick: on_close,

            div {
                class: "modal-card",
                onclick: move |evt| evt.stop_propagation(),

                div { class: "modal-header",
                    h2 { class: "modal-title", "P2P Identity & Contact Verification" }
                    button { class: "secondary-btn", onclick: on_close, "Close" }
                }

                // Section 1: Our EndpointId QR Code & Copy Button
                div { class: "modal-section",
                    div { class: "section-title", "Your Global Iroh EndpointId" }
                    div { class: "qr-identity-layout",
                        div { class: "qr-box",
                            if let Some(svg_markup) = qr_svg {
                                div { dangerous_inner_html: "{svg_markup}" }
                            } else {
                                span { "QR unavailable" }
                            }
                        }
                        div { class: "endpoint-copy-box",
                            div { class: "endpoint-code", "{our_endpoint_str}" }
                            button {
                                class: "secondary-btn",
                                r#type: "button",
                                onclick: on_copy,
                                if *copied.read() {
                                    "✓ Copied EndpointId"
                                } else {
                                    "Copy EndpointId"
                                }
                            }
                            p { class: "brand-subtitle",
                                "Share this QR code or EndpointId out-of-band. No phone number, email, or central server account is required."
                            }
                        }
                    }
                }

                // Section 2: Add Friend by EndpointId
                form { class: "modal-section", onsubmit: on_add_contact,
                    div { class: "section-title", "Add Contact by EndpointId" }
                    div { class: "form-group",
                        input {
                            class: "text-input mono",
                            r#type: "text",
                            placeholder: "Paste or scan friend's EndpointId...",
                            value: "{peer_input}",
                            disabled: *busy.read(),
                            oninput: move |evt| peer_input.set(evt.value()),
                        }
                    }
                    div { class: "form-group",
                        input {
                            class: "text-input",
                            r#type: "text",
                            placeholder: "Optional display alias (e.g. Alice)...",
                            value: "{alias_input}",
                            disabled: *busy.read(),
                            oninput: move |evt| alias_input.set(evt.value()),
                        }
                    }

                    if let Some((ok, msg)) = feedback.read().as_ref() {
                        div {
                            class: if *ok { "alert-info" } else { "alert-error" },
                            "{msg}"
                        }
                    }

                    button {
                        class: "primary-btn",
                        r#type: "submit",
                        disabled: *busy.read(),
                        if *busy.read() {
                            "Exchanging Signed PreKey Bundle..."
                        } else {
                            "Add Contact & Initiate E2EE"
                        }
                    }
                }

                // Section 3: 60-Digit Safety Number Verification Badge
                if let Some(contact) = inspect_contact {
                    {
                        let peer_id_toggle = contact.peer_id.clone();
                        let next_verified = !contact.verified;
                        let groups: Vec<String> = contact
                            .safety_number
                            .split_whitespace()
                            .map(str::to_owned)
                            .collect();

                        rsx! {
                            div { class: "modal-section",
                                div { class: "section-title",
                                    "60-Digit Safety Number · {contact.display_name()}"
                                }

                                if groups.len() == 12 {
                                    div { class: "safety-grid",
                                        for (idx, group) in groups.iter().enumerate() {
                                            span {
                                                key: "{idx}",
                                                class: "safety-group",
                                                "{group}"
                                            }
                                        }
                                    }
                                } else {
                                    div { class: "alert-info",
                                        "Safety Number will populate once this peer's signed PreKeyBundle arrives."
                                    }
                                }

                                div { class: "verify-toggle-row",
                                    div {
                                        div {
                                            style: "font-weight: 600; font-size: 13px;",
                                            if contact.verified {
                                                "🛡️ Verified E2EE Contact"
                                            } else {
                                                "⚠️ Unverified Identity"
                                            }
                                        }
                                        div { class: "brand-subtitle",
                                            "Compare these 60 digits over voice or in person to rule out MITM attacks."
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if contact.verified {
                                            "toggle-btn verified"
                                        } else {
                                            "toggle-btn unverified"
                                        },
                                        onclick: move |_| {
                                            let pid = peer_id_toggle.clone();
                                            spawn(async move {
                                                if set_contact_verified(pid.clone(), next_verified).await.is_ok() {
                                                    let mut state = APP_STATE.write();
                                                    if let Some(c) = state.contacts.iter_mut().find(|c| c.peer_id == pid) {
                                                        c.verified = next_verified;
                                                    }
                                                }
                                            });
                                        },
                                        if contact.verified {
                                            "Verified E2EE ✓"
                                        } else {
                                            "Mark Verified E2EE"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
