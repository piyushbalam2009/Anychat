//! Passphrase creation and encrypted SQLCipher vault unlock screen with Argon2id
//! key derivation and live passphrase strength meter.

use dioxus::prelude::*;
use zeroize::Zeroizing;

use crate::state::{APP_STATE, evaluate_passphrase_strength, unlock_or_create_vault};

/// Onboarding / Vault Unlock screen shown until the local SQLCipher vault is unlocked.
#[component]
pub fn OnboardingView() -> Element {
    let vault_exists = APP_STATE.read().vault_exists;
    let mut passphrase = use_signal(String::new);
    let mut confirm_passphrase = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error_msg = use_signal(|| Option::<String>::None);

    let current_pass = passphrase.read().clone();
    let (strength_score, strength_label, strength_class) =
        evaluate_passphrase_strength(&current_pass);

    let can_submit = if *busy.read() {
        false
    } else if vault_exists {
        !current_pass.is_empty()
    } else {
        current_pass.chars().count() >= 8 && current_pass == *confirm_passphrase.read()
    };

    let on_submit = move |evt: FormEvent| {
        evt.prevent_default();
        if *busy.read() {
            return;
        }

        let raw_pass = passphrase.read().clone();
        let raw_confirm = confirm_passphrase.read().clone();

        if !vault_exists {
            if raw_pass.chars().count() < 8 {
                error_msg.set(Some(
                    "Choose a passphrase of at least 8 characters to protect your vault."
                        .to_owned(),
                ));
                return;
            }
            if raw_pass != raw_confirm {
                error_msg.set(Some("Passphrases do not match.".to_owned()));
                return;
            }
        } else if raw_pass.is_empty() {
            error_msg.set(Some("Enter your vault passphrase.".to_owned()));
            return;
        }

        // Move passphrase into Zeroizing memory and wipe UI signals immediately.
        let secret_pass = Zeroizing::new(raw_pass);
        passphrase.set(String::new());
        confirm_passphrase.set(String::new());
        error_msg.set(None);
        busy.set(true);

        spawn(async move {
            match unlock_or_create_vault(secret_pass).await {
                Ok(snapshot) => {
                    let mut state = APP_STATE.write();
                    state.unlocked = true;
                    state.vault_exists = true;
                    state.our_endpoint_id = Some(snapshot.our_endpoint_id);
                    state.our_ed25519_key = Some(snapshot.our_ed25519_key);
                    state.contacts = snapshot.contacts;
                    state.messages = snapshot.messages;
                    if state.active_peer.is_none() {
                        state.active_peer = state.contacts.first().map(|c| c.peer_id.clone());
                    }
                    state.status_banner = None;
                }
                Err(err) => {
                    error_msg.set(Some(err));
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "onboarding-shell",
            form { class: "onboarding-card", onsubmit: on_submit,
                div { class: "brand-header",
                    div { class: "brand-emblem", "🔐" }
                    div {
                        h1 { class: "brand-title", "AnytimeChat" }
                        p { class: "brand-subtitle",
                            if vault_exists {
                                "Unlock your local SQLCipher vault & P2P identity"
                            } else {
                                "Create your zero-trust encrypted vault & P2P identity"
                            }
                        }
                    }
                }

                div { class: "vault-spec-strip",
                    span { class: "spec-chip", "Argon2id 64 MiB" }
                    span { class: "spec-chip", "SQLCipher WAL" }
                    span { class: "spec-chip", "Olm Double Ratchet" }
                    span { class: "spec-chip", "Iroh QUIC P2P" }
                }

                div { class: "form-group",
                    label { class: "form-label", r#for: "vault-passphrase",
                        span {
                            if vault_exists {
                                "Vault Passphrase"
                            } else {
                                "Master Vault Passphrase"
                            }
                        }
                    }
                    input {
                        id: "vault-passphrase",
                        class: "text-input",
                        r#type: "password",
                        placeholder: if vault_exists {
                            "Enter your master passphrase..."
                        } else {
                            "Minimum 8 characters (12+ recommended)..."
                        },
                        value: "{passphrase}",
                        disabled: *busy.read(),
                        oninput: move |evt| passphrase.set(evt.value()),
                    }
                }

                div { class: "strength-meter",
                    div { class: "strength-bars",
                        for segment in 1u8..=4u8 {
                            div {
                                key: "{segment}",
                                class: if strength_score >= segment {
                                    format!("strength-segment {strength_class}")
                                } else {
                                    "strength-segment".to_owned()
                                },
                            }
                        }
                    }
                    div { class: "strength-meta",
                        span { "{strength_label}" }
                        span { "m=64MiB · t=3 · p=4" }
                    }
                }

                if !vault_exists {
                    div { class: "form-group",
                        label { class: "form-label", r#for: "vault-confirm",
                            span { "Confirm Passphrase" }
                        }
                        input {
                            id: "vault-confirm",
                            class: "text-input",
                            r#type: "password",
                            placeholder: "Re-enter passphrase to verify...",
                            value: "{confirm_passphrase}",
                            disabled: *busy.read(),
                            oninput: move |evt| confirm_passphrase.set(evt.value()),
                        }
                    }
                }

                if let Some(err) = error_msg.read().as_ref() {
                    div { class: "alert-error", "{err}" }
                }

                if *busy.read() {
                    div { class: "alert-info",
                        "Deriving Argon2id vault key and connecting to global P2P relay..."
                    }
                }

                button {
                    class: "primary-btn",
                    r#type: "submit",
                    disabled: !can_submit,
                    if *busy.read() {
                        "Unlocking Vault..."
                    } else if vault_exists {
                        "Unlock Vault"
                    } else {
                        "Initialize Encrypted Vault"
                    }
                }
            }
        }
    }
}
