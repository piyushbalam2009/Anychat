//! Cross-platform Dioxus 0.7 desktop & Android mobile client for AnytimeChat.
//!
//! Boots a dedicated multi-threaded Tokio runtime for Iroh QUIC P2P networking,
//! Argon2id key derivation, SQLCipher vault storage, and resumable 64 KiB chunked
//! media streaming, while driving the reactive UI via Dioxus `GlobalSignal`.

#![forbid(unsafe_code)]
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod components;
mod state;
mod styles;

#[cfg(not(target_os = "android"))]
use dioxus::desktop::Config;
#[cfg(not(target_os = "android"))]
use dioxus::desktop::tao::dpi::LogicalSize;
#[cfg(not(target_os = "android"))]
use dioxus::desktop::tao::window::WindowBuilder;
use dioxus::prelude::*;

use crate::components::chat_view::ChatView;
use crate::components::contact_modal::ContactModal;
use crate::components::onboarding::OnboardingView;
use crate::state::{APP_STATE, apply_ui_update, init_tokio_runtime, take_ui_update_receiver};
use crate::styles::APP_STYLESHEET;

#[cfg(not(target_os = "android"))]
fn main() {
    if let Err(err) = init_tokio_runtime() {
        eprintln!("AnytimeChat fatal startup error: {err}");
        return;
    }

    let window = WindowBuilder::new()
        .with_title("AnytimeChat")
        .with_resizable(true)
        .with_inner_size(LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(LogicalSize::new(780.0, 520.0));

    let desktop_cfg = Config::new().with_window(window);

    dioxus::LaunchBuilder::desktop()
        .with_cfg(desktop_cfg)
        .launch(App);
}

#[cfg(target_os = "android")]
fn main() {
    if let Err(err) = init_tokio_runtime() {
        eprintln!("AnytimeChat fatal startup error: {err}");
        return;
    }

    dioxus::launch(App);
}

/// Root Dioxus component mounting the embedded dark-mode stylesheet, background
/// P2P-to-UI update bridge, and active screen (Onboarding vs Chat Workspace).
#[component]
fn App() -> Element {
    // Bridge background Tokio P2P & media events onto the Dioxus UI runtime context.
    use_future(move || async move {
        if let Some(mut rx) = take_ui_update_receiver().await {
            while let Some(update) = rx.recv().await {
                let mut state = APP_STATE.write();
                apply_ui_update(&mut state, update);
            }
        }
    });

    let (unlocked, show_contact_modal) = {
        let state = APP_STATE.read();
        (state.unlocked, state.show_contact_modal)
    };

    rsx! {
        style { "{APP_STYLESHEET}" }

        if !unlocked {
            OnboardingView {}
        } else {
            ChatView {}
            if show_contact_modal {
                ContactModal {}
            }
        }
    }
}
