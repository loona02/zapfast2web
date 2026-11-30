// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The worker's half of the `postMessage` bridge.

use std::rc::Rc;

use wasm_bindgen::JsCast as _;
use zapfast::backend::wire::{WireCommand, WireEvent, decode};
use zapfast::backend::{Backend, Command, PickedFile, Waker};
use zapfast::paths::AppDirs;

pub fn run() -> Result<(), wasm_bindgen::JsValue> {
    let scope = worker_scope()?;
    let dirs = AppDirs::discover();
    let waker = Waker::default();
    let mut started = Backend::spawn(dirs.as_account(), waker);
    // The page cannot reach the startup permit; spend it before the backend is shared, or the loop would never begin.
    if let Some(startup) = started.take_startup() {
        let _ = startup.send(());
    }
    let backend = Rc::new(started);

    let sender = backend.clone();
    let on_message = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::MessageEvent)>::new(
        move |event: web_sys::MessageEvent| {
            let Ok(text) = event.data().dyn_into::<js_sys::JsString>() else {
                return;
            };
            let Ok(command) = serde_json::from_str::<WireCommand>(&String::from(text)) else {
                log::warn!("Unknown command");
                return;
            };
            sender.send(to_command(command));
        },
    );
    scope.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    on_message.forget();

    let poller = backend;
    let drain = async move {
        loop {
            for event in poller.poll() {
                if let Some(wire) = WireEvent::from_event(&event)
                    && let Ok(text) = serde_json::to_string(&wire)
                {
                    let _ = scope.post_message(&js_sys::JsString::from(text));
                }
            }
            // A worker has no animation frames; the page's waker repaints when its half receives an event.
            gloo_timers::future::TimeoutFuture::new(50).await;
        }
    };
    wasm_bindgen_futures::spawn_local(drain);
    Ok(())
}

fn to_command(command: WireCommand) -> Command {
    match command {
        WireCommand::Reconnect => Command::Reconnect,
        WireCommand::Unlink => Command::Unlink,
        WireCommand::Shutdown => Command::Shutdown,
        WireCommand::PairWithPhone { phone } => Command::PairWithPhone(phone),
        WireCommand::SendText { chat, text } => Command::SendText {
            chat,
            text,
            quoting: None,
            mentions: Vec::new(),
            preview: None,
        },
        WireCommand::MarkRead { chat, receipts } => Command::MarkRead { chat, receipts },
        WireCommand::LoadChat { chat, before } => Command::LoadChat { chat, before },
        WireCommand::SetPinned { chat, pinned } => Command::SetPinned(chat, pinned),
        WireCommand::SetMuted { chat, until } => Command::SetMuted(chat, until),
        WireCommand::Download {
            manual,
            card,
            chat,
            message,
        } => Command::Download {
            manual,
            card,
            chat,
            message,
        },
        WireCommand::SendImage {
            chat,
            width,
            height,
            rgba,
            view_once,
            caption,
            mentions,
        } => Command::SendImage {
            chat,
            width,
            height,
            rgba: decode(&rgba),
            view_once,
            caption,
            mentions,
            quoting: None,
        },
        WireCommand::SendFilesBytes {
            chat,
            files,
            view_once,
            caption,
            mentions,
        } => Command::SendFilesBytes {
            chat,
            files: files
                .into_iter()
                .map(|file| PickedFile {
                    name: file.name,
                    mime: file.mime,
                    bytes: decode(&file.data),
                })
                .collect(),
            view_once,
            caption,
            mentions,
            quoting: None,
        },
    }
}

fn worker_scope() -> Result<web_sys::DedicatedWorkerGlobalScope, wasm_bindgen::JsValue> {
    js_sys::global()
        .dyn_into::<web_sys::DedicatedWorkerGlobalScope>()
        .map_err(|_| "this WebAssembly is not running in a dedicated worker".into())
}

#[cfg(test)]
mod tests {
    use super::to_command;
    use wasm_bindgen_test::wasm_bindgen_test;
    use zapfast::backend::Command;
    use zapfast::backend::wire::WireCommand;

    // The crate only builds for wasm, so this runs through wasm-bindgen-test.
    #[wasm_bindgen_test]
    fn a_pair_with_phone_command_carries_its_phone_number() {
        let text = r#"{"type":"pair_with_phone","phone":"34600111222"}"#;
        let command: WireCommand =
            serde_json::from_str(text).expect("the wire carries the command");
        assert!(matches!(
            to_command(command),
            Command::PairWithPhone(phone) if phone == "34600111222"
        ));
    }
}
