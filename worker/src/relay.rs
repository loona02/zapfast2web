// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Chat socket relay

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use futures_util::StreamExt as _;
use wasm_bindgen::JsCast as _;
use worker::{Fetch, Method, Request, RequestInit, Result, Url, WebSocket, WebsocketEvent};

const WHATSAPP_WEB_ORIGIN: &str = "https://web.whatsapp.com";

// Bounds what a public worker URL can be made to hold open.
const MAX_SESSIONS: usize = 4;

pub struct SessionSlot {
    sessions: Arc<AtomicUsize>,
}

impl SessionSlot {
    pub fn take(sessions: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = sessions.load(Ordering::SeqCst);
        while current < MAX_SESSIONS {
            match sessions.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(Self {
                        sessions: Arc::clone(sessions),
                    })
                }
                Err(observed) => current = observed,
            }
        }
        None
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.sessions.fetch_sub(1, Ordering::SeqCst);
    }
}

pub async fn serve(target: Url, browser: WebSocket, _slot: SessionSlot) {
    enum Side {
        Browser,
        Whatsapp,
    }
    // Lines name the host only: the path and the query carry tokens.
    let host = crate::log::host_of(target.as_str());
    let whatsapp = match dial(&target).await {
        Ok(whatsapp) => whatsapp,
        Err(error) => {
            crate::log::warn("relay", &format!("Could not dial {host}: {error}"));
            let _ = browser.close(Some(1011), Some("the relay could not dial WhatsApp"));
            return;
        }
    };
    if let Err(error) = whatsapp.accept() {
        crate::log::warn(
            "relay",
            &format!("Could not accept WhatsApp's socket: {error}"),
        );
        let _ = browser.close(
            Some(1011),
            Some("the relay could not accept WhatsApp's socket"),
        );
        return;
    }
    crate::log::info("relay", &format!("Session opened to {host}"));

    let browser_events = browser.events();
    let whatsapp_events = whatsapp.events();
    let mut pump = match (browser_events, whatsapp_events) {
        (Ok(browser_events), Ok(whatsapp_events)) => futures_util::stream::select(
            browser_events.map(|event| (Side::Browser, event)),
            whatsapp_events.map(|event| (Side::Whatsapp, event)),
        ),
        (Err(error), _) | (_, Err(error)) => {
            crate::log::warn("relay", &format!("Could not read a socket: {error}"));
            let _ = browser.close(Some(1011), Some("the relay could not read a socket"));
            let _ = whatsapp.close(Some(1011), Some("the relay could not read a socket"));
            return;
        }
    };
    while let Some((side, event)) = pump.next().await {
        let to = match side {
            Side::Browser => &whatsapp,
            Side::Whatsapp => &browser,
        };
        match event {
            Ok(WebsocketEvent::Message(message)) => {
                let sent = if let Some(bytes) = message_bytes(message.as_ref()).await {
                    to.send_with_bytes(bytes)
                } else if let Some(text) = message.text() {
                    to.send_with_str(text)
                } else {
                    Ok(())
                };
                if sent.is_err() {
                    break;
                }
            }
            Ok(WebsocketEvent::Close(event)) => {
                let code = if event.code() == 0 {
                    1000
                } else {
                    event.code()
                };
                let _ = to.close(Some(code), Some(event.reason()));
                break;
            }
            Err(error) => {
                crate::log::warn("relay", &format!("A socket failed: {error}"));
                let _ = browser.close(Some(1011), Some("the relay's socket failed"));
                let _ = whatsapp.close(Some(1011), Some("the relay's socket failed"));
                break;
            }
        }
    }
    drop(pump);
    let _ = browser.close(Some(1000), Some("the relay session ended"));
    let _ = whatsapp.close(Some(1000), Some("the relay session ended"));
}

async fn dial(target: &Url) -> Result<WebSocket> {
    let mut https = target.clone();
    let scheme = match target.scheme() {
        "wss" => "https",
        _ => "http",
    };
    https
        .set_scheme(scheme)
        .map_err(|()| worker::Error::RustError("the relay target has no dialable scheme".into()))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get);
    let mut request = Request::new_with_init(https.as_str(), &init)?;
    let headers = request.headers_mut()?;
    headers.set("Upgrade", "websocket")?;
    headers.set("Origin", WHATSAPP_WEB_ORIGIN)?;
    let response = Fetch::Request(request).send().await?;
    response
        .websocket()
        .ok_or_else(|| worker::Error::RustError("WhatsApp did not answer a WebSocket".into()))
}

async fn message_bytes(event: &web_sys::MessageEvent) -> Option<Vec<u8>> {
    let data = event.data();
    if let Some(view) = wasm_bindgen::JsCast::dyn_ref::<js_sys::Uint8Array>(&data) {
        return Some(view.to_vec());
    }
    if let Some(buffer) = wasm_bindgen::JsCast::dyn_ref::<js_sys::ArrayBuffer>(&data) {
        return Some(js_sys::Uint8Array::new(buffer).to_vec());
    }
    let blob = wasm_bindgen::JsCast::dyn_ref::<web_sys::Blob>(&data)?;
    let buffer = wasm_bindgen_futures::JsFuture::from(blob.array_buffer())
        .await
        .ok()?;
    let buffer = buffer.dyn_into::<js_sys::ArrayBuffer>().ok()?;
    Some(js_sys::Uint8Array::new(&buffer).to_vec())
}
