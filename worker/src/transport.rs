// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! WebSocket transport dialing `WhatsApp` directly from the Durable Object.

use std::sync::Arc;

use async_trait::async_trait;
use wasm_bindgen::JsCast as _;
use whatsapp_rust::transport::{Transport, TransportEvent, TransportFactory};
use whatsapp_rust::wacore::net::{DisconnectReason, WHATSAPP_WEB_WS_URLS};
use worker::worker_sys::ext::ResponseExt as _;

pub struct ObjectTransportFactory;

impl ObjectTransportFactory {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ObjectTransportFactory {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait(?Send)]
impl TransportFactory for ObjectTransportFactory {
    async fn create_transport(
        &self,
    ) -> Result<(Arc<dyn Transport>, async_channel::Receiver<TransportEvent>), anyhow::Error> {
        let (sink, events) = async_channel::unbounded();
        let mut last = String::new();
        for url in WHATSAPP_WEB_WS_URLS {
            let target = format!("{url}?ed=25519");
            match ObjectTransport::dial(&target, sink.clone()).await {
                Ok(transport) => {
                    let _ = sink.try_send(TransportEvent::Connected);
                    return Ok((Arc::new(transport), events));
                }
                Err(error) => last = format!("{target}: {error:?}"),
            }
        }
        Err(anyhow::anyhow!("no WhatsApp endpoint answered: {last}"))
    }
}

pub struct ObjectTransport {
    socket: web_sys::WebSocket,
    sink: async_channel::Sender<TransportEvent>,
}

impl ObjectTransport {
    async fn dial(
        url: &str,
        sink: async_channel::Sender<TransportEvent>,
    ) -> Result<Self, anyhow::Error> {
        let target = https_of_wss(url)?;
        let init = web_sys::RequestInit::new();
        init.set_method("GET");
        let headers = web_sys::Headers::new()
            .map_err(|error| anyhow::anyhow!("could not build the dial's headers: {error:?}"))?;
        let _ = headers
            .append("upgrade", "websocket")
            .map_err(|error| anyhow::anyhow!("could not set the dial's headers: {error:?}"));
        init.set_headers(headers.as_ref());
        let request = web_sys::Request::new_with_str_and_init(&target, &init)
            .map_err(|error| anyhow::anyhow!("could not build the dial: {error:?}"))?;
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let answer = wasm_bindgen_futures::JsFuture::from(scope.fetch_with_request(&request))
            .await
            .map_err(|error| anyhow::anyhow!("the dial failed: {error:?}"))?;
        let response: web_sys::Response = answer.unchecked_into();
        let socket = response
            .websocket()
            .ok_or_else(|| anyhow::anyhow!("the endpoint did not accept a WebSocket: {target}"))?;
        socket.set_binary_type(web_sys::BinaryType::Arraybuffer);

        let data_sink = sink.clone();
        let on_message = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::MessageEvent)>::new(
            move |event: web_sys::MessageEvent| {
                if let Ok(buffer) = event.data().dyn_into::<js_sys::ArrayBuffer>() {
                    let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                    let _ =
                        data_sink.try_send(TransportEvent::DataReceived(bytes::Bytes::from(bytes)));
                }
            },
        );
        let close_sink = sink.clone();
        let on_close = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::CloseEvent)>::new(
            move |event: web_sys::CloseEvent| {
                let _ = close_sink.try_send(TransportEvent::Disconnected(
                    DisconnectReason::ServerClose {
                        code: if event.code() == 0 {
                            None
                        } else {
                            Some(event.code())
                        },
                        reason: event.reason(),
                    },
                ));
            },
        );
        socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));
        std::mem::forget(on_message);
        std::mem::forget(on_close);
        Ok(Self { socket, sink })
    }
}

fn https_of_wss(url: &str) -> Result<String, anyhow::Error> {
    if let Some(rest) = url.strip_prefix("wss://") {
        return Ok(format!("https://{rest}"));
    }
    if let Some(rest) = url.strip_prefix("ws://") {
        return Ok(format!("http://{rest}"));
    }
    Err(anyhow::anyhow!(
        "the WebSocket URL has no fetchable scheme: {url}"
    ))
}

#[async_trait(?Send)]
impl Transport for ObjectTransport {
    async fn send(&self, data: bytes::Bytes) -> Result<(), anyhow::Error> {
        self.socket
            .send_with_u8_array(&data)
            .map_err(|error| anyhow::anyhow!("the WebSocket refused a send: {error:?}"))
    }

    async fn disconnect(&self) {
        let _ = self
            .sink
            .try_send(TransportEvent::Disconnected(DisconnectReason::Unknown));
        let _ = self.socket.close();
    }
}
