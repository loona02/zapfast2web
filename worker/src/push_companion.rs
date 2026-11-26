// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use worker::{
    durable_object, wasm_bindgen, wasm_bindgen_futures, DurableObject, Env, Request, Response,
    Result, State, Url, WebSocket, WebSocketIncomingMessage, WebSocketPair,
};

use crate::relay;

#[durable_object]
pub struct PushCompanion {
    state: State,
    sessions: Arc<AtomicUsize>,
}

#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl DurableObject for PushCompanion {
    fn new(state: State, _env: Env) -> Self {
        Self {
            state,
            sessions: Arc::new(AtomicUsize::new(0)),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match req.path().as_str() {
            "/ws/relay" => self.relay(&req),
            "/ws/presence" => self.presence(),
            _ => Response::error("not found", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        // placeholder
        self.state.storage().set_alarm(30_000i64).await?;
        Response::empty()
    }

    async fn websocket_message(&self, ws: WebSocket, msg: WebSocketIncomingMessage) -> Result<()> {
        if let WebSocketIncomingMessage::String(text) = msg {
            if text == "ping" {
                ws.send_with_str("pong")?;
            }
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        ws.close(Some(1000), Some("presence closed"))?;
        Ok(())
    }
}

impl PushCompanion {
    fn relay(&self, req: &Request) -> Result<Response> {
        let Some(target) = relay_target(req) else {
            return Response::error("the relay only opens WhatsApp endpoints", 403);
        };
        let Some(slot) = relay::SessionSlot::take(&self.sessions) else {
            return Response::error("too many relay sessions, try again shortly", 429);
        };
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        server.accept()?;
        let session = relay::serve(target, server, slot);
        wasm_bindgen_futures::spawn_local(session);
        Response::from_websocket(client)
    }

    fn presence(&self) -> Result<Response> {
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        self.state.accept_web_socket(&server);
        Response::from_websocket(client)
    }
}

fn relay_target(req: &Request) -> Option<Url> {
    let url = req.url().ok()?;
    url.query_pairs()
        .find(|(name, _)| name == "url")
        .and_then(|(_, value)| crate::allowlist::whatsapp_target(&value))
}
