// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use worker::{
    durable_object, wasm_bindgen, DurableObject, Env, Request, Response, Result, State, WebSocket,
    WebSocketIncomingMessage, WebSocketPair,
};

#[durable_object]
pub struct PushCompanion {
    state: State,
}

#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl DurableObject for PushCompanion {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        if req.path() != "/ws/presence" {
            return Response::error("not found", 404);
        }
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        self.state.accept_web_socket(&server);
        Response::from_websocket(client)
    }

    async fn alarm(&self) -> Result<Response> {
        // placeholder: the alarm-mode push scheduler lands in a later update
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
