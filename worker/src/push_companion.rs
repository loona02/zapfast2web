// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use worker::{
    durable_object, wasm_bindgen, wasm_bindgen_futures, DurableObject, Env, Method, Request,
    Response, Result, State, Url, WebSocket, WebSocketIncomingMessage, WebSocketPair,
};

use crate::companion::{self, Companion, Link};
use crate::log::{self, Level, Once};
use crate::relay;

const PRESENCE: &str = "presence";

// One line per refusal reason per isolate: a flood must not spend the day's
// log allowance on a single reason.
static REFUSED_TARGET: Once = Once::new();
static REFUSED_SESSIONS: Once = Once::new();

#[durable_object]
pub struct PushCompanion {
    state: State,
    sessions: Arc<AtomicUsize>,
    companion: Rc<RefCell<Companion>>,
    alarm_ms: i64,
    /// Whether the alarm has been armed for this object's life.
    armed: Cell<bool>,
    /// Whether the push target was loaded from storage for this object's life.
    configured: Cell<bool>,
}

#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl DurableObject for PushCompanion {
    fn new(state: State, env: Env) -> Self {
        let alarm_ms = env
            .var("PUSH_ALARM_SECONDS")
            .ok()
            .and_then(|value| value.to_string().parse::<i64>().ok())
            .map_or(30_000, |seconds| seconds.saturating_mul(1000));
        Self {
            state,
            sessions: Arc::new(AtomicUsize::new(0)),
            companion: Rc::new(RefCell::new(Companion::new())),
            alarm_ms,
            armed: Cell::new(false),
            configured: Cell::new(false),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.arm().await;
        self.configure().await;
        match req.path().as_str() {
            "/ws/relay" => self.relay(&req),
            "/ws/presence" => self.presence(),
            "/api/setup" => self.setup(req).await,
            "/api/presence-end" => self.presence_end().await,
            _ => Response::error("not found", 404),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.armed.set(false);
        self.arm().await;
        self.drain().await;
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
        _ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        let live = self.state.get_websockets_with_tag(PRESENCE).len();
        self.companion.borrow_mut().set_browsers(live);
        self.drain().await;
        Ok(())
    }
}

impl PushCompanion {
    fn relay(&self, req: &Request) -> Result<Response> {
        let Some(target) = relay_target(req) else {
            REFUSED_TARGET.log(
                Level::Warn,
                "relay",
                "Refused a socket to a target outside WhatsApp",
            );
            return Response::error("the relay only opens WhatsApp endpoints", 403);
        };
        let Some(slot) = relay::SessionSlot::take(&self.sessions) else {
            REFUSED_SESSIONS.log(
                Level::Warn,
                "relay",
                "Refused a socket, the session cap is reached",
            );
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
        self.state.accept_websocket_with_tags(&server, &[PRESENCE]);
        let live = self.state.get_websockets_with_tag(PRESENCE).len();
        self.companion.borrow_mut().set_browsers(live);
        Response::from_websocket(client)
    }

    async fn setup(&self, req: Request) -> Result<Response> {
        let mut req = req;
        if req.method() == Method::Post {
            let Setup { url, topic } = req.json().await?;
            self.state.storage().put("push_url", &url).await?;
            self.state.storage().put("push_topic", &topic).await?;
            self.companion.borrow_mut().set_push(url, topic);
            return Response::from_json(&serde_json::json!({ "ok": true }));
        }
        let started = self.companion.borrow_mut().begin();
        if started {
            let outcome = companion::spawn(Rc::clone(&self.companion)).await;
            if let Err(error) = outcome {
                self.companion.borrow_mut().link_failed(error);
            }
        }
        for _ in 0..50 {
            let (qr, link) = {
                let companion = self.companion.borrow();
                (companion.qr(), companion.link())
            };
            let state = link_state(&link);
            if let Some(qr) = qr {
                return Response::from_json(&serde_json::json!({ "qr": qr, "link": state }));
            }
            if matches!(state, "connected" | "failed") {
                break;
            }
            gloo_timers::future::TimeoutFuture::new(200).await;
        }
        let (qr, link) = {
            let companion = self.companion.borrow();
            (companion.qr(), companion.link())
        };
        let state = link_state(&link);
        let qr = qr.map_or(serde_json::Value::Null, serde_json::Value::String);
        Response::from_json(&serde_json::json!({ "qr": qr, "link": state }))
    }

    async fn presence_end(&self) -> Result<Response> {
        self.drain().await;
        Response::from_json(&serde_json::json!({ "ok": true }))
    }

    async fn arm(&self) {
        if self.armed.replace(true) {
            return;
        }
        if let Err(error) = self.state.storage().set_alarm(self.alarm_ms).await {
            log::warn("companion", &format!("Could not arm the alarm: {error}"));
        }
    }

    /// Loads the stored push target once per object life.
    async fn configure(&self) {
        if self.configured.replace(true) {
            return;
        }
        let Ok(Some(url)) = self.state.storage().get::<String>("push_url").await else {
            return;
        };
        if let Ok(Some(topic)) = self.state.storage().get::<String>("push_topic").await {
            self.companion.borrow_mut().set_push(url, topic);
        }
    }

    /// Sends out whatever the queue holds for a push.
    async fn drain(&self) {
        let (notices, push) = {
            let mut companion = self.companion.borrow_mut();
            let push = companion.push_target();
            (companion.take_dispatches(), push)
        };
        companion::dispatch(notices, push).await;
    }
}

fn relay_target(req: &Request) -> Option<Url> {
    let url = req.url().ok()?;
    url.query_pairs()
        .find(|(name, _)| name == "url")
        .and_then(|(_, value)| crate::allowlist::whatsapp_target(&value))
}

const fn link_state(link: &Link) -> &'static str {
    match link {
        Link::Starting => "starting",
        Link::Unlinked => "unlinked",
        Link::Connecting => "connecting",
        Link::Connected => "connected",
        Link::Disconnected(_) => "disconnected",
        Link::Failed(_) => "failed",
    }
}

/// Where the pushes go
#[derive(serde::Deserialize)]
struct Setup {
    url: String,
    topic: String,
}
