// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use worker::{
    durable_object, wasm_bindgen, wasm_bindgen_futures, DurableObject, Env, Method, Request,
    Response, Result, State, Url, WebSocket, WebSocketIncomingMessage, WebSocketPair,
};

use crate::companion::{self, Companion, Link};
use crate::gate_guard;
use crate::log::{self, Level, Once};
use crate::registry::{self, Registry};
use crate::relay;

const PRESENCE: &str = "presence";

// One line per refusal reason per isolate: a flood must not spend the day's
// log allowance on a single reason.
static REFUSED_TARGET: Once = Once::new();
static REFUSED_SESSIONS: Once = Once::new();
static REFUSED_SETUP: Once = Once::new();
static REFUSED_RELAY_TICKET: Once = Once::new();
static REFUSED_PRESENCE_TICKET: Once = Once::new();

/// The close code and reason of a socket the object closes for a revoked
/// device. The browser reconnects, its ticket request is refused, and the
/// card says the device was unlinked.
const UNLINKED: u16 = 4000;
const UNLINKED_REASON: &str = "unlinked from another device";

#[durable_object]
pub struct PushCompanion {
    state: State,
    /// The relay sockets: their book, and the handles a revoke closes.
    sockets: Rc<RefCell<RelaySockets>>,
    companion: Rc<RefCell<Companion>>,
    alarm_ms: i64,
    /// Whether the alarm has been armed for this object's life.
    armed: Cell<bool>,
    /// Whether the push target was loaded from storage for this object's life.
    configured: Cell<bool>,
    /// The gate: registry and key, loaded once per object life.
    guard: RefCell<Option<Rc<gate_guard::Guard>>>,
    /// Whether the gate was loaded (or its absence decided) for this life.
    gated: Cell<bool>,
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
            sockets: Rc::new(RefCell::new(RelaySockets::default())),
            companion: Rc::new(RefCell::new(Companion::new())),
            alarm_ms,
            armed: Cell::new(false),
            configured: Cell::new(false),
            guard: RefCell::new(None),
            gated: Cell::new(false),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.arm().await;
        self.configure().await;
        self.gate_load().await;
        let path = req.path();
        match path.as_str() {
            "/internal/gate" => self.with_guard(gate_guard::Guard::gate),
            "/api/claim" => self.claim(req).await,
            "/api/join" => self.join(req).await,
            "/api/session/challenge" | "/api/session" => self.session(req).await,
            "/api/ws-ticket" => self.with_guard(|guard| guard.ticket(&req)),
            "/api/devices" => self.with_guard(gate_guard::Guard::devices),
            "/api/devices/invite" => self.devices_invite(&req),
            "/api/devices/approve" => self.devices_approve(req).await,
            "/api/devices/reject" => self.devices_reject("/api/devices/reject", req).await,
            "/api/devices/reject-all" => self.devices_reject("/api/devices/reject-all", req).await,
            "/api/devices/revoke" => self.devices_revoke(req).await,
            "/ws/relay" => self.relay(&req),
            "/ws/presence" => self.presence(&req),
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

/// The answer when no gate could be loaded, or a socket's ticket did not
/// verify: a `404`, like every refusal.
fn none_gate() -> Result<Response> {
    Response::empty().map(|response| response.with_status(404))
}

/// The object's relay sockets: the book that caps them, and the live
/// handles by id, so a revoke can close a device's sockets.
#[derive(Default)]
struct RelaySockets {
    book: crate::sockets::Book,
    live: HashMap<u64, WebSocket>,
}

impl RelaySockets {
    /// Takes an accepted socket of `device` into the book: its id, and the
    /// socket for its pump.
    fn accepted(&mut self, device: &str, socket: WebSocket) -> (u64, WebSocket) {
        let id = self.book.open(device);
        self.live.insert(id, socket.clone());
        (id, socket)
    }

    /// Ends the socket `id` when its pump ended. A socket a revoke already
    /// closed has no handle left, and only leaves the book.
    fn ended(&mut self, id: u64) {
        self.live.remove(&id);
        self.book.close(id);
    }

    /// Closes every socket of a revoked device: how many were open.
    fn unlink(&mut self, device: &str) -> usize {
        for id in self.book.of(device) {
            if let Some(socket) = self.live.remove(&id) {
                let _ = socket.close(Some(UNLINKED), Some(UNLINKED_REASON));
            }
        }
        self.book.unlink(device)
    }
}

/// Gives a relay socket's place back when its pump ends, however it ended.
struct Slot {
    id: u64,
    sockets: Rc<RefCell<RelaySockets>>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.sockets.borrow_mut().ended(self.id);
    }
}

impl PushCompanion {
    /// Loads the gate once per object life. A claimed instance reads the key
    /// and the roster; an unclaimed one gets an empty registry and a fresh
    /// key, so the first claim can enroll and write both.
    async fn gate_load(&self) {
        if self.gated.replace(true) {
            return;
        }
        let stored = self
            .state
            .storage()
            .get::<Vec<u8>>("gate_key")
            .await
            .ok()
            .flatten();
        let signing = if let Some(pkcs8) = stored {
            match crate::crypto::Signing::from_pkcs8(&pkcs8) {
                Ok(signing) => signing,
                Err(reason) => {
                    log::warn("gate", &format!("Could not read the stored key: {reason}"));
                    let Some(signing) = crate::crypto::Signing::generate() else {
                        return;
                    };
                    signing
                }
            }
        } else {
            let Some(signing) = crate::crypto::Signing::generate() else {
                return;
            };
            signing
        };
        let devices = self
            .state
            .storage()
            .get::<Vec<registry::Device>>("gate_devices")
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        *self.guard.borrow_mut() = Some(Rc::new(gate_guard::Guard::loaded(
            Registry::from_devices(devices),
            signing,
        )));
    }

    /// The gate as an `Rc`, taken for the async routes so no `Ref` is held
    /// across an await point.
    fn guard_rc(&self) -> Option<Rc<gate_guard::Guard>> {
        let guard = self.guard.borrow();
        let held = guard.as_ref()?;
        Some(Rc::clone(held))
    }

    /// Runs a sync route on the loaded guard; no gate means 404.
    fn with_guard(
        &self,
        route: impl FnOnce(&gate_guard::Guard) -> Result<Response>,
    ) -> Result<Response> {
        self.guard
            .borrow()
            .as_ref()
            .map_or_else(none_gate, |guard| route(guard))
    }

    /// The owner routes with a body: invite, approve, reject, revoke.
    fn devices_invite(&self, req: &Request) -> Result<Response> {
        self.guard
            .borrow()
            .as_ref()
            .map_or_else(none_gate, |guard| guard.invite(req))
    }

    async fn devices_approve(&self, req: Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        guard.approve(&self.state, req).await
    }

    async fn devices_reject(&self, path: &'static str, req: Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        guard.reject(path, req).await
    }

    async fn devices_revoke(&self, req: Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        let revoked = guard.revoke(&self.state, req).await?;
        if let Some(device) = &revoked.device {
            // The line gives the count alone: a device id never reaches a log.
            let closed = self.sockets.borrow_mut().unlink(device);
            if closed > 0 {
                log::info(
                    "relay",
                    &format!("Closed {closed} sockets of a device the owner unlinked"),
                );
            }
        }
        Ok(revoked.answer)
    }
    async fn claim(&self, req: Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        guard.claim(req, &self.state).await
    }

    async fn join(&self, req: Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        guard.join(req).await
    }

    async fn session(&self, req: Request) -> Result<Response> {
        let path = req.path();
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        guard.session(req, &path).await
    }

    fn relay(&self, req: &Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        let Some(device) = guard.ticketed(req, "relay") else {
            REFUSED_RELAY_TICKET.log(
                Level::Warn,
                "relay",
                "Refused a socket whose ticket does not verify, expired, or names an unknown device",
            );
            return none_gate();
        };
        let Some(target) = relay_target(req) else {
            REFUSED_TARGET.log(
                Level::Warn,
                "relay",
                "Refused a socket to a target outside WhatsApp",
            );
            return Response::error("the relay only opens WhatsApp endpoints", 403);
        };
        if !self.sockets.borrow().book.admits(&device) {
            REFUSED_SESSIONS.log(Level::Warn, "relay", "Refused a socket, a cap is reached");
            return Response::error("too many relay sessions, try again shortly", 429);
        }
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        server.accept()?;
        let (id, server) = self.sockets.borrow_mut().accepted(&device, server);
        let held = Slot {
            id,
            sockets: Rc::clone(&self.sockets),
        };
        let session = relay::serve(target, server, held);
        wasm_bindgen_futures::spawn_local(session);
        Response::from_websocket(client)
    }

    fn presence(&self, req: &Request) -> Result<Response> {
        let Some(guard) = self.guard_rc() else {
            return none_gate();
        };
        let Some(device) = guard.ticketed(req, "presence") else {
            REFUSED_PRESENCE_TICKET.log(
                Level::Warn,
                "presence",
                "Refused a presence socket whose ticket does not verify, expired, or names an unknown device",
            );
            return none_gate();
        };
        let WebSocketPair { client, server } = WebSocketPair::new()?;
        // The device rides as a second tag, next to the one the count reads.
        self.state
            .accept_websocket_with_tags(&server, &[PRESENCE, device.as_str()]);
        let live = self.state.get_websockets_with_tag(PRESENCE).len();
        self.companion.borrow_mut().set_browsers(live);
        Response::from_websocket(client)
    }

    async fn setup(&self, req: Request) -> Result<Response> {
        let mut req = req;
        if req.method() == Method::Post {
            // The length is read off the header so an oversized body never
            // spends the bandwidth of a read.
            if let Ok(Some(length)) = req.headers().get("Content-Length") {
                if crate::push_target::setup_body_over(&length) {
                    REFUSED_SETUP.log(
                        Level::Warn,
                        "companion",
                        "Refused a push target: its body is over the cap",
                    );
                    return crate::proxy::error_json(413, "The setup body is over its cap");
                }
            }
            // The body is read as text and checked whole before anything is
            // stored. A refusal answers 400 with its reason; the reason
            // never repeats the target, which can carry a token.
            let body = req.text().await?;
            let push = match crate::push_target::Push::read(&body) {
                Ok(push) => push,
                Err(reason) => {
                    REFUSED_SETUP.log(
                        Level::Warn,
                        "companion",
                        &format!("Refused a push target: {reason}"),
                    );
                    return crate::proxy::error_json(400, reason);
                }
            };
            self.state.storage().put("push_url", &push.url).await?;
            self.state.storage().put("push_topic", &push.topic).await?;
            // The line names the host alone: path and query carry tokens.
            log::info(
                "companion",
                &format!("Push target saved for {}", log::host_of(&push.url)),
            );
            self.companion.borrow_mut().set_push(push.url, push.topic);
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
                let push = has_push(&self.companion);
                return Response::from_json(
                    &serde_json::json!({ "qr": qr, "link": state, "push": push }),
                );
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
        let push = has_push(&self.companion);
        Response::from_json(&serde_json::json!({ "qr": qr, "link": state, "push": push }))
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

/// Whether a push target is stored, for the settings to say so. Never
/// the target itself: it can carry a token.
fn has_push(companion: &RefCell<Companion>) -> bool {
    companion.borrow().push_target().is_some()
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
