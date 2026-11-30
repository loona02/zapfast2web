// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use wasm_bindgen_futures::spawn_local;
use whatsapp_rust::types::events::Event;
use whatsapp_rust::wacore::net::{HttpClient as _, HttpRequest};

use crate::http::ObjectHttpClient;
use crate::log::{self, Level, Once};
use zapfast_companion_meta::{notice_of, Notice};

// One line per isolate: a push target that keeps failing would otherwise
// spend the day's log allowance on it.
static ANSWERED: Once = Once::new();
static UNREACHED: Once = Once::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    /// The library is starting.
    Starting,
    /// The QR is out and the phone has not confirmed the link.
    Unlinked,
    /// The phone confirmed; the session is opening.
    Connecting,
    /// Linked and online.
    Connected,
    /// The connection dropped; the library reconnects on its own.
    Disconnected(String),
    /// The library could not start or link
    Failed(String),
}

impl Link {
    /// What a log line says about a transition into this state.
    fn log_line(&self) -> String {
        match self {
            Self::Starting => "starting".into(),
            Self::Unlinked => "waiting for the phone".into(),
            Self::Connecting => "linking".into(),
            Self::Connected => "connected".into(),
            Self::Disconnected(reason) => format!("dropped: {reason}"),
            Self::Failed(error) => format!("failed: {error}"),
        }
    }
}

/// Where a push goes
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push {
    pub url: String,
    pub topic: String,
}

/// The companion's own state, shared between the object's request handlers and the library's event pump.
#[derive(Default)]
pub struct Companion {
    link: Option<Link>,
    qr: Option<String>,
    started: bool,
    browsers: usize,
    push: Option<Push>,
    queue: VecDeque<Notice>,
}

impl Companion {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn link(&self) -> Link {
        self.link.clone().unwrap_or(Link::Starting)
    }

    pub fn qr(&self) -> Option<String> {
        self.qr.clone()
    }

    pub fn begin(&mut self) -> bool {
        if self.started {
            return false;
        }
        self.started = true;
        self.reach(Link::Starting);
        true
    }

    /// Records the link state. Each change is one log line, and the QR is
    /// never in it.
    fn reach(&mut self, link: Link) {
        if self.link.as_ref() == Some(&link) {
            return;
        }
        log::info("companion", &format!("Link {}", link.log_line()));
        self.link = Some(link);
    }

    /// Stores where the pushes go.
    pub fn set_push(&mut self, url: String, topic: String) {
        self.push = Some(Push { url, topic });
    }

    /// Where the pushes go, when the host configured one.
    pub fn push_target(&self) -> Option<Push> {
        self.push.clone()
    }

    /// Records why the library could not start.
    pub fn link_failed(&mut self, error: String) {
        self.reach(Link::Failed(error));
    }

    /// How many browser pages are open on this object.
    pub const fn set_browsers(&mut self, live: usize) {
        self.browsers = live;
    }

    /// Queues a notice; the pushes go out once no browser is open, because an open app shows the message itself.
    pub fn notice(&mut self, notice: Notice) {
        self.queue.push_back(notice);
    }

    /// Takes the notices that wait for a push. A browser still open keeps every one of them queued.
    pub fn take_dispatches(&mut self) -> Vec<Notice> {
        if self.browsers > 0 || self.push.is_none() {
            return Vec::new();
        }
        self.queue.drain(..).collect()
    }
}

/// Library events
struct Sink(async_channel::Sender<Arc<Event>>);

impl whatsapp_rust::types::events::EventHandler for Sink {
    fn handle_event(&self, event: std::sync::Arc<Event>) {
        let _ = self.0.try_send(event);
    }
}

/// Library Start
pub async fn spawn(companion: Rc<RefCell<Companion>>) -> Result<(), String> {
    let store = whatsapp_rust::store::SqliteStore::open("companion.db")
        .await
        .map_err(|error| format!("could not open the device store: {error}"))?;
    let (sink, events) = async_channel::unbounded();
    let mut options = whatsapp_rust::ClientOptions::default();
    options.presence_policy = whatsapp_rust::features::PresencePolicy::Manual;
    let builder = whatsapp_rust::bot::Bot::builder()
        .with_backend(store)
        .with_transport_factory(crate::transport::ObjectTransportFactory::new())
        .with_http_client(ObjectHttpClient)
        .with_runtime(crate::runtime::ObjectRuntime)
        .with_client_options(options)
        .with_event_handler(Sink(sink));
    let bot = builder
        .build()
        .await
        .map_err(|error| format!("could not start WhatsApp: {error}"))?;
    let handle = bot.spawn();
    // The handle stays for the object's life; dropping it here would stop
    // the library's tasks.
    spawn_local(pump(companion, events, handle));
    Ok(())
}

async fn pump(
    companion: Rc<RefCell<Companion>>,
    events: async_channel::Receiver<Arc<Event>>,
    _handle: whatsapp_rust::bot::BotHandle,
) {
    while let Ok(event) = events.recv().await {
        match &*event {
            Event::PairingQrCode(qr) => {
                let mut companion = companion.borrow_mut();
                companion.qr = Some(format!(
                    "{}{}",
                    whatsapp_rust::pair::NATIVE_CAMERA_DEEP_LINK_PREFIX,
                    qr.code
                ));
                companion.reach(Link::Unlinked);
            }
            Event::PairSuccess(_) => {
                companion.borrow_mut().reach(Link::Connecting);
            }
            Event::Connected(_) => {
                companion.borrow_mut().reach(Link::Connected);
            }
            Event::Disconnected(reason) => {
                companion
                    .borrow_mut()
                    .reach(Link::Disconnected(format!("{reason:?}")));
            }
            Event::Messages(batch) => {
                let (notices, push) = {
                    let mut companion = companion.borrow_mut();
                    for inbound in batch.messages.iter() {
                        companion.notice(notice_of(
                            &inbound.info.source.chat.to_string(),
                            &inbound.info.source.sender.to_string(),
                            inbound.info.timestamp.timestamp(),
                        ));
                    }
                    let push = companion.push_target();
                    (companion.take_dispatches(), push)
                };
                dispatch(notices, push).await;
            }
            _ => {}
        }
    }
}

/// Posts the notices to the configured push target.
pub async fn dispatch(notices: Vec<Notice>, push: Option<Push>) {
    let Some(push) = push else {
        return;
    };
    for notice in notices {
        let body = zapfast_companion_meta::push_payload(&notice, &push.topic);
        let request = HttpRequest::post(push.url.clone())
            .with_header("content-type", "application/json")
            .with_body(body);
        match ObjectHttpClient.execute(request).await {
            Ok(answer) if (200..300).contains(&answer.status_code) => {}
            Ok(answer) => {
                // An inline argument cannot reach into a field of a value.
                let status = answer.status_code;
                ANSWERED.log(
                    Level::Warn,
                    "companion",
                    &format!("The push target answered {status}"),
                );
            }
            Err(_) => UNREACHED.log(Level::Warn, "companion", "Could not reach the push target"),
        }
    }
}
