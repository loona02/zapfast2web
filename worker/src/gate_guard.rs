// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Durable Object's routes for the gate: the anonymous enrollment walk
//! (claim, join, session handshake), the socket tickets, and the answer the
//! Worker's cache reads.
//!
//! The registry and the key live in the object; this module is the glue that
//! reads a body, asks the registry, and signs what the registry approved.

use std::cell::RefCell;
use std::rc::Rc;

use serde::Deserialize;
use worker::{Request, Response, Result, State};

use crate::crypto::{b64, now_ms as clock, unb64, Signing, Verifying, DEVICE_ID_LEN};
use crate::door;
use crate::gate::{self, Wanted};
use crate::log::{Level, Once};
use crate::registry::{Device, Registry};

// One line per refusal reason per isolate: a flood must not spend the day's
// log allowance on a single reason.
static REFUSED_CLAIM: Once = Once::new();
static REFUSED_JOIN: Once = Once::new();
static REFUSED_HANDSHAKE: Once = Once::new();
static REFUSED_TOKEN: Once = Once::new();

/// The object's gate: one registry, one key, both loaded once per object life.
pub struct Guard {
    registry: Rc<RefCell<Registry>>,
    signing: Rc<Signing>,
}

/// What a revoke answers, and the device it removed when it removed one:
/// the object closes that device's sockets.
pub struct Revoked {
    /// The owner's answer.
    pub answer: Response,
    /// The device that left the roster, `None` when the roster kept it.
    pub device: Option<String>,
}

impl Guard {
    /// A guard with its state loaded from storage; the first claim writes it.
    pub fn loaded(registry: Registry, signing: Signing) -> Self {
        Self {
            registry: Rc::new(RefCell::new(registry)),
            signing: Rc::new(signing),
        }
    }

    /// `/internal/gate`: the Worker cache's answer. No credential, because
    /// the binding is the only way in.
    pub fn gate(&self) -> Result<Response> {
        let public = self.signing.public();
        let state = self.registry.borrow().gate_state(&b64(public.as_bytes()));
        Response::from_json(&state)
    }

    /// `POST /api/claim`: the first device enrolls itself.
    pub async fn claim(&self, mut req: Request, state: &State) -> Result<Response> {
        let Some(Claim { r#pub: key }) = body(&mut req).await else {
            REFUSED_CLAIM.log(
                Level::Warn,
                "gate",
                "Refused a claim, its body is unreadable",
            );
            return refused();
        };
        if key.len() != 43 {
            REFUSED_CLAIM.log(
                Level::Warn,
                "gate",
                "Refused a claim, the key is not an Ed25519 key",
            );
            return refused();
        }
        let roster = {
            let mut registry = self.registry.borrow_mut();
            if !registry.claim(&key, "the first device", clock()) {
                REFUSED_CLAIM.log(
                    Level::Warn,
                    "gate",
                    "Refused a claim, the instance is claimed",
                );
                return refused();
            }
            registry.devices().to_vec()
        };
        // The first claim also writes the key, once; later claims never
        // reach this code.
        if state
            .storage()
            .get::<Vec<u8>>("gate_key")
            .await
            .ok()
            .flatten()
            .is_none()
        {
            state
                .storage()
                .put("gate_key", self.signing.pkcs8())
                .await?;
        }
        persist(state, "gate_devices", &roster).await?;
        Response::from_json(&serde_json::json!({ "enrolled": true }))
    }

    /// `POST /api/join`: a device asks to join during a window.
    pub async fn join(&self, mut req: Request) -> Result<Response> {
        let Some(Join { r#pub: key, name }) = body(&mut req).await else {
            REFUSED_JOIN.log(
                Level::Warn,
                "gate",
                "Refused a join, its body is unreadable",
            );
            return refused();
        };
        let ip = req
            .headers()
            .get("CF-Connecting-IP")
            .ok()
            .flatten()
            .unwrap_or_default();
        let joined = self.registry.borrow_mut().join(&key, &name, &ip, clock());
        joined.map_or_else(
            || {
                REFUSED_JOIN.log(
                    Level::Warn,
                    "gate",
                    "Refused a join, no window or the list is full",
                );
                refused()
            },
            |sas| Response::from_json(&serde_json::json!({ "sas": sas })),
        )
    }

    /// `POST /api/session/challenge` and `POST /api/session`: the handshake.
    pub async fn session(&self, mut req: Request, path: &str) -> Result<Response> {
        if path == "/api/session/challenge" {
            let Some(Ask { device }) = body(&mut req).await else {
                REFUSED_HANDSHAKE.log(
                    Level::Warn,
                    "gate",
                    "Refused a challenge, its body is unreadable",
                );
                return refused();
            };
            let nonce = fresh_nonce();
            let answer = self
                .registry
                .borrow_mut()
                .challenge(&device, &nonce, clock());
            answer.map_or_else(
                || {
                    REFUSED_HANDSHAKE.log(
                        Level::Warn,
                        "gate",
                        "Refused a challenge, the device is not enrolled",
                    );
                    refused()
                },
                |text| Response::from_json(&serde_json::json!({ "nonce": text })),
            )
        } else {
            let Some(Show { device, nonce, sig }) = body(&mut req).await else {
                REFUSED_HANDSHAKE.log(
                    Level::Warn,
                    "gate",
                    "Refused a session, its body is unreadable",
                );
                return refused();
            };
            let signing_text = format!("{}.{device}.{nonce}", crate::crypto::SESSION_SIGN_TEXT);
            let Some(signature) = unb64(&sig) else {
                REFUSED_HANDSHAKE.log(
                    Level::Warn,
                    "gate",
                    "Refused a session, the signature is not base64url",
                );
                return refused();
            };
            let verifying = Verifying::from_public(unb64(&device).unwrap_or_default());
            if !verifying.verify(&signing_text, &signature) {
                REFUSED_HANDSHAKE.log(
                    Level::Warn,
                    "gate",
                    "Refused a session, the signature does not verify",
                );
                return refused();
            }
            let spent = self.registry.borrow_mut().spend(&device, &nonce, clock());
            if !spent {
                REFUSED_HANDSHAKE.log(
                    Level::Warn,
                    "gate",
                    "Refused a session, the nonce is spent or expired",
                );
                return refused();
            }
            let token = self.signing.session_token(&device, clock());
            Response::from_json(
                &serde_json::json!({ "token": token, "exp": clock() + 30 * 60_000 }),
            )
        }
    }

    /// `POST /api/ws-ticket`: a session token buys a socket ticket for the
    /// socket kind the query names, `relay` unless it says `presence`.
    pub fn ticket(&self, req: &Request) -> Result<Response> {
        let Some((device, _)) = self.opened(req) else {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a ticket request without a session token",
            );
            return refused();
        };
        let ticket = self.signing.ticket(&device, ticket_use(req), clock());
        Response::from_json(&serde_json::json!({ "ticket": ticket }))
    }

    /// `/ws/relay` and `/ws/presence`: the device a socket's ticket names,
    /// checked again inside the object with its own key and roster, so a
    /// socket never opens on the Worker's word alone. `None` for a missing,
    /// forged, expired or misused ticket, and for a device that left the
    /// roster.
    #[must_use]
    pub fn ticketed(&self, req: &Request, socket: &'static str) -> Option<String> {
        let wanted = Wanted::Socket(socket);
        let value = door::presented_value(req, wanted);
        let verifying = self.signing.public();
        let state = self
            .registry
            .borrow()
            .gate_state(&b64(verifying.as_bytes()));
        match gate::presented(value.as_deref(), Some(&verifying), &state, wanted, clock()) {
            gate::Presented::Candidate(credential) => Some(credential.device),
            gate::Presented::Refused => None,
        }
    }

    /// Whether the request carries a valid session token; the device inside.
    pub fn opened(&self, req: &Request) -> Option<(String, Option<String>)> {
        let token = req
            .headers()
            .get("Authorization")
            .ok()
            .flatten()
            .and_then(|header| header.strip_prefix("Bearer ").map(str::to_owned))?;
        let verifying = self.signing.public();
        let opened = verifying.open_token(&token, clock())?;
        if !self.registry.borrow().enrolls(&opened.0) {
            return None;
        }
        let _ = DEVICE_ID_LEN;
        Some(opened)
    }

    /// `POST /api/devices/invite`: a linked device opens the window. The
    /// route's body is empty by design; the token is all it carries.
    pub fn invite(&self, req: &Request) -> Result<Response> {
        if self.opened(req).is_none() {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused an invite without a session token",
            );
            return refused();
        }
        let opened = self.registry.borrow_mut().invite(clock());
        if !opened {
            REFUSED_TOKEN.log(Level::Warn, "gate", "Refused an invite, the rate is spent");
            return refused();
        }
        Response::from_json(&serde_json::json!({ "window": crate::registry::WINDOW_MS }))
    }

    /// `POST /api/devices/approve`: the owner links the device whose code
    /// matches. The roster change is stored.
    pub async fn approve(&self, state: &State, mut req: Request) -> Result<Response> {
        if self.opened(&req).is_none() {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused an approve without a session token",
            );
            return refused();
        }
        let Some(Approve { sas }) = body(&mut req).await else {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused an approve, its body is unreadable",
            );
            return refused();
        };
        let enrolled = self.registry.borrow_mut().approve(&sas, clock());
        if let Some(device) = enrolled {
            let roster = self.registry.borrow().devices().to_vec();
            persist(state, "gate_devices", &roster).await?;
            return Response::from_json(
                &serde_json::json!({ "id": device.id, "name": device.name }),
            );
        }
        REFUSED_TOKEN.log(
            Level::Warn,
            "gate",
            "Refused an approve, no pending entry holds that code",
        );
        refused()
    }

    /// `POST /api/devices/reject` and `reject-all`.
    pub async fn reject(&self, path: &str, mut req: Request) -> Result<Response> {
        if self.opened(&req).is_none() {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a reject without a session token",
            );
            return refused();
        }
        if path == "/api/devices/reject-all" {
            self.registry.borrow_mut().reject_all();
            return Response::from_json(&serde_json::json!({ "ok": true }));
        }
        let Some(Approve { sas }) = body(&mut req).await else {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a reject, its body is unreadable",
            );
            return refused();
        };
        self.registry.borrow_mut().reject(&sas);
        Response::from_json(&serde_json::json!({ "ok": true }))
    }

    /// `POST /api/devices/revoke`: the owner removes an enrolled device. The
    /// roster change is stored. The last device stays, and the answer is
    /// the refusal: the settings view says why. A removed device is named
    /// in the answer, so the object closes its sockets.
    pub async fn revoke(&self, state: &State, mut req: Request) -> Result<Revoked> {
        if self.opened(&req).is_none() {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a revoke without a session token",
            );
            return Ok(kept(refused()?));
        }
        let Some(Revoke { id }) = body(&mut req).await else {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a revoke, its body is unreadable",
            );
            return Ok(kept(refused()?));
        };
        if !self.registry.borrow_mut().revoke(&id) {
            REFUSED_TOKEN.log(
                Level::Warn,
                "gate",
                "Refused a revoke, the roster keeps that device",
            );
            return Ok(kept(refused()?));
        }
        let roster = self.registry.borrow().devices().to_vec();
        persist(state, "gate_devices", &roster).await?;
        Ok(Revoked {
            answer: Response::from_json(&serde_json::json!({ "ok": true }))?,
            device: Some(id),
        })
    }

    /// `GET /api/devices`: the owner's view of the roster and the window.
    pub fn devices(&self) -> Result<Response> {
        let registry = self.registry.borrow();
        let pending: Vec<serde_json::Value> = registry
            .pending()
            .iter()
            .map(
                |entry| serde_json::json!({ "sas": entry.sas, "name": entry.name, "at": entry.at }),
            )
            .collect();
        let devices: Vec<serde_json::Value> = registry
            .devices()
            .iter()
            .map(|device| {
                serde_json::json!({ "id": device.id, "name": device.name, "at": device.at })
            })
            .collect();
        Response::from_json(&serde_json::json!({
            "window_until": registry.window_deadline(),
            "pending": pending,
            "devices": devices,
        }))
    }
}

/// Reads a JSON body of the anonymous size the Worker already capped.
async fn body<T: for<'de> Deserialize<'de>>(req: &mut Request) -> Option<T> {
    let bytes = req.bytes().await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The `404` every refusal answers.
fn refused() -> Result<Response> {
    Response::empty().map(|response| response.with_status(404))
}

/// A revoke that removed nothing: its refusal.
const fn kept(answer: Response) -> Revoked {
    Revoked {
        answer,
        device: None,
    }
}

/// Writes the roster to storage; the key is written once, at claim.
async fn persist(state: &State, key: &str, devices: &[Device]) -> Result<()> {
    state.storage().put(key, devices).await
}

/// The claim body.
#[derive(Deserialize)]
struct Claim {
    #[serde(rename = "pub")]
    r#pub: String,
}

/// The join body.
#[derive(Deserialize)]
struct Join {
    #[serde(rename = "pub")]
    r#pub: String,
    name: String,
}

/// The challenge body.
#[derive(Deserialize)]
struct Ask {
    device: String,
}

/// The session body.
#[derive(Deserialize)]
struct Show {
    device: String,
    nonce: String,
    sig: String,
}

/// The approve and reject body.
#[derive(Deserialize)]
struct Approve {
    sas: String,
}

/// The revoke body.
#[derive(Deserialize)]
struct Revoke {
    id: String,
}

/// The socket kind a ticket request names: `presence` when the query says
/// so, `relay` for every other value and for none.
fn ticket_use(req: &Request) -> &'static str {
    let asked = req
        .url()
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(name, _)| name == "use")
                .map(|(_, value)| value.into_owned())
        })
        .is_some_and(|value| value == "presence");
    if asked {
        "presence"
    } else {
        "relay"
    }
}

/// Sixteen fresh bytes for a nonce.
fn fresh_nonce() -> [u8; 16] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut bytes);
    bytes
}
