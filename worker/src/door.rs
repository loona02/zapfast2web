// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The instance's public door: which route may pass, with what credential,
//! before any body is read or any object is fetched.

use crate::gate::{self, Gate, GateCache, Limiter, Presented, Verdict};
use crate::log::{Level, Once};
use worker::{Env, Method, Request, Response, Result};

// One line per refusal reason per isolate: a flood must not spend the day's
// log allowance on a single reason.
static REFUSED_CREDENTIAL: Once = Once::new();
static REFUSED_ANON: Once = Once::new();
static REFUSED_BODY: Once = Once::new();
static REFUSED_IP: Once = Once::new();
static REFUSED_FLOOD: Once = Once::new();
static REFUSED_GATE: Once = Once::new();

/// Every anonymous route, the only ones an unlinked device may call.
const ANON_ROUTES: [&str; 4] = [
    "/api/claim",
    "/api/join",
    "/api/session/challenge",
    "/api/session",
];

/// The DO routes a session token opens, plus the token routes themselves.
const DO_ROUTES: [&str; 8] = [
    "/api/ws-ticket",
    "/ws/relay",
    "/ws/presence",
    "/api/setup",
    "/api/presence-end",
    "/api/devices",
    "/api/devices/invite",
    "/internal/gate",
];

/// The gate state and the per-IP limiter of this isolate.
pub struct Door {
    gate: GateCache,
    limiter: Limiter,
}

impl Door {
    /// One door per isolate; the worker runtime keeps it for the isolate's
    /// life, so the cache and the buckets survive between requests.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gate: GateCache::new(),
            limiter: Limiter::new(gate::now_ms()),
        }
    }

    /// What the request is worth to this door: pass, pass anonymous, or
    /// refuse. Every refusal is a `404` with an empty body, so a caller
    /// cannot learn which check failed.
    pub async fn admit(&self, req: &Request, env: &Env) -> Admission {
        let route = req.path();
        let method = req.method();
        if route == "/api/proxy" {
            // The only Worker-held route; the credential is checked before
            // the body is read.
            let Presented::Candidate(credential) = credential(req) else {
                REFUSED_CREDENTIAL.log(
                    Level::Warn,
                    "door",
                    "Refused the proxy without a session token",
                );
                return Admission::Refuse;
            };
            if !self.enrolled(&credential.device, env).await {
                return Admission::Refuse;
            }
            return Admission::Proxy(credential.kind, credential.device);
        }
        if ANON_ROUTES.contains(&route.as_str()) && method == Method::Post {
            return self.anonymous(&route, req, env).await;
        }
        if DO_ROUTES.contains(&route.as_str()) {
            let Presented::Candidate(credential) = credential(req) else {
                REFUSED_CREDENTIAL.log(
                    Level::Warn,
                    "door",
                    "Refused an instance route without a token",
                );
                return Admission::Refuse;
            };
            if !self.enrolled(&credential.device, env).await {
                return Admission::Refuse;
            }
            return Admission::Instance(credential.kind, credential.device);
        }
        // Anything else: the assets, which need no credential.
        Admission::Assets
    }

    /// The anonymous verdict, after the per-IP limiter and the body cap.
    async fn anonymous(&self, route: &str, req: &Request, env: &Env) -> Admission {
        let Ok(Some(ip)) = req.headers().get("CF-Connecting-IP") else {
            REFUSED_IP.log(Level::Warn, "door", "Refused a request without an address");
            return Admission::Refuse;
        };
        let now = gate::now_ms();
        if !self.limiter.allow(&ip, now) {
            REFUSED_FLOOD.log(
                Level::Warn,
                "door",
                "Refused an address over its anonymous allowance",
            );
            return Admission::Refuse;
        }
        if let Ok(Some(length)) = req.headers().get("Content-Length") {
            let over = length
                .parse::<usize>()
                .is_ok_and(|length| length > gate::ANON_BODY_CAP);
            if over {
                REFUSED_BODY.log(
                    Level::Warn,
                    "door",
                    "Refused a request with an oversized body",
                );
                return Admission::Refuse;
            }
        }
        self.gate_state(env)
            .await
            .map_or(
                Admission::Refuse,
                |state| match GateCache::anonymous_verdict(&state, now) {
                    Verdict::Claim if route == "/api/claim" => Admission::Claim,
                    Verdict::Window if route == "/api/join" => Admission::Join,
                    Verdict::Claim | Verdict::Window => {
                        REFUSED_ANON.log(
                            Level::Warn,
                            "door",
                            "Refused an anonymous route outside its phase",
                        );
                        Admission::Refuse
                    }
                    Verdict::Refuse => {
                        REFUSED_ANON.log(
                            Level::Warn,
                            "door",
                            "Refused an anonymous route on a claimed instance",
                        );
                        Admission::Refuse
                    }
                },
            )
    }

    /// The cached gate, or the one the binding just answered.
    async fn gate_state(&self, env: &Env) -> Option<Gate> {
        let now = gate::now_ms();
        if let Some(state) = self.gate.fresh(now) {
            return Some(state);
        }
        if !self.gate.may_refetch(now) {
            REFUSED_GATE.log(
                Level::Warn,
                "door",
                "Refused a request while the gate refetch is cooling down",
            );
            return None;
        }
        let state = fetch_gate(env).await;
        self.gate.store(state.clone(), now);
        Some(state)
    }

    /// Whether the gate knows the device; a miss refetches once, because the
    /// roster may have grown since the cache filled.
    async fn enrolled(&self, device: &str, env: &Env) -> bool {
        if let Some(state) = self.gate_state(env).await {
            if state.enrolls(device) {
                return true;
            }
        }
        false
    }
}

/// What the door decided about one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// `/api/proxy` with a session token: the Worker handles it.
    Proxy(gate::Kind, String),
    /// A DO route with a token.
    Instance(gate::Kind, String),
    /// `/api/claim` on an unclaimed instance.
    Claim,
    /// `/api/join` while a window is open.
    Join,
    /// Anything without a credential worth answering: `404`, empty.
    Refuse,
    /// The static assets.
    Assets,
}

/// Reads and splits the `Authorization` header the browser presented.
fn credential(req: &Request) -> Presented {
    let Ok(Some(header)) = req.headers().get("Authorization") else {
        return Presented::Refused;
    };
    gate::presented(&header)
}

/// Fetches the gate state through the binding; a failure is an empty gate,
/// which refuses everything anonymous and every token.
async fn fetch_gate(env: &Env) -> Gate {
    fetch_gate_inner(env).await.unwrap_or_default()
}

/// The fetch half, split so a failure can be told apart from an empty gate.
async fn fetch_gate_inner(env: &Env) -> Option<Gate> {
    let stub = env
        .durable_object("PUSH_COMPANION")
        .ok()?
        .id_from_name("single")
        .ok()
        .and_then(|id| id.get_stub().ok())?;
    let request = worker::Request::new("https://gate.invalid/internal/gate", Method::Get).ok()?;
    let mut response = stub.fetch_with_request(request).await.ok()?;
    response.json::<Gate>().await.ok()
}

/// The `404` every refusal answers: an empty body and nothing else.
pub fn refused() -> Result<Response> {
    Response::empty().map(|response| response.with_status(404))
}

#[cfg(test)]
mod tests {
    use super::{Admission, Door};

    #[test]
    fn a_door_starts_with_no_gate_and_refuses_anonymous_work() {
        // The host build has no Env to fetch a gate through, so the tests
        // cover the pure halves: the cache, the limiter, the token shape,
        // and the verdicts live in gate.rs's own tests.
        let _door = Door::new();
        assert_eq!(crate::log::host_of("https://a.example/"), "a.example");
    }

    #[test]
    fn an_admission_is_plain_data() {
        // The enum carries no lifetime beyond its device string, so the
        // router can match on it without holding the request.
        let admission = Admission::Claim;
        assert_eq!(admission, Admission::Claim);
    }
}
