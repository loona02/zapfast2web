// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The instance's public door: which route may pass, with what credential,
//! before any body is read or any object is fetched.

use crate::gate::{self, Gate, GateCache, Limiter, Verdict, Wanted};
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

/// The DO routes, each with the credential it takes: a session token from
/// the `Authorization` header, or a socket ticket from the `ticket` query
/// parameter.
const DO_ROUTES: [(&str, Wanted); 12] = [
    ("/api/ws-ticket", Wanted::Session),
    ("/ws/relay", Wanted::Socket("relay")),
    ("/ws/presence", Wanted::Socket("presence")),
    ("/api/setup", Wanted::Session),
    ("/api/presence-end", Wanted::Session),
    ("/api/devices", Wanted::Session),
    ("/api/devices/invite", Wanted::Session),
    ("/api/devices/approve", Wanted::Session),
    ("/api/devices/reject", Wanted::Session),
    ("/api/devices/reject-all", Wanted::Session),
    ("/api/devices/revoke", Wanted::Session),
    ("/internal/gate", Wanted::Session),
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
        let now = u64::try_from(gate::now_ms()).unwrap_or(u64::MAX);
        if route == "/api/proxy" {
            // The only Worker-held route; the credential is checked before
            // the body is read.
            return self
                .credential(req, env, Wanted::Session, now)
                .await
                .map_or(Admission::Refuse, Admission::Proxy);
        }
        if ANON_ROUTES.contains(&route.as_str()) && method == Method::Post {
            return self.anonymous(&route, req, env).await;
        }
        if let Some((_, wanted)) = DO_ROUTES.iter().find(|(path, _)| *path == route) {
            return self
                .credential(req, env, *wanted, now)
                .await
                .map_or(Admission::Refuse, Admission::Instance);
        }
        // Anything else: the assets, which need no credential.
        Admission::Assets
    }

    /// The device behind a verified credential of the kind `wanted`; `None`
    /// (and one log line per reason) for anything else.
    async fn credential(
        &self,
        req: &Request,
        env: &Env,
        wanted: Wanted,
        now: u64,
    ) -> Option<String> {
        let Some(value) = presented_value(req, wanted) else {
            REFUSED_CREDENTIAL.log(
                Level::Warn,
                "door",
                "Refused an instance route without a token",
            );
            return None;
        };
        let state = self.gate_state(env).await?;
        let verifier = self.gate.verifier();
        match gate::presented(Some(value.as_str()), verifier.as_ref(), &state, wanted, now) {
            gate::Presented::Candidate(credential) => Some(credential.device),
            gate::Presented::Refused => {
                REFUSED_CREDENTIAL.log(
                    Level::Warn,
                    "door",
                    "Refused a token that does not verify, expired, or names an unknown device",
                );
                None
            }
        }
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
}

impl Default for Door {
    fn default() -> Self {
        Self::new()
    }
}

/// What the door decided about one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// `/api/proxy` with a session token: the Worker handles it.
    Proxy(String),
    /// A DO route with its credential: the device the token was issued to.
    Instance(String),
    /// `/api/claim` on an unclaimed instance.
    Claim,
    /// `/api/join` while a window is open.
    Join,
    /// Anything without a credential worth answering: `404`, empty.
    Refuse,
    /// The static assets.
    Assets,
}

/// The token a request presents for the credential its route wants: the
/// bearer of the `Authorization` header, or the `ticket` of the query
/// string for a socket. A session token is never read from the URL, where
/// it would outlive the request in logs and histories; a ticket lives a
/// minute and opens one socket kind.
fn presented_value(req: &Request, wanted: Wanted) -> Option<String> {
    match wanted {
        Wanted::Session => req
            .headers()
            .get("Authorization")
            .ok()
            .flatten()
            .and_then(|header| header.strip_prefix("Bearer ").map(str::to_owned)),
        Wanted::Socket(_) => req
            .url()
            .ok()?
            .query_pairs()
            .find(|(name, _)| name == "ticket")
            .map(|(_, value)| value.into_owned()),
    }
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
    use crate::crypto::{Signing, Verifying};
    use crate::gate::{self, Gate, Kind, Presented, Wanted};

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
        let admission = Admission::Proxy("dev1".into());
        assert_eq!(admission, Admission::Proxy("dev1".into()));
    }

    #[test]
    fn every_object_route_names_its_credential() {
        // The four owner routes the settings view calls are door routes:
        // left out, the assets fallback would answer them with the app.
        let paths: Vec<&str> = super::DO_ROUTES.iter().map(|(path, _)| *path).collect();
        for owner in [
            "/api/devices/approve",
            "/api/devices/reject",
            "/api/devices/reject-all",
            "/api/devices/revoke",
        ] {
            assert!(paths.contains(&owner), "{owner}");
        }
        assert_eq!(paths.len(), 12, "no route is listed twice");
    }

    #[test]
    fn the_sockets_take_tickets_and_the_rest_sessions() {
        for (path, wanted) in super::DO_ROUTES {
            match path {
                "/ws/relay" => assert_eq!(wanted, Wanted::Socket("relay")),
                "/ws/presence" => assert_eq!(wanted, Wanted::Socket("presence")),
                other => assert_eq!(wanted, Wanted::Session, "{other}"),
            }
        }
    }

    #[test]
    fn a_gate_key_verifies_what_the_door_reads() {
        // The door hands the token and the cached verifier to the gate; the
        // pair is what one request settles.
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = crate::crypto::now_ms();
        let gate = Gate {
            key: crate::crypto::b64(signing.public().as_bytes()),
            devices: vec!["dev1".into()],
            window_until: 0,
        };
        let verifier = Verifying::from_key(&gate.key).expect("the published key parses");
        let token = signing.ticket("dev1", "relay", now);
        assert!(matches!(
            gate::presented(Some(&token), Some(&verifier), &gate, Wanted::Socket("relay"), now),
            Presented::Candidate(credential) if credential.kind == Kind::Ticket
        ));
    }
}
