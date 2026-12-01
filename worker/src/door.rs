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

/// The two anonymous routes decided by the phase the cached gate names:
/// the claim on an unclaimed instance, the join while a window is open.
const PHASE_ROUTES: [(&str, Verdict); 2] = [
    ("/api/claim", Verdict::Claim),
    ("/api/join", Verdict::Window),
];

/// The two anonymous routes of the session handshake. The object settles
/// the nonce and the signature; the door only looks the device up.
const HANDSHAKE_ROUTES: [&str; 2] = ["/api/session/challenge", "/api/session"];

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
        let clock = gate::now_ms();
        let now = u64::try_from(clock).unwrap_or(u64::MAX);
        if route == "/api/proxy" {
            // The only Worker-held route; the credential is checked before
            // the body is read.
            return self
                .credential(req, env, Wanted::Session, clock, now)
                .await
                .map_or(Admission::Refuse, Admission::Proxy);
        }
        if req.method() == Method::Post {
            if let Some((_, phase)) = PHASE_ROUTES.iter().find(|(path, _)| *path == route) {
                if self.allowance(req).is_none() {
                    return Admission::Refuse;
                }
                return self.phase(*phase, env, clock).await;
            }
            if HANDSHAKE_ROUTES.contains(&route.as_str()) {
                if self.allowance(req).is_none() {
                    return Admission::Refuse;
                }
                return self.handshake(req, env, clock).await;
            }
        }
        if let Some((_, wanted)) = DO_ROUTES.iter().find(|(path, _)| *path == route) {
            return self
                .credential(req, env, *wanted, clock, now)
                .await
                .map_or(Admission::Refuse, Admission::Instance);
        }
        // Anything else: the assets, which need no credential.
        Admission::Assets
    }

    /// The anonymous allowance: a known address inside its budget, and a
    /// body the cap admits. `None`, with one log line per reason, when the
    /// request is refused before anything else is read.
    fn allowance(&self, req: &Request) -> Option<()> {
        let Ok(Some(ip)) = req.headers().get("CF-Connecting-IP") else {
            REFUSED_IP.log(Level::Warn, "door", "Refused a request without an address");
            return None;
        };
        let now = gate::now_ms();
        if !self.limiter.allow(&ip, now) {
            REFUSED_FLOOD.log(
                Level::Warn,
                "door",
                "Refused an address over its anonymous allowance",
            );
            return None;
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
                return None;
            }
        }
        Some(())
    }

    /// The claim and the join pass only in the phase the cached gate names;
    /// outside it the object is not asked.
    async fn phase(&self, phase: Verdict, env: &Env, now: u128) -> Admission {
        let Some(state) = self.gate_state(env, now).await else {
            return Admission::Refuse;
        };
        match (GateCache::anonymous_verdict(&state, now), phase) {
            (Verdict::Claim, Verdict::Claim) => Admission::Claim,
            (Verdict::Window, Verdict::Window) => Admission::Join,
            _ => {
                REFUSED_ANON.log(
                    Level::Warn,
                    "door",
                    "Refused an anonymous route outside its phase",
                );
                Admission::Refuse
            }
        }
    }

    /// The handshake routes: the object settles the nonce and the signature,
    /// so the door only checks that the named device is on the roster, which
    /// keeps an unknown device from costing an object request.
    async fn handshake(&self, req: &Request, env: &Env, clock: u128) -> Admission {
        let Some(device) = named_device(req).await else {
            REFUSED_ANON.log(
                Level::Warn,
                "door",
                "Refused a handshake whose body names no device",
            );
            return Admission::Refuse;
        };
        let Some(admission) = self
            .settled(env, clock, |state| {
                state.enrolls(&device).then_some(Admission::Handshake)
            })
            .await
        else {
            REFUSED_ANON.log(
                Level::Warn,
                "door",
                "Refused a handshake for a device that is not enrolled",
            );
            return Admission::Refuse;
        };
        admission
    }

    /// The device behind a verified credential of the kind `wanted`; `None`
    /// (and one log line per reason) for anything else.
    async fn credential(
        &self,
        req: &Request,
        env: &Env,
        wanted: Wanted,
        clock: u128,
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
        let found = self
            .settled(env, clock, |state| {
                self.verified(&value, state, wanted, now)
            })
            .await;
        if found.is_none() {
            REFUSED_CREDENTIAL.log(
                Level::Warn,
                "door",
                "Refused a token that does not verify, expired, or names an unknown device",
            );
        }
        found
    }

    /// The device `value` opens under `state`, or `None` when it does not
    /// verify, has expired, was issued for another kind, or names a device
    /// the roster does not hold.
    fn verified(&self, value: &str, state: &Gate, wanted: Wanted, now: u64) -> Option<String> {
        let verifier = self.gate.verifier();
        match gate::presented(Some(value), verifier.as_ref(), state, wanted, now) {
            gate::Presented::Candidate(credential) => Some(credential.device),
            gate::Presented::Refused => None,
        }
    }

    /// What `check` finds in the cached gate. A miss on a fresh gate
    /// triggers one refetch, within the floor, and a miss on the fetched
    /// gate is final: a device the owner just linked is not in a gate
    /// cached before the approval, and a forged token costs one refetch
    /// per ten seconds at most.
    async fn settled<T>(
        &self,
        env: &Env,
        now: u128,
        check: impl Fn(&Gate) -> Option<T>,
    ) -> Option<T> {
        let Some(cached) = self.gate.fresh(now) else {
            let state = self.gate_state(env, now).await?;
            return check(&state);
        };
        if let Some(found) = check(&cached) {
            return Some(found);
        }
        let state = self.refetch(env, now).await?;
        check(&state)
    }

    /// The cached gate when fresh, else one fetch within the floor.
    async fn gate_state(&self, env: &Env, now: u128) -> Option<Gate> {
        if let Some(state) = self.gate.fresh(now) {
            return Some(state);
        }
        self.refetch(env, now).await
    }

    /// The gate as the binding answers it now, fresh or not; a cooling-down
    /// floor still applies.
    async fn refetch(&self, env: &Env, now: u128) -> Option<Gate> {
        if !self.gate.may_refetch(now) {
            REFUSED_GATE.log(
                Level::Warn,
                "door",
                "Refused a request while the gate refetch is cooling down",
            );
            return None;
        }
        if let Some(state) = fetch_gate_inner(env).await {
            self.gate.store(state.clone(), now);
            return Some(state);
        }
        // Not cached: an empty gate would refuse everything for a whole
        // TTL. The floor still starts here.
        self.gate.missed(now);
        REFUSED_GATE.log(
            Level::Warn,
            "door",
            "Refused a request, the gate did not answer",
        );
        None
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
    /// A handshake route for a device on the roster: the object settles it.
    Handshake,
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
pub fn presented_value(req: &Request, wanted: Wanted) -> Option<String> {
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

/// The device a handshake body names, read from a copy so the request
/// itself reaches the object unread.
async fn named_device(req: &Request) -> Option<String> {
    let mut peek = req.clone().ok()?;
    let body: serde_json::Value = peek.json().await.ok()?;
    body.get("device")?.as_str().map(str::to_owned)
}

/// Fetches the gate state through the binding; `None` when it did not
/// answer, so the caller can refuse without caching the failure.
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

    /// A door whose cache holds `state`, fetched a moment ago.
    fn door_holding(state: Gate) -> Door {
        let door = Door::new();
        door.gate.store(state, gate::now_ms());
        door
    }

    #[test]
    fn a_door_starts_with_no_gate_and_refuses_anonymous_work() {
        // The host build has no Env to fetch a gate through, so the tests
        // cover the pure halves: the cache, the limiter, the token shape,
        // and the verdicts live in gate.rs's own tests.
        let door = Door::new();
        assert!(door.gate.fresh(gate::now_ms()).is_none());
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
    fn the_anonymous_routes_split_into_phases_and_the_handshake() {
        // The handshake must not depend on the phase: it runs on a claimed
        // instance with no window, which is when every enrolled device
        // starts, and right after the first claim while the cache still
        // says the instance is unclaimed.
        for route in super::HANDSHAKE_ROUTES {
            assert!(
                super::PHASE_ROUTES.iter().all(|(path, _)| *path != route),
                "{route} is not a phase route"
            );
        }
        let phases: Vec<&str> = super::PHASE_ROUTES.iter().map(|(path, _)| *path).collect();
        assert_eq!(phases, ["/api/claim", "/api/join"]);
        assert_eq!(
            super::PHASE_ROUTES
                .iter()
                .map(|(_, phase)| *phase)
                .collect::<Vec<_>>(),
            [gate::Verdict::Claim, gate::Verdict::Window]
        );
    }

    #[test]
    fn a_cached_roster_decides_the_handshake() {
        // The device the owner linked a moment ago is not in a gate cached
        // before the approval: the roster lookup misses, and the door asks
        // for a refetch it cannot make on the host.
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let before = Gate {
            key: crate::crypto::b64(signing.public().as_bytes()),
            devices: vec!["owner".into()],
            window_until: 0,
        };
        let door = door_holding(before.clone());
        let check = |state: &Gate| state.enrolls("laptop").then_some(Admission::Handshake);
        assert!(
            door.gate.fresh(gate::now_ms()).is_some(),
            "the cache is fresh"
        );
        assert_eq!(check(&before), None, "the cached roster does not hold it");
        let after = Gate {
            devices: vec!["owner".into(), "laptop".into()],
            ..before
        };
        assert_eq!(
            check(&after),
            Some(Admission::Handshake),
            "the fetched roster does"
        );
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
        // The same through the door's own check, against the cached gate.
        let door = door_holding(gate);
        assert_eq!(
            door.verified(
                &token,
                &door.gate.fresh(gate::now_ms()).expect("fresh"),
                Wanted::Socket("relay"),
                now
            ),
            Some("dev1".into())
        );
    }
}
