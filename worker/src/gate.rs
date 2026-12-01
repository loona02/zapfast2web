// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The instance gate: session tokens signed by the Durable Object, cached per
//! isolate with the roster, and the per-IP limiter for anonymous routes.
//!
//! Nothing here is async or touches the network: the caller fetches the gate
//! state through the binding, and this module verifies and decides. That keeps
//! the host unit tests hermetic.

use std::cell::RefCell;

use serde::Deserialize;
use web_time::{SystemTime, UNIX_EPOCH};

use crate::crypto::Verifying;

/// How long a cached gate stays fresh before the next request refetches it.
const GATE_TTL_MS: u128 = 60_000;

/// The shortest interval an isolate may refetch the gate under load.
const REFETCH_MIN_MS: u128 = 10_000;

/// Anonymous requests one IP may spend per minute, per isolate.
const ANON_PER_MINUTE: usize = 120;

/// The largest anonymous body read; a bigger one is refused unread.
pub const ANON_BODY_CAP: usize = 1024;

/// The gate state the object publishes for the Worker's isolates.
#[derive(Debug, Default, serde::Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct Gate {
    /// The object's Ed25519 public key, base64url, the token verifier.
    #[serde(default)]
    pub key: String,
    /// The enrolled device ids.
    #[serde(default)]
    pub devices: Vec<String>,
    /// When the pairing window closes, epoch milliseconds; 0 when closed.
    #[serde(default)]
    pub window_until: u64,
}

impl Gate {
    /// Whether the gate knows the device, as a string compare the router
    /// needs anyway; the signature check below is the real authority.
    #[must_use]
    pub fn enrolls(&self, device: &str) -> bool {
        self.devices.iter().any(|known| known == device)
    }

    /// Whether a pairing window is open at the given time.
    #[must_use]
    pub fn window_open(&self, now_ms: u128) -> bool {
        self.window_until != 0 && now_ms < u128::from(self.window_until)
    }
}

/// One isolate's cache of the gate, refreshed through the binding. The
/// verifying key travels with the state, parsed once per fetch.
pub struct GateCache {
    state: RefCell<Option<(Gate, u128)>>,
    verifier: RefCell<Option<Verifying>>,
    last_fetch: RefCell<u128>,
}

impl GateCache {
    /// A cache with nothing yet; the first request fetches.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RefCell::new(None),
            verifier: RefCell::new(None),
            last_fetch: RefCell::new(0),
        }
    }

    /// The cached state when it is still fresh, or `None` to fetch again.
    /// A window that closed or opened inside the TTL is still seen, because
    /// the object rewrites `window_until` at invite; only staleness of the
    /// whole gate ends the TTL.
    #[must_use]
    pub fn fresh(&self, now_ms: u128) -> Option<Gate> {
        let state = self.state.borrow();
        let (gate, at) = state.as_ref()?;
        if now_ms.saturating_sub(*at) < GATE_TTL_MS {
            Some(gate.clone())
        } else {
            None
        }
    }

    /// Keeps a fetched gate, and remembers when. A failure to fetch is not
    /// recorded: the caller decides whether to try again, and this method is
    /// only called with an answer in hand.
    pub fn store(&self, gate: Gate, now_ms: u128) {
        *self.verifier.borrow_mut() = Verifying::from_key(&gate.key);
        *self.state.borrow_mut() = Some((gate, now_ms));
        *self.last_fetch.borrow_mut() = now_ms;
    }

    /// Records a fetch that failed: nothing is cached, since an empty gate
    /// would refuse everything for a whole TTL, but the floor before the
    /// next attempt starts here, so a flood does not fetch per request.
    pub fn missed(&self, now_ms: u128) {
        *self.last_fetch.borrow_mut() = now_ms;
    }

    /// The key the cached gate came with; `None` until a gate was stored,
    /// or when the object published no usable key.
    #[must_use]
    pub fn verifier(&self) -> Option<Verifying> {
        self.verifier.borrow().clone()
    }

    /// Whether the isolate may refetch now; a flood must not fetch per
    /// request, and 10 s is the floor.
    #[must_use]
    pub fn may_refetch(&self, now_ms: u128) -> bool {
        self.state.borrow().is_none()
            || now_ms.saturating_sub(*self.last_fetch.borrow()) >= REFETCH_MIN_MS
    }

    /// The router's decision for an anonymous route, given the fetched gate.
    #[must_use]
    pub fn anonymous_verdict(gate: &Gate, now_ms: u128) -> Verdict {
        if gate.devices.is_empty() {
            // Nothing is enrolled: the instance waits for its first claim.
            Verdict::Claim
        } else if gate.window_open(now_ms) {
            Verdict::Window
        } else {
            Verdict::Refuse
        }
    }
}

/// What the router does with an anonymous route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `/api/claim` may pass: nothing is enrolled yet.
    Claim,
    /// `/api/join` may pass: a window is open.
    Window,
    /// Refused: nothing to do for an anonymous caller.
    Refuse,
}

/// The per-IP limiter for anonymous routes. Keys are the caller's address
/// with IPv6 cut to its /64, so one household shares a bucket.
///
/// Stateless on purpose: it lives only as long as the isolate, and the
/// limits are per isolate, which is the stated bound.
pub struct Limiter {
    window_start_ms: RefCell<u128>,
    buckets: RefCell<Vec<(String, usize)>>,
}

impl Limiter {
    /// A limiter whose minute starts now.
    #[must_use]
    pub const fn new(now_ms: u128) -> Self {
        Self {
            window_start_ms: RefCell::new(now_ms),
            buckets: RefCell::new(Vec::new()),
        }
    }

    /// How many buckets the limiter holds; the tests' bound.
    #[cfg(test)]
    #[must_use]
    pub fn buckets(&self) -> usize {
        self.buckets.borrow().len()
    }

    /// Accounts one request from an IP. `true` when the request is within
    /// the minute's allowance.
    pub fn allow(&self, ip: &str, now_ms: u128) -> bool {
        if now_ms.saturating_sub(*self.window_start_ms.borrow()) >= 60_000 {
            *self.window_start_ms.borrow_mut() = now_ms;
            self.buckets.borrow_mut().clear();
        }
        let key = bucket_of(ip);
        let mut buckets = self.buckets.borrow_mut();
        let spent = if let Some(bucket) = buckets.iter_mut().find(|(known, _)| *known == key) {
            bucket.1 += 1;
            bucket.1
        } else {
            buckets.push((key, 1));
            1
        };
        spent <= ANON_PER_MINUTE
    }
}

/// The bucket key of an address: IPv6 cut to its /64, anything else whole.
fn bucket_of(ip: &str) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        let head = ip.split('%').next().unwrap_or(ip);
        let groups: Vec<&str> = head.split(':').collect();
        if groups.len() >= 4 && !groups.iter().any(|group| group.is_empty()) {
            return groups.iter().take(4).copied().collect::<Vec<_>>().join(":");
        }
    }
    ip.to_owned()
}

/// The kind of credential a route takes.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    /// A 30 minute session token, `zs1`.
    Session,
    /// A 60 second ticket, `zt1`.
    Ticket,
}

/// What one route asks the caller to present.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Wanted {
    /// A session token, from the `Authorization` header.
    Session,
    /// A socket ticket of the named use, from the `ticket` query parameter:
    /// a browser cannot set headers on a WebSocket upgrade.
    Socket(&'static str),
}

/// A token the gate's key verified: what the caller is allowed to be.
#[derive(Debug, PartialEq, Eq)]
pub struct Credential {
    /// `zs1` or `zt1`: which kind of token this is.
    pub kind: Kind,
    /// The device id the token was issued to.
    pub device: String,
    /// For tickets: the socket kind the ticket opens.
    pub r#use: Option<String>,
}

/// What a presented token amounts to.
#[derive(Debug)]
pub enum Presented {
    /// Verified against the gate's key, live, and enrolled.
    Candidate(Credential),
    /// Anything else: wrong scheme, wrong kind, forged, expired, unknown.
    Refused,
}

/// Verifies what a caller presented against the gate, for one route.
///
/// The signature is checked first, with the key the object published, then
/// the expiry inside the token, then the kind the route wants, and last the
/// roster. A miss at any step is the same `Refused`: the caller learns
/// nothing about which check it failed.
#[must_use]
pub fn presented(
    value: Option<&str>,
    verifier: Option<&Verifying>,
    gate: &Gate,
    wanted: Wanted,
    now_ms: u64,
) -> Presented {
    let Some(value) = value else {
        return Presented::Refused;
    };
    let Some(verifier) = verifier else {
        // No key was ever published: nothing can verify.
        return Presented::Refused;
    };
    let Some((device, r#use)) = verifier.open_token(value, now_ms) else {
        return Presented::Refused;
    };
    let kind = if value.starts_with("zs1.") {
        Kind::Session
    } else {
        Kind::Ticket
    };
    let fits = match wanted {
        Wanted::Session => kind == Kind::Session && r#use.is_none(),
        Wanted::Socket(socket) => kind == Kind::Ticket && r#use.as_deref() == Some(socket),
    };
    if !fits || !gate.enrolls(&device) {
        return Presented::Refused;
    }
    Presented::Candidate(Credential {
        kind,
        device,
        r#use,
    })
}

/// The current epoch in milliseconds; the clock every check shares. Read
/// through `web_time`, which runs on the Worker as well as on the host.
#[must_use]
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

#[cfg(test)]
mod tests {
    use super::{bucket_of, presented, Gate, GateCache, Kind, Limiter, Presented, Verdict, Wanted};
    use crate::crypto::{b64, Signing};

    fn gate_with(devices: &[&str], window_until: u64) -> Gate {
        Gate {
            key: String::new(),
            devices: devices.iter().map(|dev| (*dev).to_owned()).collect(),
            window_until,
        }
    }

    /// A gate published by `signing`, enrolling the first device its key
    /// pair names, so a token of that pair verifies against it.
    fn gate_of(signing: &Signing, devices: &[&str]) -> Gate {
        let mut gate = gate_with(devices, 0);
        gate.key = b64(signing.public().as_bytes());
        gate
    }

    fn verifier_of(gate: &Gate) -> crate::crypto::Verifying {
        crate::crypto::Verifying::from_key(&gate.key).expect("the gate's key is an Ed25519 key")
    }

    #[test]
    fn a_fresh_gate_answers_from_the_cache() {
        let cache = GateCache::new();
        let gate = gate_with(&["dev1"], 0);
        cache.store(gate.clone(), 1_000);
        assert_eq!(cache.fresh(1_000 + 59_999).as_ref(), Some(&gate));
        assert!(cache.fresh(1_000 + 60_001).is_none(), "the TTL ended");
    }

    #[test]
    fn an_isolate_spends_a_refetch_at_most_once_per_ten_seconds() {
        let cache = GateCache::new();
        assert!(cache.may_refetch(0));
        cache.store(gate_with(&["dev1"], 0), 5_000);
        assert!(!cache.may_refetch(10_000), "5 s since the last fetch");
        assert!(cache.may_refetch(15_001), "10 s since the last fetch");
    }

    #[test]
    fn a_failed_fetch_caches_nothing_and_still_spends_the_floor() {
        let cache = GateCache::new();
        cache.store(gate_with(&["dev1"], 0), 5_000);
        // The TTL ended, and the refetch failed: the stale gate is not
        // fresh, so nothing is answered from the cache.
        cache.missed(70_000);
        assert!(cache.fresh(70_000).is_none(), "nothing fresh is cached");
        assert!(
            !cache.may_refetch(75_000),
            "the failed fetch counts as the isolate's fetch"
        );
        assert!(cache.may_refetch(80_001), "until the floor passes");
    }

    #[test]
    fn a_closed_instance_refuses_everything_anonymous_but_the_claim() {
        let empty = gate_with(&[], 0);
        assert_eq!(GateCache::anonymous_verdict(&empty, 0), Verdict::Claim);
        let claimed = gate_with(&["dev1"], 0);
        assert_eq!(GateCache::anonymous_verdict(&claimed, 0), Verdict::Refuse);
        let window = gate_with(&["dev1"], 120_000);
        assert_eq!(
            GateCache::anonymous_verdict(&window, 60_000),
            Verdict::Window
        );
        assert_eq!(
            GateCache::anonymous_verdict(&window, 120_001),
            Verdict::Refuse,
            "the window closed"
        );
    }

    #[test]
    fn a_limiter_counts_per_ip_and_cuts_ipv6_to_its_slash_64() {
        let limiter = Limiter::new(0);
        for _ in 0..120 {
            assert!(limiter.allow("10.0.0.1", 0));
        }
        assert!(!limiter.allow("10.0.0.1", 0), "the minute is spent");
        assert!(limiter.allow("10.0.0.2", 0), "another IP has its own");
        assert!(limiter.allow("2001:db8:1:2:3:4:5:6", 0));
        assert!(
            limiter.allow("2001:db8:1:2:dead:beef:0:1", 0),
            "same /64 bucket"
        );
        assert_eq!(
            limiter.buckets(),
            3,
            "the two IPv6 addresses share one bucket"
        );
        assert_eq!(bucket_of("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2");
        assert_eq!(bucket_of("192.0.2.9"), "192.0.2.9");
    }

    #[test]
    fn a_minute_rolls_and_the_buckets_start_over() {
        let limiter = Limiter::new(0);
        for _ in 0..120 {
            assert!(limiter.allow("10.0.0.1", 999));
        }
        assert!(!limiter.allow("10.0.0.1", 999));
        assert!(limiter.allow("10.0.0.1", 60_001), "a new minute");
        assert_eq!(limiter.buckets(), 1, "one bucket again");
    }

    #[test]
    fn a_session_token_opens_for_an_enrolled_device() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = crate::crypto::now_ms();
        let token = signing.session_token("dev1", now);
        let gate = gate_of(&signing, &["dev1"]);
        let verifier = verifier_of(&gate);
        match presented(Some(&token), Some(&verifier), &gate, Wanted::Session, now) {
            Presented::Candidate(credential) => {
                assert_eq!(credential.kind, Kind::Session);
                assert_eq!(credential.device, "dev1");
                assert_eq!(credential.r#use, None);
            }
            Presented::Refused => unreachable!("a token the gate signed must open"),
        }
    }

    #[test]
    fn a_ticket_opens_only_the_socket_it_names() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = crate::crypto::now_ms();
        let ticket = signing.ticket("dev1", "relay", now);
        let gate = gate_of(&signing, &["dev1"]);
        let verifier = verifier_of(&gate);
        let opens = |wanted| {
            matches!(
                presented(Some(&ticket), Some(&verifier), &gate, wanted, now),
                Presented::Candidate(credential) if credential.kind == Kind::Ticket
                    && credential.r#use.as_deref() == Some("relay")
            )
        };
        assert!(opens(Wanted::Socket("relay")));
        assert!(
            !opens(Wanted::Socket("presence")),
            "the ticket is for relay"
        );
        assert!(!opens(Wanted::Session), "a ticket is no session");
        // The other way round: a session token opens no socket.
        let session = signing.session_token("dev1", now);
        assert!(matches!(
            presented(
                Some(&session),
                Some(&verifier),
                &gate,
                Wanted::Socket("relay"),
                now
            ),
            Presented::Refused
        ));
    }

    #[test]
    fn a_forged_expired_or_unknown_token_is_refused() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let Some(other) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = crate::crypto::now_ms();
        let gate = gate_of(&signing, &["dev1"]);
        let verifier = verifier_of(&gate);
        let refused = |value: &str| {
            matches!(
                presented(Some(value), Some(&verifier), &gate, Wanted::Session, now),
                Presented::Refused
            )
        };
        // Signed by another gate.
        assert!(refused(&other.session_token("dev1", now)));
        // Tampered with.
        let token = signing.session_token("dev1", now);
        assert!(refused(&format!("{token}x")));
        // Live and signed, but for a device the roster does not know.
        assert!(refused(&signing.session_token("dev2", now)));
        // Expired.
        assert!(matches!(
            presented(
                Some(&token),
                Some(&verifier),
                &gate,
                Wanted::Session,
                now + crate::crypto::SESSION_MS
            ),
            Presented::Refused
        ));
        // Nothing presented, or no key to verify with.
        assert!(matches!(
            presented(None, Some(&verifier), &gate, Wanted::Session, now),
            Presented::Refused
        ));
        assert!(matches!(
            presented(Some(&token), None, &gate, Wanted::Session, now),
            Presented::Refused
        ));
    }

    #[test]
    fn a_stored_gate_keeps_its_verifying_key() {
        let cache = GateCache::new();
        assert!(cache.verifier().is_none(), "nothing was fetched yet");
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let gate = gate_of(&signing, &["dev1"]);
        cache.store(gate, 1_000);
        let verifier = cache.verifier().expect("the key came with the gate");
        let now = crate::crypto::now_ms();
        assert!(matches!(
            presented(
                Some(&signing.session_token("dev1", now)),
                Some(&verifier),
                &cache.fresh(1_000).expect("fresh"),
                Wanted::Session,
                now
            ),
            Presented::Candidate(_)
        ));
    }

    #[test]
    fn junk_is_refused_without_a_panic() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let gate = gate_of(&signing, &["dev1"]);
        let verifier = verifier_of(&gate);
        let now = crate::crypto::now_ms();
        for value in [
            "",
            "Basic abc",
            "zs1",
            "zs1.no.dot",
            "zs1.!!.no",
            "zs1.W10.w",
            "zt1.W10.w",
            "xx1.W10.w",
        ] {
            assert!(matches!(
                presented(Some(value), Some(&verifier), &gate, Wanted::Session, now),
                Presented::Refused
            ));
        }
        // A key that is not an Ed25519 public key verifies nothing.
        let broken = Gate {
            key: "not a key".into(),
            devices: vec!["dev1".into()],
            window_until: 0,
        };
        assert!(crate::crypto::Verifying::from_key(&broken.key).is_none());
    }
}
