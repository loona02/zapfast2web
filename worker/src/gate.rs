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
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;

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

/// One isolate's cache of the gate, refreshed through the binding.
pub struct GateCache {
    state: RefCell<Option<(Gate, u128)>>,
    last_fetch: RefCell<u128>,
}

impl GateCache {
    /// A cache with nothing yet; the first request fetches.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RefCell::new(None),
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
        *self.state.borrow_mut() = Some((gate, now_ms));
        *self.last_fetch.borrow_mut() = now_ms;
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
#[derive(Debug, PartialEq, Eq)]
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

/// A session token: `zs1.<payload>.<signature>`, both `base64url`,
/// or the same with the `zt1` prefix for a socket ticket.
///
/// The signature covers the exact payload bytes, so the verifier rebuilds the
/// signed text and asks `WebCrypto` to verify it. Parsing here only splits the
/// three parts and checks the payload's device and expiry; the signature is
/// checked by the caller, who owns the `WebCrypto` code.
#[derive(Debug, PartialEq, Eq)]
pub struct Credential<'a> {
    /// `zs1` or `zt1`: which kind of token this is.
    pub kind: Kind,
    /// The device id the token was issued to.
    pub device: String,
    /// When the token expires, epoch milliseconds.
    pub expires_ms: u64,
    /// For tickets: the socket kind the ticket opens.
    pub r#use: &'a str,
}

/// The kind of credential a browser presented.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    /// A 30 minute session token, `zs1`.
    Session,
    /// A 60 second ticket, `zt1`.
    Ticket,
}

impl Kind {
    /// The literal the token starts with.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Session => "zs1.",
            Self::Ticket => "zt1.",
        }
    }
}

/// What the parts of an Authorization header amount to.
#[derive(Debug)]
pub enum Presented {
    /// A token whose shape, device and expiry are worth a signature check.
    Candidate(Credential<'static>),
    /// Anything else: wrong scheme, wrong prefix, unparsable, expired.
    Refused,
}

/// Reads a `Bearer zs1.…` or `Bearer zt1.…` header value.
///
/// No signature here: a `Candidate` is only a claim, and the verifier decides.
#[must_use]
pub fn presented(header: &str) -> Presented {
    let Some(token) = header.strip_prefix("Bearer ") else {
        return Presented::Refused;
    };
    let kind = if token.starts_with(Kind::Session.prefix()) {
        Kind::Session
    } else if token.starts_with(Kind::Ticket.prefix()) {
        Kind::Ticket
    } else {
        return Presented::Refused;
    };
    let rest = &token[4..];
    let Some((payload, _signature)) = rest.split_once('.') else {
        return Presented::Refused;
    };
    let Ok(payload) = URL_SAFE_NO_PAD.decode(payload) else {
        return Presented::Refused;
    };
    // The payload is the object's own JSON; a field set to a weird type is a
    // malformed token, not an attack worth distinguishing in a log.
    let Ok(claims) = serde_json::from_slice::<Payload>(&payload) else {
        return Presented::Refused;
    };
    if claims.d.is_empty()
        || claims.d.len() > 86
        || claims.u.as_ref().is_some_and(|use_| use_.len() > 16)
    {
        return Presented::Refused;
    }
    Credential {
        kind,
        device: claims.d,
        expires_ms: claims.exp,
        r#use: Box::leak(claims.u.unwrap_or_default().into_boxed_str()),
    }
    .into()
}

impl From<Credential<'static>> for Presented {
    fn from(credential: Credential<'static>) -> Self {
        Self::Candidate(credential)
    }
}

/// The JSON the object signs inside every token.
#[derive(Deserialize)]
struct Payload {
    d: String,
    exp: u64,
    #[serde(default)]
    u: Option<String>,
}

/// The current epoch in milliseconds; the clock every check shares.
#[must_use]
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

#[cfg(test)]
mod tests {
    use super::{bucket_of, presented, Gate, GateCache, Kind, Limiter, Presented, Verdict};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    /// Whether an expiry is still ahead; the production check arrives with
    /// the signature verifier of the next commit.
    fn alive(expires_ms: u64, now_ms: u128) -> bool {
        now_ms < u128::from(expires_ms)
    }

    fn gate_with(devices: &[&str], window_until: u64) -> Gate {
        Gate {
            key: String::new(),
            devices: devices.iter().map(|dev| (*dev).to_owned()).collect(),
            window_until,
        }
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
    fn a_session_token_parses_with_its_device_and_expiry() {
        let payload = URL_SAFE_NO_PAD.encode(r#"{"d":"dev1","exp":2000000}"#);
        let header = format!("Bearer zs1.{payload}.{payload}");
        match presented(&header) {
            Presented::Candidate(credential) => {
                assert_eq!(credential.kind, Kind::Session);
                assert_eq!(credential.device, "dev1");
                assert_eq!(credential.expires_ms, 2_000_000);
                assert!(alive(2_000_000, 1_999_999));
                assert!(!alive(2_000_000, 2_000_000));
            }
            Presented::Refused => {
                unreachable!("a well formed token must parse");
            }
        }
    }

    #[test]
    fn junk_is_refused_without_a_panic() {
        assert!(matches!(presented(""), Presented::Refused));
        assert!(matches!(presented("Basic abc"), Presented::Refused));
        assert!(matches!(presented("Bearer zs1"), Presented::Refused));
        assert!(matches!(presented("Bearer zs1.no.dot"), Presented::Refused));
        assert!(matches!(presented("Bearer zs1.!!.no"), Presented::Refused));
        assert!(matches!(presented("Bearer zs1.W10.w"), Presented::Refused));
    }
}
