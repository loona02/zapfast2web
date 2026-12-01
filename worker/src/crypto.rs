// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gate's cryptography: an Ed25519 key pair generated at claim, the
//! session tokens and socket tickets it signs, and their verification.
//!
//! Both halves run in one place so the Worker's cache and the object's own
//! checks agree on what a valid token is. `ring` provides the same code on
//! the host (unit tests) and on `wasm32-unknown-unknown`, and so does
//! `web_time` for the clock: `std` has none on that target and panics when
//! asked.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519_PUBLIC_KEY_LEN};
use web_time::{SystemTime, UNIX_EPOCH};

/// A session token lives 30 minutes; a socket ticket 60 seconds.
pub const SESSION_MS: u64 = 30 * 60_000;
/// How long a socket ticket stays valid.
pub const TICKET_MS: u64 = 60_000;

/// The fixed text the browser signs to prove it holds the device key.
pub const SESSION_SIGN_TEXT: &str = "zapfast-session-v1";

/// The private half: a key pair the object generated for itself. The PKCS8
/// bytes ride along, the only copy: `ring` parses the pair out of them and
/// offers no way back.
pub struct Signing {
    pair: Ed25519KeyPair,
    pkcs8: Vec<u8>,
}

/// The public half the Worker caches and the browser keeps as its identity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verifying {
    public: Vec<u8>,
}

impl Signing {
    /// Generates a fresh Ed25519 key pair for the instance. `None` only on
    /// the paths ring calls impossible; the caller treats it as "no gate",
    /// answers 404, and the next request retries.
    #[must_use]
    pub fn generate() -> Option<Self> {
        let random = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).ok()?;
        Self::from_pkcs8(pkcs8.as_ref()).ok()
    }

    /// The PKCS8 bytes to store, and nothing else.
    #[must_use]
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Restores the pair from its stored PKCS8 bytes.
    ///
    /// # Errors
    /// The bytes are not a key ring accepts: the stored key is corrupt.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, &'static str> {
        let pair = Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| "the stored key is not usable")?;
        Ok(Self {
            pair,
            pkcs8: bytes.to_vec(),
        })
    }

    /// The public key of this pair, to publish in the gate.
    #[must_use]
    pub fn public(&self) -> Verifying {
        Verifying {
            public: self.pair.public_key().as_ref().to_vec(),
        }
    }

    /// Signs a session token for an enrolled device.
    #[must_use]
    pub fn session_token(&self, device: &str, now_ms: u64) -> String {
        let claims = Claims {
            d: device.to_owned(),
            iat: now_ms,
            exp: now_ms + SESSION_MS,
            u: None,
        };
        self.sign_token("zs1.", &claims)
    }

    /// Signs a socket ticket for an enrolled device.
    #[must_use]
    pub fn ticket(&self, device: &str, r#use: &str, now_ms: u64) -> String {
        let claims = Claims {
            d: device.to_owned(),
            iat: now_ms,
            exp: now_ms + TICKET_MS,
            u: Some(r#use.to_owned()),
        };
        self.sign_token("zt1.", &claims)
    }

    /// The token shape both kinds share: `prefix.payload.signature`.
    fn sign_token(&self, prefix: &str, claims: &Claims) -> String {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
        let text = format!("{prefix}{payload}");
        let signature = self.pair.sign(text.as_bytes());
        format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

impl Verifying {
    /// Wraps a public key for verification.
    #[must_use]
    pub const fn from_public(public: Vec<u8>) -> Self {
        Self { public }
    }

    /// The verifier for a key the gate published, base64url; `None` when
    /// the text is not a raw Ed25519 public key.
    #[must_use]
    pub fn from_key(text: &str) -> Option<Self> {
        let public = unb64(text)?;
        if public.len() != DEVICE_ID_LEN {
            return None;
        }
        Some(Self { public })
    }

    /// The raw public key, the device identity the browser keeps.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.public
    }

    /// Verifies a signature over the exact bytes it was written over.
    #[must_use]
    pub fn verify(&self, text: &str, signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ring::signature::ED25519, &self.public)
            .verify(text.as_bytes(), signature)
            .is_ok()
    }

    /// Checks a session token or ticket: its signature, expiry and shape.
    ///
    /// Returns the device and, for tickets, the use the ticket names. A token
    /// whose prefix or payload is anything else than what this gate signs is
    /// refused; so is an expired one.
    #[must_use]
    pub fn open_token(&self, token: &str, now_ms: u64) -> Option<(String, Option<String>)> {
        // The token is `prefix.payload.signature`; the object signed exactly
        // `prefix.payload`, the text before the final dot.
        let (text, signature) = token.rsplit_once('.')?;
        let (prefix, payload) = text.split_once('.')?;
        if prefix != "zs1" && prefix != "zt1" {
            return None;
        }
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let claims: Claims = serde_json::from_slice(&payload_bytes).ok()?;
        if !self.verify(text, &signature) {
            return None;
        }
        if now_ms >= claims.exp || now_ms < claims.iat.saturating_sub(60_000) {
            return None;
        }
        if claims.d.is_empty() || claims.d.len() > 86 {
            return None;
        }
        if claims
            .u
            .as_ref()
            .is_some_and(|use_| use_.is_empty() || use_.len() > 16)
        {
            return None;
        }
        Some((claims.d, claims.u))
    }
}

/// The JSON every token carries.
#[derive(serde::Serialize, serde::Deserialize)]
struct Claims {
    /// The device the token was issued to.
    d: String,
    /// Issued at, epoch milliseconds.
    iat: u64,
    /// Expires at, epoch milliseconds.
    exp: u64,
    /// The socket kind a ticket names; absent on session tokens.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    u: Option<String>,
}

/// The current epoch in milliseconds, truncated at `u64::MAX` by the world
/// being older than that in milliseconds since the epoch. Read through
/// `web_time`: the one clock that runs on the host and on the Worker both.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The length a device id must have: a raw Ed25519 public key.
pub const DEVICE_ID_LEN: usize = ED25519_PUBLIC_KEY_LEN;

/// Base64url of the bytes, without padding.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The bytes a base64url string held, if it holds any.
#[must_use]
pub fn unb64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::{now_ms, Signing, DEVICE_ID_LEN, SESSION_MS, TICKET_MS};

    #[test]
    fn a_generated_key_round_trips_through_pkcs8() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let stored = signing.pkcs8().to_vec();
        let restored = Signing::from_pkcs8(&stored).expect("the stored key restores");
        let now = now_ms();
        let token = signing.session_token("a-device", now);
        assert_eq!(
            restored.public(),
            signing.public(),
            "the restored pair verifies the same tokens"
        );
        let opened = restored.public().open_token(&token, now).expect("it opens");
        assert_eq!(opened.0, "a-device");
        assert_eq!(opened.1, None, "a session token names no use");
    }

    #[test]
    fn a_session_token_expires_after_thirty_minutes() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = now_ms();
        let token = signing.session_token("a-device", now);
        assert!(signing
            .public()
            .open_token(&token, now + SESSION_MS - 1)
            .is_some());
        assert!(signing
            .public()
            .open_token(&token, now + SESSION_MS)
            .is_none());
    }

    #[test]
    fn a_ticket_names_its_use_and_lives_sixty_seconds() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = now_ms();
        let ticket = signing.ticket("a-device", "relay", now);
        let opened = signing.public().open_token(&ticket, now + TICKET_MS - 1);
        assert_eq!(opened.expect("still alive").1.as_deref(), Some("relay"));
        assert!(signing
            .public()
            .open_token(&ticket, now + TICKET_MS)
            .is_none());
    }

    #[test]
    fn a_forged_signature_is_refused() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let Some(other) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = now_ms();
        let token = signing.session_token("a-device", now);
        // Signed by another gate: the payload verifies against no key of ours.
        assert!(other.public().open_token(&token, now).is_none());
        // Tampered text: the signature no longer covers it.
        let tampered = format!("{token}x");
        assert!(signing.public().open_token(&tampered, now).is_none());
    }

    #[test]
    fn a_device_id_is_a_raw_ed25519_public_key() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        assert_eq!(signing.public().as_bytes().len(), DEVICE_ID_LEN);
    }

    #[test]
    fn a_published_key_parses_once_and_junk_does_not() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let published = super::b64(signing.public().as_bytes());
        let verifier = super::Verifying::from_key(&published).expect("a published key parses");
        assert_eq!(verifier.as_bytes(), signing.public().as_bytes());
        let short: String = published.chars().take(42).collect();
        for junk in ["", "not a key", "AAAA", short.as_str()] {
            assert!(super::Verifying::from_key(junk).is_none(), "{junk:?}");
        }
    }

    #[test]
    fn junk_is_refused_without_a_panic() {
        let Some(signing) = Signing::generate() else {
            unreachable!("generation never fails")
        };
        let now = now_ms();
        for token in [
            "",
            "zs1",
            "zs1.",
            "zs1..",
            "x.y.z",
            "zs1.!!.!!",
            "zs1.W10.W10",
        ] {
            assert!(signing.public().open_token(token, now).is_none());
        }
        assert!(Signing::from_pkcs8(b"not a key").is_err());
    }

    #[test]
    fn the_shared_modules_read_no_clock_of_std() {
        // `std`'s clock panics on the Worker's target, and these modules are
        // compiled for both. The first deployed gate read it there and
        // answered 500 on every route, so the clock stays on `web_time`.
        let shared = [
            ("allowlist.rs", include_str!("allowlist.rs")),
            ("crypto.rs", include_str!("crypto.rs")),
            ("door.rs", include_str!("door.rs")),
            ("gate.rs", include_str!("gate.rs")),
            ("log.rs", include_str!("log.rs")),
            ("proxy.rs", include_str!("proxy.rs")),
            ("push_target.rs", include_str!("push_target.rs")),
            ("registry.rs", include_str!("registry.rs")),
            ("sockets.rs", include_str!("sockets.rs")),
        ];
        // Joined at compile time, so this test's own text does not hold them.
        let needles = [
            concat!("use std", "::time::"),
            concat!("std", "::time::SystemTime"),
            concat!("std", "::time::Instant"),
        ];
        for (name, text) in shared {
            for needle in needles {
                assert!(
                    !text.contains(needle),
                    "{name} reads a clock of std, which panics on the Worker"
                );
            }
        }
    }
}
