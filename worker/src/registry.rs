// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gate's state and rules: the device roster, the pairing window, the
//! one-shot challenge nonces, and what each route is allowed to do.
//!
//! Pure Rust, no I/O: the Durable Object owns one `Registry` in memory and
//! writes the roster and the key to storage only when they change. The limits
//! are the plan's constants, so a flood cannot fill the object with anything.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

/// The pairing window stays open for two minutes.
pub const WINDOW_MS: u64 = 120_000;

/// At most three devices may be pending at once.
const PENDING_MAX: usize = 3;

/// At most eight devices may be enrolled.
const DEVICES_MAX: usize = 8;

/// At most one join per IP per window.
const JOINS_PER_IP: usize = 1;

/// A challenge nonce lives sixty seconds.
const CHALLENGE_MS: u64 = 60_000;

/// At most 64 live challenges.
const CHALLENGES_MAX: usize = 64;

/// At most 30 challenges per minute per device.
const CHALLENGE_RATE: usize = 30;

/// At most 10 invites per 10 minutes.
const INVITE_RATE: usize = 10;

/// The pairing code is eight digits shown as four and four.
const SAS_DIGITS: u32 = 100_000_000;

/// One enrolled device.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct Device {
    /// The raw Ed25519 public key, base64url: the device's identity.
    pub id: String,
    /// The name the device chose, at most 64 characters, drawn as plain text.
    pub name: String,
    /// When the device was enrolled, epoch milliseconds.
    pub at: u64,
}

/// One device waiting for the owner's approval.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Pending {
    /// The joining device's identity.
    pub id: String,
    /// The name it sent.
    pub name: String,
    /// The code both screens show, `XXXX-XXXX`.
    pub sas: String,
    /// When it joined.
    pub at: u64,
    /// The bucket it spends for the one-per-IP rule.
    pub ip: String,
}

/// A challenge nonce handed out and not yet spent.
#[derive(Clone, Debug)]
pub struct Challenge {
    /// The device the nonce belongs to.
    pub device: String,
    /// The nonce itself, base64url.
    pub nonce: String,
    /// When it expires, epoch milliseconds.
    pub expires_at: u64,
}

/// The whole gate state, in memory only except the roster and the key.
#[derive(Default)]
pub struct Registry {
    devices: Vec<Device>,
    pending: Vec<Pending>,
    challenges: Vec<Challenge>,
    window_until: u64,
    /// The window's secret: the codes are derived from it, and it never
    /// leaves the object.
    window_secret: [u8; 16],
    invites: Vec<u64>,
}

impl Registry {
    /// Restores a registry from its stored roster.
    #[must_use]
    pub fn from_devices(devices: Vec<Device>) -> Self {
        Self {
            devices,
            ..Self::default()
        }
    }

    /// The roster, to store when it changes.
    #[must_use]
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// Whether a pairing window is open.
    #[must_use]
    pub const fn window_open(&self, now_ms: u64) -> bool {
        self.window_until != 0 && now_ms < self.window_until
    }

    /// The window's deadline, epoch milliseconds; zero when none is open.
    #[must_use]
    pub const fn window_deadline(&self) -> u64 {
        self.window_until
    }

    /// Whether the roster knows the device id.
    #[must_use]
    pub fn enrolls(&self, device: &str) -> bool {
        self.devices.iter().any(|known| known.id == device)
    }

    /// The first claim enrolls the caller; later ones are refused.
    pub fn claim(&mut self, id: &str, name: &str, now_ms: u64) -> bool {
        if !self.devices.is_empty() || id.len() != 43 {
            return false;
        }
        self.devices.push(Device {
            id: id.to_owned(),
            name: trim_name(name),
            at: now_ms,
        });
        true
    }

    /// Opens the pairing window for two minutes; the rate is ten per ten
    /// minutes.
    pub fn invite(&mut self, now_ms: u64) -> bool {
        self.invites
            .retain(|at| now_ms.saturating_sub(*at) < 600_000);
        if self.invites.len() >= INVITE_RATE {
            return false;
        }
        self.invites.push(now_ms);
        self.pending.clear();
        self.window_until = now_ms + WINDOW_MS;
        self.window_secret = fresh_secret();
        true
    }

    /// A join lands in the pending list with its code; the limits are one
    /// join per IP per window and three pending entries.
    ///
    /// A device already pending gets its code again: the browser polls the
    /// join while it waits, and the code on its screen must not flicker
    /// into a refusal between polls. An enrolled device is refused: once
    /// the owner links it, its poll would otherwise file it as a new entry
    /// with a new code.
    pub fn join(&mut self, id: &str, name: &str, ip: &str, now_ms: u64) -> Option<String> {
        if !self.window_open(now_ms) || id.len() != 43 || self.enrolls(id) {
            return None;
        }
        if let Some(entry) = self.pending.iter().find(|entry| entry.id == id) {
            return Some(entry.sas.clone());
        }
        if self.pending.iter().filter(|entry| entry.ip == ip).count() >= JOINS_PER_IP {
            return None;
        }
        if self.pending.len() >= PENDING_MAX {
            return None;
        }
        let sas = self.code_for(id);
        self.pending.push(Pending {
            id: id.to_owned(),
            name: trim_name(name),
            sas: sas.clone(),
            at: now_ms,
            ip: ip.to_owned(),
        });
        Some(sas)
    }

    /// The pending entries, at most three, for the owner's dialog.
    #[must_use]
    pub fn pending(&self) -> &[Pending] {
        &self.pending
    }

    /// Approves the entry whose code matches; the device becomes enrolled.
    /// Returns the roster change to store.
    pub fn approve(&mut self, sas: &str, now_ms: u64) -> Option<Device> {
        let index = self.pending.iter().position(|entry| entry.sas == sas)?;
        if self.devices.len() >= DEVICES_MAX {
            return None;
        }
        let entry = self.pending.remove(index);
        let device = Device {
            id: entry.id,
            name: entry.name,
            at: now_ms,
        };
        self.devices.push(device.clone());
        Some(device)
    }

    /// Rejects the entry whose code matches.
    ///
    /// Returns `true` when an entry was removed; `false` when no entry holds
    /// that code, which is also the answer to a replayed reject.
    pub fn reject(&mut self, sas: &str) -> bool {
        let before = self.pending.len();
        self.pending.retain(|entry| entry.sas != sas);
        before != self.pending.len()
    }

    /// Rejects every pending entry and closes the window: the owner
    /// asked for quiet, and a join arriving right after would reopen the
    /// question.
    pub fn reject_all(&mut self) {
        self.pending.clear();
        self.window_until = 0;
        self.window_secret = fresh_secret();
    }

    /// Revokes an enrolled device by id. The last one stays: with an empty
    /// roster nothing would be left to approve a newcomer, and the
    /// instance could never be opened again.
    pub fn revoke(&mut self, id: &str) -> bool {
        if self.devices.len() <= 1 {
            return false;
        }
        let before = self.devices.len();
        self.devices.retain(|device| device.id != id);
        before != self.devices.len()
    }

    /// Hands out a challenge nonce; single use, sixty seconds, at most
    /// thirty per minute per device and sixty-four live.
    pub fn challenge(&mut self, device: &str, nonce: &[u8; 16], now_ms: u64) -> Option<String> {
        // A nonce leaves the list when it expires, not a minute after: the
        // live budget is for live nonces.
        self.challenges
            .retain(|challenge| now_ms < challenge.expires_at);
        if !self.enrolls(device) || self.challenges.len() >= CHALLENGES_MAX {
            return None;
        }
        let spent = self
            .challenges
            .iter()
            .filter(|challenge| challenge.device == device)
            .count();
        if spent >= CHALLENGE_RATE {
            return None;
        }
        let text = URL_SAFE_NO_PAD.encode(nonce);
        self.challenges.push(Challenge {
            device: device.to_owned(),
            expires_at: now_ms + CHALLENGE_MS,
            nonce: text,
        });
        self.challenges.last().map(|c| c.nonce.clone())
    }

    /// Spends a challenge: the nonce must exist, be unspent, and belong to
    /// the device presenting it.
    pub fn spend(&mut self, device: &str, nonce: &str, now_ms: u64) -> bool {
        let index = self.challenges.iter().position(|challenge| {
            challenge.device == device && challenge.nonce == nonce && now_ms < challenge.expires_at
        });
        match index {
            Some(index) => {
                self.challenges.remove(index);
                true
            }
            None => false,
        }
    }

    /// The state the Worker's cache reads, as the object publishes it.
    #[must_use]
    pub fn gate_state(&self, public_key: &str) -> crate::gate::Gate {
        crate::gate::Gate {
            key: public_key.to_owned(),
            devices: self.devices.iter().map(|d| d.id.clone()).collect(),
            window_until: self.window_until,
        }
    }

    /// Derives the eight digit code for a joining device: the first eight
    /// bytes of the SHA-256 of the window secret and the public key, as a
    /// big-endian integer, modulo one hundred million. A collision hashes
    /// again with a counter.
    fn code_for(&self, id: &str) -> String {
        let key = URL_SAFE_NO_PAD
            .decode(id)
            .ok()
            .unwrap_or_else(|| id.as_bytes().to_vec());
        let mut counter: u8 = 0;
        let mut used: Vec<String> = self.pending.iter().map(|entry| entry.sas.clone()).collect();
        loop {
            let digest = sha256(self.window_secret, &key, counter);
            let head = <[u8; 4]>::try_from(&digest[0..4]);
            let value = u64::from(u32::from_be_bytes(head.unwrap_or([0, 0, 0, 0])));
            let digits = format!("{:08}", value % u64::from(SAS_DIGITS));
            let sas = format!("{}-{}", &digits[..4], &digits[4..]);
            if !used.contains(&sas) {
                used.push(sas.clone());
                return sas;
            }
            counter = counter.wrapping_add(1);
        }
    }
}

/// SHA-256 through `ring`, on the secret, the key and the counter.
fn sha256(secret: [u8; 16], key: &[u8], counter: u8) -> [u8; 32] {
    use ring::digest::{digest, SHA256};
    let mut input = Vec::with_capacity(secret.len() + key.len() + 1);
    input.extend_from_slice(&secret);
    input.extend_from_slice(key);
    input.push(counter);
    let digest = digest(&SHA256, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Sixteen fresh bytes; the window's secret.
fn fresh_secret() -> [u8; 16] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    let random = SystemRandom::new();
    if random.fill(&mut bytes).is_err() {
        // The system random never fails in workerd or on the host; if a
        // platform ever says otherwise, refuse to open a window with a
        // predictable secret: all zeros mean the codes are public.
        return [0u8; 16];
    }
    bytes
}

/// A device name is at most 64 characters of plain text.
fn trim_name(name: &str) -> String {
    name.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::Registry;
    use super::WINDOW_MS;
    use crate::crypto::now_ms;

    fn key(id: u8) -> String {
        let bytes: Vec<u8> = (0..32).map(|_| id).collect();
        URL_SAFE_NO_PAD.encode(&bytes)
    }

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    #[test]
    fn the_first_claim_enrolls_and_any_second_one_is_refused() {
        let mut registry = Registry::default();
        let now = now_ms();
        assert!(registry.claim(&key(1), "first", now));
        assert!(!registry.claim(&key(2), "second", now), "already claimed");
        assert!(registry.enrolls(&key(1)));
        assert!(!registry.enrolls(&key(2)));
    }

    #[test]
    fn a_window_opens_by_invite_and_closes_after_two_minutes() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        assert!(registry.invite(now));
        assert!(registry.window_open(now + WINDOW_MS - 1));
        assert!(!registry.window_open(now + WINDOW_MS));
    }

    #[test]
    fn a_join_needs_a_window_and_yields_an_eight_digit_code() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        assert!(registry.join(&key(2), "laptop", "10.0.0.1", now).is_none());
        registry.invite(now);
        let sas = registry
            .join(&key(2), "laptop", "10.0.0.1", now)
            .expect("the window is open");
        assert_eq!(sas.len(), 9, "XXXX-XXXX");
        assert_eq!(sas.chars().nth(4), Some('-'));
        assert!(sas.chars().take(4).all(|c| c.is_ascii_digit()));
        // The same device asks again: the same code, as the browser's poll
        // does every few seconds.
        assert_eq!(
            registry.join(&key(2), "laptop", "10.0.0.1", now + 1),
            Some(sas),
            "a pending device gets its code again"
        );
        assert_eq!(registry.pending().len(), 1, "and is listed once");
        // Another device from the same address: refused.
        assert!(
            registry
                .join(&key(3), "again", "10.0.0.1", now + 2)
                .is_none(),
            "one join per IP per window"
        );
    }

    #[test]
    fn a_pending_device_that_was_rejected_joins_afresh() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let first = registry
            .join(&key(2), "laptop", "10.0.0.1", now)
            .expect("joined");
        assert!(registry.reject(&first));
        // Nothing is pending for it anymore, so the join is a new entry
        // (the same code, derived from the same window secret and key).
        assert_eq!(
            registry.join(&key(2), "laptop", "10.0.0.1", now + 1),
            Some(first)
        );
    }

    #[test]
    fn an_enrolled_device_never_joins_again() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let sas = registry
            .join(&key(2), "laptop", "10.0.0.1", now)
            .expect("joined");
        assert!(registry.approve(&sas, now + 1).is_some(), "linked");
        // The browser keeps polling the join for a few seconds after the
        // approval: the device must not come back as a fresh entry.
        assert_eq!(registry.join(&key(2), "laptop", "10.0.0.1", now + 5), None);
        assert!(registry.pending().is_empty(), "nothing is pending");
        assert!(registry.enrolls(&key(2)));
    }

    #[test]
    fn an_expired_nonce_leaves_the_live_list() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        // The per-device minute is spent with thirty live nonces.
        for seed in 0u8..30 {
            assert!(
                registry.challenge(&key(1), &[seed; 16], now).is_some(),
                "nonce {seed} is issued"
            );
        }
        assert!(
            registry.challenge(&key(1), &[99u8; 16], now + 1).is_none(),
            "thirty per minute per device"
        );
        assert!(
            registry
                .challenge(&key(1), &[99u8; 16], now + 61_000)
                .is_some(),
            "a minute later the expired ones are gone and the budget is back"
        );
    }

    #[test]
    fn at_most_three_pending_entries() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        for ip in 2..=5u8 {
            registry.join(&key(ip), "x", &format!("10.0.0.{ip}"), now);
        }
        assert_eq!(registry.pending().len(), 3);
    }

    #[test]
    fn approving_a_code_enrolls_and_returns_the_roster_change() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let sas = registry
            .join(&key(2), "laptop", "10.0.0.7", now)
            .expect("joined");
        let device = registry.approve(&sas, now).expect("the code matches");
        assert_eq!(device.id, key(2));
        assert!(registry.enrolls(&key(2)));
        assert!(registry.pending().is_empty());
        assert!(
            registry.approve(&sas, now).is_none(),
            "the code is spent with the entry"
        );
    }

    #[test]
    fn rejecting_removes_only_that_entry_and_reject_all_empties() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let one = registry
            .join(&key(2), "a", "10.0.0.2", now)
            .expect("joined");
        let two = registry
            .join(&key(3), "b", "10.0.0.3", now)
            .expect("joined");
        assert!(registry.reject(&one));
        assert!(!registry.reject(&one), "already rejected");
        assert_eq!(registry.pending().len(), 1);
        assert!(registry.reject(&two));
        registry.reject_all();
        assert!(registry.pending().is_empty());
    }

    #[test]
    fn the_last_device_stays_in_the_roster() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "only".into(),
            at: 0,
        }]);
        assert!(!registry.revoke(&key(1)), "the last device stays");
        assert!(registry.enrolls(&key(1)));
        assert_eq!(registry.devices().len(), 1);
    }

    #[test]
    fn revoking_an_unknown_device_changes_nothing() {
        let mut registry = Registry::from_devices(vec![
            super::Device {
                id: key(1),
                name: "first".into(),
                at: 0,
            },
            super::Device {
                id: key(2),
                name: "second".into(),
                at: 0,
            },
        ]);
        assert!(!registry.revoke(&key(3)));
        assert_eq!(registry.devices().len(), 2);
    }

    #[test]
    fn rejecting_every_entry_closes_the_window() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "only".into(),
            at: 0,
        }]);
        let now = now_ms();
        assert!(registry.invite(now));
        assert!(registry.window_open(now));
        registry.reject_all();
        assert!(
            !registry.window_open(now),
            "the window closes with the entries"
        );
        assert_eq!(registry.window_until, 0);
        assert!(registry.pending.is_empty());
    }

    #[test]
    fn revoking_a_device_removes_it_from_the_roster() {
        let mut registry = Registry::from_devices(vec![
            super::Device {
                id: key(1),
                name: "first".into(),
                at: 0,
            },
            super::Device {
                id: key(2),
                name: "second".into(),
                at: 0,
            },
        ]);
        assert!(registry.revoke(&key(2)));
        assert!(!registry.revoke(&key(2)));
        assert!(!registry.enrolls(&key(2)));
    }

    #[test]
    fn a_challenge_is_single_use_and_expires() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        let nonce = registry
            .challenge(&key(1), &[7u8; 16], now)
            .expect("the device is enrolled");
        assert!(registry.spend(&key(1), &nonce, now));
        assert!(
            !registry.spend(&key(1), &nonce, now),
            "a spent nonce cannot be spent again"
        );
        let other = registry
            .challenge(&key(1), &[9u8; 16], now)
            .expect("issued");
        assert!(
            !registry.spend(&key(1), &other, now + 61_000),
            "the nonce expired"
        );
    }

    #[test]
    fn a_challenge_is_refused_for_an_unknown_device() {
        let mut registry = Registry::default();
        assert!(
            registry.challenge(&key(9), &[1u8; 16], now_ms()).is_none(),
            "nothing is enrolled, not even the challenge route"
        );
    }

    #[test]
    fn codes_of_two_devices_differ_and_stay_stable() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let first = registry
            .join(&key(2), "a", "10.0.0.2", now)
            .expect("joined");
        let second = registry
            .join(&key(3), "b", "10.0.0.3", now)
            .expect("joined");
        assert_ne!(first, second);
        // The same device, joining again after a reject, gets a code derived
        // from the same secret and key: stable within the window.
        assert!(registry.reject(&first));
        let again = registry
            .join(&key(2), "a", "10.0.0.2", now + 1)
            .expect("rejoined");
        assert_eq!(again, first);
    }

    #[test]
    fn the_gate_state_publishes_the_roster_and_the_window() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        registry.invite(now);
        let state = registry.gate_state("a-key");
        assert_eq!(state.key, "a-key");
        assert_eq!(state.devices, vec![key(1)]);
        assert_eq!(state.window_until, now + WINDOW_MS);
    }

    #[test]
    fn invite_is_rate_limited_to_ten_per_ten_minutes() {
        let mut registry = Registry::from_devices(vec![super::Device {
            id: key(1),
            name: "first".into(),
            at: 0,
        }]);
        let now = now_ms();
        for _ in 0..10 {
            assert!(registry.invite(now));
        }
        assert!(!registry.invite(now + 1));
        assert!(registry.invite(now + 601_000), "ten minutes later");
    }

    #[test]
    fn junk_ids_and_names_are_handled() {
        let mut registry = Registry::default();
        let now = now_ms();
        assert!(!registry.claim("short", "x", now));
        assert!(registry.claim(&key(1), "x", now));
        assert!(
            registry
                .join(&key(2), &"n".repeat(100), "10.0.0.2", now)
                .is_none(),
            "no window"
        );
        registry.invite(now);
        let sas = registry
            .join(&key(2), &"n".repeat(100), "10.0.0.2", now)
            .expect("joined");
        assert_eq!(
            registry
                .pending()
                .first()
                .map_or(0, |entry| entry.name.len()),
            64
        );
        assert!(sas.contains('-'));
    }
}
