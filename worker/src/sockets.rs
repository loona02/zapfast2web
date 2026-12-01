// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The relay sockets one object keeps open, counted by device.
//!
//! Pure bookkeeping: the object asks the book before it accepts a socket
//! and tells it when a socket's pump ends, so the caps and the revoke are
//! covered by host unit tests while the sockets live on the wasm target.

use std::collections::BTreeMap;

/// Relay sockets one object serves at once.
pub const MAX_SESSIONS: usize = 8;
/// Relay sockets one device holds at once: a browser opens a few, and one
/// device must not spend the whole cap.
pub const MAX_PER_DEVICE: usize = 4;

/// The open relay sockets, each under the device its ticket named.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Book {
    next: u64,
    open: BTreeMap<u64, String>,
}

impl Book {
    /// Whether a socket of `device` fits under both caps.
    #[must_use]
    pub fn admits(&self, device: &str) -> bool {
        self.total() < MAX_SESSIONS && self.of(device).len() < MAX_PER_DEVICE
    }

    /// Opens a socket for `device`: its id.
    pub fn open(&mut self, device: &str) -> u64 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.open.insert(id, device.to_owned());
        id
    }

    /// Ends the socket `id`: `false` when it was already ended.
    pub fn close(&mut self, id: u64) -> bool {
        self.open.remove(&id).is_some()
    }

    /// Ends every socket of `device`: how many closed.
    pub fn unlink(&mut self, device: &str) -> usize {
        let before = self.open.len();
        self.open.retain(|_, known| known != device);
        before - self.open.len()
    }

    /// The ids of the device's open sockets.
    #[must_use]
    pub fn of(&self, device: &str) -> Vec<u64> {
        self.open
            .iter()
            .filter(|(_, known)| known.as_str() == device)
            .map(|(id, _)| *id)
            .collect()
    }

    /// How many sockets are open.
    #[must_use]
    pub fn total(&self) -> usize {
        self.open.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{Book, MAX_PER_DEVICE, MAX_SESSIONS};

    #[test]
    fn a_device_stops_at_its_cap_and_the_rest_is_for_the_others() {
        let mut book = Book::default();
        for _ in 0..MAX_PER_DEVICE {
            assert!(book.admits("ada"));
            book.open("ada");
        }
        assert!(!book.admits("ada"));
        assert!(book.admits("brin"));
    }

    #[test]
    fn the_object_stops_at_its_cap_whatever_the_device() {
        let mut book = Book::default();
        for index in 0..MAX_SESSIONS / MAX_PER_DEVICE {
            for _ in 0..MAX_PER_DEVICE {
                book.open(&format!("device-{index}"));
            }
        }
        assert_eq!(book.total(), MAX_SESSIONS);
        assert!(!book.admits("late"));
        assert!(!book.admits("device-0"));
    }

    #[test]
    fn an_ended_socket_frees_its_place_once() {
        let mut book = Book::default();
        let id = book.open("ada");
        assert_eq!(book.of("ada"), vec![id]);
        assert!(book.close(id));
        assert!(!book.close(id));
        assert!(book.of("ada").is_empty());
        assert_eq!(book.total(), 0);
    }

    #[test]
    fn unlinking_a_device_ends_its_sockets_and_spares_the_others() {
        let mut book = Book::default();
        book.open("ada");
        let kept = book.open("brin");
        book.open("ada");
        assert_eq!(book.unlink("ada"), 2);
        assert!(book.of("ada").is_empty());
        assert_eq!(book.of("brin"), vec![kept]);
        assert_eq!(book.total(), 1);
        assert_eq!(book.unlink("ada"), 0);
    }

    #[test]
    fn an_id_is_never_given_twice() {
        let mut book = Book::default();
        let first = book.open("ada");
        assert!(book.close(first));
        assert_ne!(book.open("ada"), first);
    }
}
