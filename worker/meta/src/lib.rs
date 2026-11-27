// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub chat: String,
    pub sender: String,
    pub timestamp: i64,
}

#[must_use]
pub fn notice_of(chat: &str, sender: &str, timestamp: i64) -> Notice {
    Notice {
        chat: chat.to_owned(),
        sender: sender.to_owned(),
        timestamp,
    }
}

#[must_use]
pub fn push_payload(notice: &Notice, topic: &str) -> String {
    serde_json::json!({
        "topic": topic,
        "title": "zapfast",
        "message": format!("New message from {}", notice.sender),
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The notice keeps exactly the three metadata fields. No content field exists to add by accident, and the locked shape fails the test the moment one appears.
    #[test]
    fn a_notice_carries_no_plaintext() {
        let notice = notice_of(
            "chat@s.whatsapp.net",
            "sender@s.whatsapp.net",
            1_700_000_000,
        );
        assert_eq!(
            serde_json::to_value(&notice).expect("a notice serializes"),
            serde_json::json!({
                "chat": "chat@s.whatsapp.net",
                "sender": "sender@s.whatsapp.net",
                "timestamp": 1_700_000_000,
            })
        );
    }

    /// The push body says who wrote, never what they wrote.
    #[test]
    fn a_push_body_names_only_the_sender() {
        let notice = notice_of(
            "chat@s.whatsapp.net",
            "sender@s.whatsapp.net",
            1_700_000_000,
        );
        let payload = push_payload(&notice, "a-topic");
        assert!(payload.contains("sender@s.whatsapp.net"));
        assert!(!payload.contains("chat@s.whatsapp.net"));
    }
}
