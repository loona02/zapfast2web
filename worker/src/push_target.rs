// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The push target the companion dials: what the settings may save, read
//! off the setup body. Pure, so the host unit tests cover it.

/// The most a setup body may hold: a URL of its cap and a topic of theirs
/// leave room to spare under this.
pub const SETUP_BODY_CAP: usize = 4 * 1024;
/// The most a push URL holds, in characters.
pub const URL_LIMIT: usize = 2_048;
/// The most a topic holds. ntfy takes letters, digits, dashes and
/// underscores in a topic, and no more than 64 of them.
pub const TOPIC_LIMIT: usize = 64;

/// Where a push goes
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push {
    pub url: String,
    pub topic: String,
}

/// The shape of the setup body.
#[derive(serde::Deserialize)]
struct Setup {
    url: String,
    topic: String,
}

/// What a body that is not a setup body is told.
const NOT_SETUP: &str = "The setup body is not a JSON object with a url and a topic";

impl Push {
    /// Reads a push target out of the setup body: an `https` URL of at
    /// most 2,048 characters that parses, and a topic as ntfy names one.
    /// The target can carry an access token, so no refusal repeats it.
    pub fn read(body: &str) -> Result<Self, &'static str> {
        // A struct would also read off a JSON array, field by position;
        // only an object is a setup body.
        let value: serde_json::Value = serde_json::from_str(body).map_err(|_| NOT_SETUP)?;
        if !value.is_object() {
            return Err(NOT_SETUP);
        }
        let Setup { url, topic } = serde_json::from_value(value).map_err(|_| NOT_SETUP)?;
        if !url.starts_with("https://") {
            return Err("The push URL must start with https://");
        }
        if url.chars().count() > URL_LIMIT {
            return Err("The push URL is over 2,048 characters");
        }
        if url::Url::parse(&url).is_err() {
            return Err("The push URL is not a URL");
        }
        let topic_long_enough = !topic.is_empty() && topic.len() <= TOPIC_LIMIT;
        if !topic_long_enough {
            return Err("The topic must hold 1 to 64 characters");
        }
        let plain = topic
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if !plain {
            return Err("The topic may hold letters, digits, dashes and underscores only");
        }
        Ok(Self { url, topic })
    }
}

/// Whether a `Content-Length` is over the setup body's cap.
#[must_use]
pub fn setup_body_over(length: &str) -> bool {
    length
        .parse::<usize>()
        .is_ok_and(|length| length > SETUP_BODY_CAP)
}

#[cfg(test)]
mod tests {
    use super::{setup_body_over, Push, SETUP_BODY_CAP, TOPIC_LIMIT, URL_LIMIT};

    fn read(url: &str, topic: &str) -> Result<Push, &'static str> {
        let body = serde_json::json!({ "url": url, "topic": topic });
        Push::read(&body.to_string())
    }

    #[test]
    fn a_target_as_ntfy_takes_one_is_read() {
        let push = read("https://ntfy.sh/my_topic-2", "my_topic-2").expect("a plain target");
        assert_eq!(push.url, "https://ntfy.sh/my_topic-2");
        assert_eq!(push.topic, "my_topic-2");
        // A token may ride in the URL: it is kept whole, as typed.
        let push = read("https://ntfy.sh/t?auth=tk_0123456789", "t").expect("a token in the query");
        assert_eq!(push.url, "https://ntfy.sh/t?auth=tk_0123456789");
        let longest_url = format!("https://ntfy.sh/{}", "a".repeat(URL_LIMIT - 16));
        assert_eq!(longest_url.chars().count(), URL_LIMIT);
        assert!(
            read(&longest_url, "t").is_ok(),
            "2,048 characters still pass"
        );
        let longest_topic = "t".repeat(TOPIC_LIMIT);
        assert!(
            read("https://ntfy.sh/t", &longest_topic).is_ok(),
            "64 characters still pass"
        );
    }

    #[test]
    fn a_malformed_body_is_refused() {
        let cases = [
            "",
            "not json",
            r#"{"url": "https://ntfy.sh/t"}"#,
            r#"{"topic": "t"}"#,
            r#"{"url": 7, "topic": "t"}"#,
            r#"["https://ntfy.sh/t", "t"]"#,
        ];
        for body in cases {
            assert_eq!(
                Push::read(body),
                Err("The setup body is not a JSON object with a url and a topic"),
                "body: {body}"
            );
        }
    }

    #[test]
    fn an_impossible_target_is_refused_by_name() {
        assert_eq!(
            read("http://ntfy.sh/t", "t"),
            Err("The push URL must start with https://")
        );
        assert_eq!(read("", "t"), Err("The push URL must start with https://"));
        assert_eq!(
            read("ntfy.sh/t", "t"),
            Err("The push URL must start with https://")
        );
        assert_eq!(read("https://", "t"), Err("The push URL is not a URL"));
        assert_eq!(read("https://a b/t", "t"), Err("The push URL is not a URL"));
        let over = format!("https://ntfy.sh/{}", "a".repeat(URL_LIMIT));
        assert_eq!(
            read(&over, "t"),
            Err("The push URL is over 2,048 characters")
        );
        assert_eq!(
            read("https://ntfy.sh/t", ""),
            Err("The topic must hold 1 to 64 characters")
        );
        assert_eq!(
            read("https://ntfy.sh/t", &"t".repeat(TOPIC_LIMIT + 1)),
            Err("The topic must hold 1 to 64 characters")
        );
        assert_eq!(
            read("https://ntfy.sh/t", "my topic"),
            Err("The topic may hold letters, digits, dashes and underscores only")
        );
        assert_eq!(
            read("https://ntfy.sh/t", "t/é"),
            Err("The topic may hold letters, digits, dashes and underscores only")
        );
    }

    #[test]
    fn a_length_over_the_cap_is_refused_unread() {
        assert!(!setup_body_over("0"));
        assert!(!setup_body_over(&SETUP_BODY_CAP.to_string()));
        assert!(setup_body_over(&(SETUP_BODY_CAP + 1).to_string()));
        assert!(setup_body_over("36700161"));
        assert!(!setup_body_over("not a number"));
    }
}
