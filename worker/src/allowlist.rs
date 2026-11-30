// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Allowlist of destinations the worker opens on client's behalf.

use worker::Url;

pub fn whatsapp_target(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "https" | "wss") {
        return None;
    }
    let host = url.host_str()?;
    let allowed = host == "web.whatsapp.com"
        || host.ends_with(".whatsapp.com")
        || host == "whatsapp.net"
        || host.ends_with(".whatsapp.net");
    allowed.then_some(url)
}

/// The script the client reads the live `WhatsApp` Web version from. Refused,
/// the client falls back to the version it was built with, which goes stale
/// as `WhatsApp` Web moves on. Plain GET only, and this one host: nothing else
/// of Meta's is needed.
pub fn version_probe_target(raw: &str, method: &str) -> Option<Url> {
    probe_target(raw, method).and_then(|parsed| Url::parse(parsed.as_str()).ok())
}

/// The rule behind [`version_probe_target`], on the Rust URL parser so the
/// unit tests run on the host, where the runtime's parser does not exist.
fn probe_target(raw: &str, method: &str) -> Option<url::Url> {
    if method != "GET" {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    let allowed = parsed.scheme() == "https" && parsed.host_str() == Some("connect.facebook.net");
    allowed.then_some(parsed)
}

#[cfg(test)]
mod tests {
    use super::probe_target;

    // The library's own source for the live WhatsApp Web version.
    const PROBE: &str = "https://connect.facebook.net/en_US/sdk.js";

    #[test]
    fn the_version_probe_passes_as_a_get() {
        let target = probe_target(PROBE, "GET");
        assert_eq!(target.as_ref().map(url::Url::as_str), Some(PROBE));
    }

    #[test]
    fn the_version_probe_refuses_anything_else() {
        let cases = [
            ("POST", PROBE, "POST"),
            ("lowercase method", PROBE, "get"),
            (
                "plain http",
                "http://connect.facebook.net/en_US/sdk.js",
                "GET",
            ),
            (
                "websocket scheme",
                "wss://connect.facebook.net/en_US/sdk.js",
                "GET",
            ),
            ("sibling host", "https://evil.facebook.net/", "GET"),
            (
                "suffix attack",
                "https://connect.facebook.net.evil.example/",
                "GET",
            ),
            (
                "userinfo trick",
                "https://connect.facebook.net@evil.example/",
                "GET",
            ),
            ("relative", "/en_US/sdk.js", "GET"),
            ("WhatsApp host", "https://web.whatsapp.com/health", "GET"),
        ];
        for (label, raw, method) in cases {
            assert!(probe_target(raw, method).is_none(), "{label}: {raw}");
        }
    }
}
