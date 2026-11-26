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
