// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Worker logs: one line per event, in the form `LEVEL [section] message`.

use std::sync::atomic::{AtomicBool, Ordering};

/// Severity, spelled out at the start of the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
}

/// Writes `INFO [section] message`.
pub fn info(section: &str, message: &str) {
    log(Level::Info, section, message);
}

/// Writes `WARN [section] message`.
pub fn warn(section: &str, message: &str) {
    log(Level::Warn, section, message);
}

fn log(level: Level, section: &str, message: &str) {
    emit(level, &line(level, section, message));
}

/// The line Workers Logs receives.
fn line(level: Level, section: &str, message: &str) -> String {
    let severity = match level {
        Level::Info => "INFO",
        Level::Warn => "WARN",
    };
    format!("{severity} [{section}] {message}")
}

#[cfg(target_family = "wasm")]
fn emit(level: Level, line: &str) {
    match level {
        Level::Info => worker::console_log!("{line}"),
        Level::Warn => worker::console_warn!("{line}"),
    }
}

// The host has no console: the unit tests check the lines, not their output.
#[cfg(not(target_family = "wasm"))]
const fn emit(_level: Level, _line: &str) {}

/// Workers Logs has a daily allowance on the Free plan, and a flood must not
/// spend it on one repeated reason and silence everything else.
#[derive(Default)]
pub struct Once {
    said: AtomicBool,
}

impl Once {
    pub const fn new() -> Self {
        Self {
            said: AtomicBool::new(false),
        }
    }

    /// Writes the line the first time in this isolate; later calls say nothing.
    pub fn log(&self, level: Level, section: &str, message: &str) {
        if self.claim() {
            log(level, section, message);
        }
    }

    fn claim(&self) -> bool {
        !self.said.swap(true, Ordering::Relaxed)
    }
}

/// The host of a URL a line may name. Never its path or query: both carry
/// tokens.
#[must_use]
pub fn host_of(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "an unknown host".into())
}

#[cfg(test)]
mod tests {
    use super::{host_of, line, Level, Once};

    #[test]
    fn a_line_names_its_severity_and_section() {
        let dropped = line(Level::Warn, "relay", "could not dial web.whatsapp.com");
        assert_eq!(dropped, "WARN [relay] could not dial web.whatsapp.com");
        let forwarded = line(Level::Info, "proxy", "GET web.whatsapp.com 200 in 812 ms");
        assert_eq!(forwarded, "INFO [proxy] GET web.whatsapp.com 200 in 812 ms");
    }

    #[test]
    fn an_isolate_says_a_reason_once() {
        let refused = Once::new();
        assert!(refused.claim(), "the first refusal is logged");
        assert!(!refused.claim(), "the next ones are not");
    }

    #[test]
    fn a_line_names_the_host_and_nothing_else_of_a_url() {
        let socket = "wss://web.whatsapp.com/ws/chat?ed=ABC%3D&token=secret";
        assert_eq!(host_of(socket), "web.whatsapp.com");
        let script = "https://connect.facebook.net/en_US/sdk.js#xdm_e=secret";
        assert_eq!(host_of(script), "connect.facebook.net");
        assert_eq!(host_of("not a url"), "an unknown host");
    }
}
