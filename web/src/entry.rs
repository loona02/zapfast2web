// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    App,
    Backend,
}

/// Decides the role from the environment.
pub fn role() -> Role {
    if web_sys::window().is_none() {
        return Role::Backend;
    }
    // A window: `?runtime=main` forces the backend onto this thread.
    let forced_main = web_sys::window()
        .and_then(|window| window.location().search().ok())
        .map(|query| query.trim_start_matches('?') == "runtime=main")
        .unwrap_or(false);
    if forced_main { Role::Backend } else { Role::App }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_roles_are_distinct() {
        // `role()` reads the live environment; the branches are exercised by the runtime-mode acceptance tests instead of unit tests, because neither a worker nor a location bar exists here.
        assert_ne!(Role::App, Role::Backend);
    }
}
