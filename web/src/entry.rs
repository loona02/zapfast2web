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
    Role::App
}
