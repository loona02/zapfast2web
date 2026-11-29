// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use zapfast::backend;

pub fn install(context: &egui::Context) {
    bridge_impl(context);
}

#[cfg(target_family = "wasm")]
fn bridge_impl(context: &egui::Context) {
    backend::set_context(context.clone());
}

#[cfg(not(target_family = "wasm"))]
fn bridge_impl(_context: &egui::Context) {}
