// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use wasm_bindgen::JsCast as _;
use zapfast::app::{App, AppOptions};
use zapfast::backend::Waker;
use zapfast::paths::AppDirs;
use zapfast::settings::Settings;

mod bridge;
mod entry;
mod worker_host;

#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub async fn start() -> Result<(), wasm_bindgen::JsValue> {
    zapfast::wasm_support::install_logger();
    zapfast::wasm_support::install_time_providers();
    // Debug aid: surface panics with their message on the console.
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let payload: String = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).into()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string payload".into()
        };
        web_sys::console::error_1(&format!("PANICLOC: {location} PANICMSG: {payload}").into());
    }));
    match entry::role() {
        entry::Role::App => run_app().await,
        entry::Role::Backend => run_backend().await,
    }
}

/// Window role.
async fn run_app() -> Result<(), wasm_bindgen::JsValue> {
    let canvas = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("zapfast-canvas"))
        .and_then(|element| element.dyn_into::<web_sys::HtmlCanvasElement>().ok())
        .ok_or_else(|| "no #zapfast-canvas element on the page".to_owned())?;

    let waker = Waker::default();
    let dirs = AppDirs::discover();
    let settings = Settings::load(&dirs.settings_file());
    let app = App::new(&waker, dirs, settings, AppOptions { tray: false })
        .map_err(|error| format!("ZapFast could not start: {error}"))?;
    let mut shell = Shell {
        app,
        waker: waker.clone(),
    };

    let options = eframe::WebOptions::default();
    eframe::WebRunner::new()
        .start(
            canvas,
            options,
            Box::new(move |cc| {
                shell.app.attach(&cc.egui_ctx);
                crate::bridge::install(&cc.egui_ctx);
                Ok(Box::new(shell))
            }),
        )
        .await
}

/// Worker role.
async fn run_backend() -> Result<(), wasm_bindgen::JsValue> {
    worker_host::run().await
}

/// Page-side shell.
struct Shell {
    app: App,
    waker: Waker,
}

impl eframe::App for Shell {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.waker.wake();
        self.app.frame_ui(ui);
    }
}
