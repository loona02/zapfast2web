// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Test builds have no start function, so nothing reaches the app it starts.
#![cfg_attr(test, allow(dead_code))]

use wasm_bindgen::JsCast as _;
use zapfast::app::{App, AppOptions};
use zapfast::backend::Waker;
use zapfast::paths::AppDirs;
use zapfast::settings::Settings;

mod bridge;
mod entry;
mod worker_host;

/// Starts the module in the role the page gives it (see `entry::role`).
///
/// # Errors
///
/// When the page has no `#zapfast-canvas` element or when the application cannot start.
#[cfg(not(test))]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub async fn start() -> Result<(), wasm_bindgen::JsValue> {
    zapfast::wasm_support::install_logger();
    zapfast::wasm_support::install_time_providers();
    // Debug aid: surface panics with their message on the console.
    std::panic::set_hook(Box::new(|info| {
        let location = info.location().map_or_else(
            || "unknown".into(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );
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
        entry::Role::Backend => run_backend(),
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
        canvas: canvas.clone(),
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
fn run_backend() -> Result<(), wasm_bindgen::JsValue> {
    worker_host::run()
}

/// Page-side shell.
struct Shell {
    app: App,
    waker: Waker,
    canvas: web_sys::HtmlCanvasElement,
}

impl eframe::App for Shell {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.app.flush_media(ctx);
        self.app.refetch_media(ctx);
        self.app.background_frame(ctx);
        self.app.window_logic(ctx);
    }

    fn raw_input_hook(&mut self, ctx: &egui::Context, input: &mut egui::RawInput) {
        let Some(density) = backing_density(&self.canvas) else {
            return;
        };
        let rect = self.canvas.get_bounding_client_rect();
        let zoom = f64::from(ctx.zoom_factor());
        input.screen_rect = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(narrow(rect.width() / zoom), narrow(rect.height() / zoom)),
        ));
        input
            .viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .native_pixels_per_point = Some(density);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.waker.wake();
        self.app.frame_ui(ui);
    }
}

/// Device pixels per CSS pixel in the backing store of the canvas.
fn backing_density(canvas: &web_sys::HtmlCanvasElement) -> Option<f32> {
    let rect = canvas.get_bounding_client_rect();
    let width = rect.width();
    let height = rect.height();
    if !(width > 0.0 && height > 0.0) {
        return None;
    }
    let horizontal = f64::from(canvas.width()) / width;
    let vertical = f64::from(canvas.height()) / height;
    let slack = 1.5 / width + 1.5 / height;
    if (horizontal - vertical).abs() > slack {
        return None;
    }
    Some(narrow(horizontal.max(vertical)))
}

/// Converts a canvas size or ratio to `f32`
#[expect(
    clippy::cast_possible_truncation,
    reason = "canvas sizes always fit the mantissa of f32"
)]
fn narrow(value: f64) -> f32 {
    value as f32
}
