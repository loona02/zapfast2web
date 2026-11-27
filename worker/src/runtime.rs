// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use whatsapp_rust::wacore::runtime::{AbortHandle, Runtime};

#[derive(Clone, Copy, Debug, Default)]
pub struct ObjectRuntime;

#[async_trait(?Send)]
impl Runtime for ObjectRuntime {
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + 'static>>) -> AbortHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let task = Abortable {
            future,
            stop: Arc::clone(&stop),
        };
        wasm_bindgen_futures::spawn_local(task);
        AbortHandle::new(move || stop.store(true, Ordering::Relaxed))
    }

    fn sleep(&self, duration: std::time::Duration) -> Pin<Box<dyn Future<Output = ()>>> {
        let ms = u32::try_from(duration.as_millis()).unwrap_or(u32::MAX);
        Box::pin(async move {
            gloo_timers::future::TimeoutFuture::new(ms).await;
        })
    }

    fn spawn_blocking(&self, f: Box<dyn FnOnce() + 'static>) -> Pin<Box<dyn Future<Output = ()>>> {
        // No thread to block; the object's runtime runs work inline.
        Box::pin(async move { f() })
    }

    fn yield_now(&self) -> Option<Pin<Box<dyn Future<Output = ()>>>> {
        Some(Box::pin(async move {
            let _ = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(
                &wasm_bindgen::JsValue::UNDEFINED,
            ))
            .await;
        }))
    }

    fn yield_frequency(&self) -> u32 {
        1
    }
}

struct Abortable {
    future: Pin<Box<dyn Future<Output = ()> + 'static>>,
    stop: Arc<AtomicBool>,
}

impl Future for Abortable {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if self.stop.load(Ordering::Relaxed) {
            return std::task::Poll::Ready(());
        }
        self.future.as_mut().poll(context)
    }
}
