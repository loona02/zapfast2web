// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use worker::{event, Context, Env, Request, Response, Result};

mod allowlist;
mod log;
mod proxy;
// The Durable Object's half implements whatsapp-rust's traits in their wasm
// flavor, which only exists there. Gated, the rest of the worker builds for
// the host too, where its unit tests run.
#[cfg(target_family = "wasm")]
mod companion;
#[cfg(target_family = "wasm")]
mod http;
#[cfg(target_family = "wasm")]
mod push_companion;
#[cfg(target_family = "wasm")]
mod relay;
#[cfg(target_family = "wasm")]
mod runtime;
#[cfg(target_family = "wasm")]
mod transport;

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    router(req, env).await
}

async fn router(req: Request, env: Env) -> Result<Response> {
    match req.path().as_str() {
        "/api/proxy" => proxy::forward(req).await,
        "/api/setup" | "/api/presence-end" | "/ws/relay" | "/ws/presence" => {
            let namespace = env.durable_object("PUSH_COMPANION")?;
            let stub = namespace.id_from_name("single")?.get_stub()?;
            stub.fetch_with_request(req).await
        }
        _ => env.assets("ASSETS")?.fetch_request(req).await,
    }
}
