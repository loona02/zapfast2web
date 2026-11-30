// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use worker::{event, Context, Env, Request, Response, Result};

mod allowlist;
// The gate's pure halves: the token verify, the crypto and the registry run
// on both targets, and the host unit tests cover them.
mod crypto;
mod gate;
mod log;
mod proxy;
mod registry;
// The instance door runs on both targets: its cache, limiter and token
// checks are plain Rust, and the host unit tests cover them.
mod door;
// The Durable Object's half implements whatsapp-rust's traits in their wasm
// flavor, which only exists there. Gated, the rest of the worker builds for
// the host too, where its unit tests run.
#[cfg(target_family = "wasm")]
mod companion;
#[cfg(target_family = "wasm")]
mod gate_guard;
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
    // One door per isolate: the gate cache and the per-IP buckets live only
    // as long as the isolate, which is the stated bound.
    let door = door::Door::new();
    match door.admit(&req, &env).await {
        door::Admission::Proxy(_, _) => proxy::forward(req).await,
        door::Admission::Instance(_, _) | door::Admission::Claim | door::Admission::Join => {
            let namespace = env.durable_object("PUSH_COMPANION")?;
            let stub = namespace.id_from_name("single")?.get_stub()?;
            stub.fetch_with_request(req).await
        }
        door::Admission::Refuse => door::refused(),
        door::Admission::Assets => env.assets("ASSETS")?.fetch_request(req).await,
    }
}
