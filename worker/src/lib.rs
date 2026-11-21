// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use worker::{event, Context, Env, Request, Response, Result};

mod push_companion;

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    router(req, env).await
}

async fn router(req: Request, env: Env) -> Result<Response> {
    match req.path().as_str() {
        "/api/setup" | "/api/presence-end" => {
            Response::from_json(&serde_json::json!({ "error": "not implemented" }))
                .map(|r| r.with_status(501))
        }
        "/ws/presence" => {
            let namespace = env.durable_object("PUSH_COMPANION")?;
            let stub = namespace.id_from_name("single")?.get_stub()?;
            stub.fetch_with_request(req).await
        }
        _ => env.assets("ASSETS")?.fetch_request(req).await,
    }
}
