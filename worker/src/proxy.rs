// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Client's HTTP logic

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use worker::js_sys::Uint8Array;
use worker::{Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Response, Result};

const BODY_CAP: usize = 25 * 1024 * 1024;

#[derive(Deserialize)]
struct ProxyRequest {
    url: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

#[derive(Serialize)]
struct ProxyResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

/// Forwards one client HTTP request through the worker's own egress.
///
/// # Errors
///
/// A destination the allowlist refuses, a method the proxy doesn't talk, or an over-cap body answers with a 4xx response, and an upstream exchange that fails answers with 502
pub async fn forward(mut request: Request) -> Result<Response> {
    let envelope = request.bytes().await?;
    let decoded: ProxyRequest = match serde_json::from_slice(&envelope) {
        Ok(decoded) => decoded,
        Err(error) => {
            return error_json(400, &format!("the proxy could not read the request: {error}"))
        }
    };
    let Some(target) = crate::allowlist::whatsapp_target(&decoded.url) else {
        return error_json(403, "the proxy only opens WhatsApp endpoints");
    };
    let method = match decoded.method.as_str() {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => return error_json(405, "the proxy speaks GET and POST"),
    };
    let body = match decoded.body {
        None => None,
        Some(body) => {
            let bytes = match STANDARD.decode(body.as_bytes()) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return error_json(400, &format!("the proxy could not decode the body: {error}"))
                }
            };
            if bytes.len() > BODY_CAP {
                return error_json(413, "the request body is over the proxy's cap");
            }
            Some(bytes)
        }
    };

    let headers = Headers::new();
    for (name, value) in &decoded.headers {
        headers.append(name, value)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method);
    init.with_redirect(RequestRedirect::Manual);
    init.with_headers(headers);
    if let Some(bytes) = &body {
        init.with_body(Some(Uint8Array::from(bytes.as_slice()).into()));
    }
    let upstream = Request::new_with_init(target.as_str(), &init)?;
    let mut response = match Fetch::Request(upstream).send().await {
        Ok(response) => response,
        Err(error) => {
            return error_json(502, &format!("the proxy could not reach WhatsApp: {error}"))
        }
    };

    let mut headers = Vec::new();
    for name in response.headers().keys() {
        let joined = response
            .headers()
            .get_all(&name)
            .unwrap_or_default()
            .join(", ");
        headers.push((name, joined));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > BODY_CAP {
        return error_json(502, "the response body is over the proxy's cap");
    }
    let answer = ProxyResponse {
        status: response.status_code(),
        headers,
        body: Some(STANDARD.encode(bytes)),
    };
    Response::from_json(&answer)
}

fn error_json(status: u16, message: &str) -> Result<Response> {
    Response::from_json(&serde_json::json!({ "error": message }))
        .map(|response| response.with_status(status))
}
