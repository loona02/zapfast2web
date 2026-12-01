// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Client's HTTP logic

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use worker::js_sys::Uint8Array;
use worker::{Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Response, Result};

use crate::log::{self, Level, Once};

// Bounds what a public URL can be made to move through this worker.
const BODY_CAP: usize = 25 * 1024 * 1024;

/// The largest envelope the proxy reads whole: 35 MiB, the plan's audit
/// finding 5 cap. A longer one is refused unread.
const ENVELOPE_CAP: usize = 35 * 1024 * 1024;

// One line per refusal reason per isolate: a flood must not spend the day's
// log allowance on a single reason.
static REFUSED_TARGET: Once = Once::new();
static REFUSED_METHOD: Once = Once::new();
static REFUSED_ENVELOPE: Once = Once::new();
static REFUSED_BODY: Once = Once::new();
static REFUSED_REQUEST_CAP: Once = Once::new();
static REFUSED_LENGTH: Once = Once::new();
static REFUSED_ANSWER_CAP: Once = Once::new();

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
    body: Option<String>,
}

/// Forwards one HTTP request through the worker's egress.
///
/// # Errors
///
/// 4xx on a refused destination, method, or cap; 502 when the upstream exchange fails.
pub async fn forward(mut request: Request) -> Result<Response> {
    let started = worker::js_sys::Date::now();
    // The door already refused an unauthenticated call before this point;
    // the length is read off the header so an oversized envelope never
    // spends the bandwidth of a read.
    if let Ok(Some(length)) = request.headers().get("Content-Length") {
        if envelope_over(&length) {
            REFUSED_LENGTH.log(
                Level::Warn,
                "proxy",
                "Refused a request, its envelope is over the length cap",
            );
            return error_json(413, "the request envelope is over the proxy's cap");
        }
    }
    let envelope = request.bytes().await?;
    let decoded: ProxyRequest = match serde_json::from_slice(&envelope) {
        Ok(decoded) => decoded,
        Err(error) => {
            REFUSED_ENVELOPE.log(
                Level::Warn,
                "proxy",
                "Refused a request, its envelope is not valid JSON",
            );
            return error_json(
                400,
                &format!("the proxy could not read the request: {error}"),
            );
        }
    };
    // Lines name the host only: the path and the query carry tokens.
    let host = log::host_of(&decoded.url);
    let Some(target) = crate::allowlist::whatsapp_target(&decoded.url)
        .or_else(|| crate::allowlist::version_probe_target(&decoded.url, &decoded.method))
    else {
        REFUSED_TARGET.log(
            Level::Warn,
            "proxy",
            &format!("Refused {host}, not an allowed endpoint"),
        );
        return error_json(
            403,
            "the proxy only opens WhatsApp endpoints and the version probe",
        );
    };
    let (method, verb) = match decoded.method.as_str() {
        "GET" => (Method::Get, "GET"),
        "POST" => (Method::Post, "POST"),
        _ => {
            REFUSED_METHOD.log(
                Level::Warn,
                "proxy",
                &format!("Refused {host}, only GET and POST are forwarded"),
            );
            return error_json(405, "the proxy speaks GET and POST");
        }
    };
    let body = decode_body(&decoded, &host)?;
    let answer = send(target, &host, verb, method, &decoded.headers, body, started).await?;
    Response::from_json(&answer)
}

/// Decodes the client's envelope into the upstream request's body, if any.
/// Refusals are logged and answered from [`forward`], one line per reason.
fn decode_body(decoded: &ProxyRequest, host: &str) -> Result<Option<Vec<u8>>> {
    let Some(encoded) = &decoded.body else {
        return Ok(None);
    };
    let bytes = match STANDARD.decode(encoded.as_bytes()) {
        Ok(bytes) => bytes,
        Err(error) => {
            REFUSED_BODY.log(
                Level::Warn,
                "proxy",
                "Refused a request, its body is not valid base64",
            );
            return error_json(
                400,
                &format!("the proxy could not decode the body: {error}"),
            )
            .map(|_| None);
        }
    };
    if bytes.len() > BODY_CAP {
        REFUSED_REQUEST_CAP.log(
            Level::Warn,
            "proxy",
            &format!("Refused {host}, the body is over the cap"),
        );
        return error_json(413, "the request body is over the proxy's cap").map(|_| None);
    }
    Ok(Some(bytes))
}

/// Sends the upstream request and reads the answer back into the envelope.
///
/// # Errors
///
/// 4xx on a refused cap; 502 when the upstream exchange fails.
async fn send(
    target: worker::Url,
    host: &str,
    verb: &str,
    method: Method,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    started: f64,
) -> Result<ProxyResponse> {
    let upstream_headers = Headers::new();
    for (name, value) in headers {
        upstream_headers.append(name, value)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method);
    init.with_redirect(RequestRedirect::Manual);
    init.with_headers(upstream_headers);
    if let Some(bytes) = &body {
        init.with_body(Some(Uint8Array::from(bytes.as_slice()).into()));
    }
    let upstream = Request::new_with_init(target.as_str(), &init)?;
    let mut response = match Fetch::Request(upstream).send().await {
        Ok(response) => response,
        Err(error) => {
            log::warn(
                "proxy",
                &format!("{verb} {host} no answer in {:.0} ms", since(started)),
            );
            return error_json(502, &format!("the proxy could not reach WhatsApp: {error}")).map(
                |response| ProxyResponse {
                    status: response.status_code(),
                    body: None,
                },
            );
        }
    };
    let status = response.status_code();
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            log::warn(
                "proxy",
                &format!("{verb} {host} answer cut off in {:.0} ms", since(started)),
            );
            return Err(error);
        }
    };
    log::info(
        "proxy",
        &format!("{verb} {host} {status} in {:.0} ms", since(started)),
    );
    if bytes.len() > BODY_CAP {
        REFUSED_ANSWER_CAP.log(
            Level::Warn,
            "proxy",
            &format!("Refused {host}, the answer is over the cap"),
        );
        return error_json(502, "the response body is over the proxy's cap").map(|_| {
            ProxyResponse {
                status: 502,
                body: None,
            }
        });
    }
    Ok(ProxyResponse {
        status,
        body: Some(STANDARD.encode(bytes)),
    })
}

/// Whether a `Content-Length` header value names an envelope the proxy
/// refuses to read: unparsable or over the cap.
fn envelope_over(length: &str) -> bool {
    length
        .parse::<usize>()
        .is_ok_and(|length| length > ENVELOPE_CAP)
}

/// Milliseconds since `started`, a reading of the runtime's clock.
fn since(started: f64) -> f64 {
    (worker::js_sys::Date::now() - started).max(0.0)
}

pub fn error_json(status: u16, message: &str) -> Result<Response> {
    Response::from_json(&serde_json::json!({ "error": message }))
        .map(|response| response.with_status(status))
}

#[cfg(test)]
mod tests {
    use super::envelope_over;

    #[test]
    fn a_length_over_the_cap_is_refused_unread() {
        assert!(envelope_over("36700161"));
        assert!(!envelope_over("36700160"));
        assert!(!envelope_over("1024"));
        assert!(!envelope_over("not a number"));
    }
}
