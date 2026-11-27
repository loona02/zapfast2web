// SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use async_trait::async_trait;
use wasm_bindgen::JsCast as _;
use whatsapp_rust::wacore::net::{HttpClient, HttpRequest, HttpResponse};

pub struct ObjectHttpClient;

#[async_trait(?Send)]
impl HttpClient for ObjectHttpClient {
    async fn execute(&self, request: HttpRequest) -> anyhow::Result<HttpResponse> {
        let init = web_sys::RequestInit::new();
        init.set_method(&request.method);
        init.set_redirect(web_sys::RequestRedirect::Manual);
        let headers = web_sys::Headers::new()
            .map_err(|error| anyhow::anyhow!("could not build the headers: {error:?}"))?;
        for (name, value) in &request.headers {
            headers
                .append(name, value)
                .map_err(|error| anyhow::anyhow!("could not set a header: {error:?}"))?;
        }
        init.set_headers(headers.as_ref());
        if let Some(body) = &request.body {
            init.set_body(&js_sys::Uint8Array::from(body.as_ref()));
        }
        let fetch_request = web_sys::Request::new_with_str_and_init(&request.url, &init)
            .map_err(|error| anyhow::anyhow!("could not build the request: {error:?}"))?;
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let answer = wasm_bindgen_futures::JsFuture::from(scope.fetch_with_request(&fetch_request))
            .await
            .map_err(|error| anyhow::anyhow!("the request failed: {error:?}"))?;
        let response: web_sys::Response = answer.unchecked_into();
        let status = response.status();
        let body = match response.array_buffer() {
            Ok(buffer) => match wasm_bindgen_futures::JsFuture::from(buffer).await {
                Ok(buffer) => js_sys::Uint8Array::new(&buffer).to_vec(),
                Err(_) => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        Ok(HttpResponse::new(status, body))
    }
}
