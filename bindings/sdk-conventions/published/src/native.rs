//! **B's byte source** — the page's `FetchBinSource` rule for rule, over `reqwest`.
//!
//! Same cache policy (`Freshness::Mutable` is `no-store`), same refusals (404/410 is not found, any
//! other non-success a fault), the same size admission ([`admit_declared`] on the header,
//! [`admit_body`] as the body grows, so an undeclared body cannot grow without bound), and the same
//! SPA-fallback check ([`is_page_fallback`]). A body cut off mid-stream is `Unheard`, never decoded.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::http::{admit_body, admit_declared, is_page_fallback, BinSource, Freshness, PollError};

/// How long one request may take, end to end. The page has no deadline of its own (the browser's
/// applies); a native peer must not let one silent origin hold a pass for ever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A [`BinSource`] over HTTP(S) for a native host.
#[derive(Clone)]
pub struct HttpBinSource {
    client: reqwest::Client,
}

impl HttpBinSource {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self { client })
    }
}

impl BinSource for HttpBinSource {
    fn get(
        &self,
        url: String,
        freshness: Freshness,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, PollError>>>> {
        let client = self.client.clone();
        Box::pin(async move {
            let mut request = client.get(&url);
            if freshness == Freshness::Mutable {
                request = request.header("cache-control", "no-store");
            }
            let mut resp = request
                .send()
                .await
                .map_err(|e| PollError::Unheard(format!("fetch failed: {e}")))?;
            let status = resp.status().as_u16();
            if !resp.status().is_success() {
                return Err(if status == 404 || status == 410 {
                    PollError::NotFound(status)
                } else {
                    PollError::Faulted(status)
                });
            }
            let header = |name: &str| {
                resp.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let content_type = header("content-type");
            admit_declared(&url, header("content-length").as_deref())?;
            let mut bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| PollError::Unheard(format!("the body was cut off: {e}")))?
            {
                bytes.extend_from_slice(&chunk);
                admit_body(&url, bytes.len() as u64)?;
            }
            if is_page_fallback(&url, content_type.as_deref(), &bytes) {
                return Err(PollError::NotFound(404));
            }
            tracing::debug!(url, "published-host: fetch ok");
            Ok(bytes)
        })
    }
}
