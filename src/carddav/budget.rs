//! Cumulative byte and request budget for multi-addressbook CardDAV operations.

use crate::error::{FolioError, Result};
use crate::model::HttpEndpoint;
use crate::webdav::{DavResponse, DavXmlOutcome, MAX_DAV_RESPONSE_BYTES, send_dav_xml_bounded};

/// Cumulative WebDAV XML byte ceiling across all addressbooks in one CardDAV call (16 MiB).
pub(crate) const MAX_CARDDAV_SESSION_BYTES: usize = MAX_DAV_RESPONSE_BYTES;
/// Cumulative HTTP request ceiling across discovery, queries, listings, and multiget batches.
pub(crate) const MAX_CARDDAV_SESSION_REQUESTS: usize = 64;

/// Tracks cumulative response bytes and HTTP requests across a single CardDAV operation.
pub(crate) struct CardDavBudget {
    max_bytes: usize,
    remaining_bytes: usize,
    max_requests: usize,
    remaining_requests: usize,
}

impl CardDavBudget {
    /// Creates a budget with the default session-wide byte and request limits.
    pub(crate) fn default_session() -> Self {
        Self::new(MAX_CARDDAV_SESSION_BYTES, MAX_CARDDAV_SESSION_REQUESTS)
    }

    /// Creates a budget with explicit byte and request caps.
    pub(crate) fn new(max_bytes: usize, max_requests: usize) -> Self {
        Self {
            max_bytes,
            remaining_bytes: max_bytes,
            max_requests,
            remaining_requests: max_requests,
        }
    }

    /// Sends a bounded WebDAV XML request, decrementing both request and byte budgets.
    pub(crate) async fn send_dav_xml(
        &mut self,
        client: &reqwest::Client,
        endpoint: &HttpEndpoint,
        url: &str,
        method_name: &str,
        depth: &str,
        xml_body: &str,
    ) -> Result<DavXmlOutcome> {
        if self.remaining_requests == 0 {
            return Err(FolioError::Protocol(format!(
                "CardDAV request limit ({}) exceeded",
                self.max_requests
            )));
        }
        if self.remaining_bytes == 0 {
            return Err(FolioError::Protocol(format!(
                "CardDAV response exceeded {} byte limit",
                self.max_bytes
            )));
        }
        self.remaining_requests -= 1;
        let outcome = send_dav_xml_bounded(
            client,
            endpoint,
            url,
            method_name,
            depth,
            xml_body,
            self.remaining_bytes,
        )
        .await?;
        if let DavXmlOutcome::Ok { raw_bytes, .. } = &outcome {
            self.remaining_bytes = self.remaining_bytes.saturating_sub(*raw_bytes);
        }
        Ok(outcome)
    }

    /// Sends a bounded WebDAV XML request and propagates any non-2xx/207 status as an error.
    pub(crate) async fn send_dav_xml_ok(
        &mut self,
        client: &reqwest::Client,
        endpoint: &HttpEndpoint,
        url: &str,
        method_name: &str,
        depth: &str,
        xml_body: &str,
    ) -> Result<Vec<DavResponse>> {
        match self
            .send_dav_xml(client, endpoint, url, method_name, depth, xml_body)
            .await?
        {
            DavXmlOutcome::Ok { responses, .. } => Ok(responses),
            DavXmlOutcome::HttpError { error, .. } => Err(error),
        }
    }
}
