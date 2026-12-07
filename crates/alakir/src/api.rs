use std::collections::BTreeMap;
use std::io;

use alakir_core::types::{NodeId, NodeRole, Resources};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use alakir_api::*;

use crate::http::http_request_with_auth;
use crate::tls::NodeCert;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequest {
    pub token: String,
    pub role: NodeRole,
    pub peer_addr: String,
    pub wg_pubkey: String,
    pub capacity: Resources,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponse {
    pub node_id: NodeId,
    pub ca_pem: String,
    pub ca_key: Option<String>,
    pub join_token: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    pub secrets_key_b64: String,
    pub node_cert: NodeCert,
    pub voters: Vec<NodeId>,
    pub learners: Vec<NodeId>,
    pub peer_addrs: BTreeMap<NodeId, String>,
}

/// Typed HTTP/JSON client for the Alakir node control API.
#[derive(Debug, Clone)]
pub struct ApiClient {
    addr: String,
    token: Option<String>,
}

impl ApiClient {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            token: None,
        }
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    pub async fn get_raw(&self, path: &str) -> io::Result<Vec<u8>> {
        self.call("GET", path, None).await
    }

    pub async fn get<R: DeserializeOwned>(&self, path: &str) -> io::Result<R> {
        let bytes = self.call("GET", path, None).await?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    pub async fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> io::Result<R> {
        let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
        let bytes = self.call("POST", path, Some(&payload)).await?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    pub async fn post_json<B: Serialize>(&self, path: &str, body: &B) -> io::Result<()> {
        let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
        let _ = self.call("POST", path, Some(&payload)).await?;
        Ok(())
    }

    pub async fn post_empty(&self, path: &str) -> io::Result<()> {
        let _ = self.call("POST", path, None).await?;
        Ok(())
    }

    pub async fn put<B: Serialize>(&self, path: &str, body: &B) -> io::Result<()> {
        let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
        let _ = self.call("PUT", path, Some(&payload)).await?;
        Ok(())
    }

    pub async fn put_res<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> io::Result<R> {
        let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
        let bytes = self.call("PUT", path, Some(&payload)).await?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    pub async fn patch<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> io::Result<R> {
        let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
        let bytes = self.call("PATCH", path, Some(&payload)).await?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    pub async fn delete(&self, path: &str) -> io::Result<()> {
        let _ = self.call("DELETE", path, None).await?;
        Ok(())
    }

    pub async fn post_raw_bytes(&self, path: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        self.call("POST", path, Some(body)).await
    }

    pub async fn get_raw_bytes(&self, path: &str) -> io::Result<Vec<u8>> {
        self.call("GET", path, None).await
    }

    pub async fn head(&self, path: &str) -> io::Result<bool> {
        let resp =
            http_request_with_auth(&self.addr, "HEAD", path, None, self.token.as_deref()).await?;
        if (200..300).contains(&resp.status) {
            Ok(true)
        } else if resp.status == 404 {
            Ok(false)
        } else {
            Err(io::Error::other(format!(
                "HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )))
        }
    }

    async fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> io::Result<Vec<u8>> {
        let resp =
            http_request_with_auth(&self.addr, method, path, body, self.token.as_deref()).await?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(io::Error::other(format!(
                "HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )))
        }
    }
}
