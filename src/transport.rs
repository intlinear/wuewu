use std::{
    env,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode,
        header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::{
    RoleServer,
    model::{ClientJsonRpcMessage, ProtocolVersion, ServerJsonRpcMessage, ServerResult},
    serve_server,
    transport::{
        IntoTransport, Transport, stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService,
            session::local::LocalSessionManager,
        },
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::{db::ReadonlyDbConfig, mcp_server::DirectoryAeoMcpServer, tools::ToolContext};

#[derive(Clone, Debug)]
pub struct HttpGatewayOptions {
    pub host: String,
    pub port: u16,
    pub db: ReadonlyDbConfig,
    pub extra_allowed_hosts: Vec<String>,
    pub bearer_token: Option<String>,
    pub allow_unauthenticated: bool,
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl HttpGatewayOptions {
    pub fn from_env_and_args(
        host: String,
        port: u16,
        db: ReadonlyDbConfig,
        extra_allowed_hosts: Vec<String>,
    ) -> Self {
        let bearer_token = env::var("WUEWU_MCP_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            host,
            port,
            db,
            extra_allowed_hosts,
            bearer_token,
            allow_unauthenticated: false,
        }
    }

    pub fn with_allow_unauthenticated(mut self, allow: bool) -> Self {
        self.allow_unauthenticated = allow;
        self
    }

    pub fn validate_auth_policy(&self) -> Result<(), String> {
        if self.bearer_token.is_some() {
            return Ok(());
        }
        if !self.allow_unauthenticated {
            return Err(
                "Refusing to start HTTP MCP gateway without WUEWU_MCP_API_KEY (pass --allow-unauthenticated only when bound to loopback)".to_string(),
            );
        }
        if !is_loopback_host(&self.host) {
            return Err(format!(
                "Refusing --allow-unauthenticated on non-loopback host {:?}; bind to 127.0.0.1, ::1, or localhost",
                self.host
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct AuthGateState {
    expected_bearer: Option<Arc<String>>,
    allow_unauthenticated: bool,
}

/// Constant-time, length-independent comparison over SHA-256 digests
/// (matches wuewu/src/lib/auth.ts constantTimeMatch).
fn constant_time_eq_sha256(a: &[u8], b: &[u8]) -> bool {
    let digest_a = Sha256::digest(a);
    let digest_b = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in digest_a.iter().zip(digest_b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn bearer_auth_middleware(
    State(state): State<AuthGateState>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = &state.expected_bearer else {
        if state.allow_unauthenticated {
            return next.run(request).await;
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "Unauthorized: bearer gate is not configured"
            })),
        )
            .into_response();
    };

    // Per RFC 9110 Section 11.1 and wuewu/src/lib/auth.ts, HTTP auth scheme
    // names are case-insensitive (`Bearer` or `bearer`).
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let prefix = s.get(..7)?;
            if prefix.eq_ignore_ascii_case("bearer ") {
                Some(s[7..].trim())
            } else {
                None
            }
        })
        .filter(|s| !s.is_empty());

    let authorized = match provided {
        Some(tok) => constant_time_eq_sha256(tok.as_bytes(), expected.as_bytes()),
        None => false,
    };

    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "Unauthorized: valid `Authorization: Bearer <token>` header required for /v1/mcp"
            })),
        )
            .into_response();
    }
    next.run(request).await
}

async fn mcp_2026_compat_middleware(request: Request, next: Next) -> Response {
    if request.method() != Method::POST {
        return next.run(request).await;
    }

    let (mut parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, 16 * 1024 * 1024).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "ok": false, "error": "Request payload too large" })),
        )
            .into_response();
    };

    let mut is_initialize = false;
    if let Ok(json_body) = serde_json::from_slice::<Value>(&bytes) {
        let method = json_body.get("method").and_then(Value::as_str);
        is_initialize = method == Some("initialize");

        if !is_initialize && method != Some("server/discover") {
            let header_is_2026 = parts
                .headers
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v >= ProtocolVersion::V_2026_07_28.as_str());
            let has_meta_protocol = json_body
                .get("params")
                .and_then(|p| p.get("_meta"))
                .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
                .is_some();
            if header_is_2026 && !has_meta_protocol {
                parts.headers.insert(
                    "mcp-protocol-version",
                    HeaderValue::from_static("2025-11-25"),
                );
            }
        }
    }

    let resp = next.run(Request::from_parts(parts, Body::from(bytes))).await;
    if !is_initialize || !resp.status().is_success() {
        return resp;
    }

    let is_json = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));
    if !is_json {
        return resp;
    }

    let (mut resp_parts, resp_body) = resp.into_parts();
    let Ok(resp_bytes) = to_bytes(resp_body, 4 * 1024 * 1024).await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "Failed reading MCP initialize response" })),
        )
            .into_response();
    };

    if let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_bytes) {
        if let Some(result_obj) = resp_json.get_mut("result").and_then(Value::as_object_mut)
            && result_obj.contains_key("protocolVersion")
        {
            result_obj.insert(
                "protocolVersion".to_string(),
                json!(ProtocolVersion::V_2026_07_28.as_str()),
            );
        }
        if let Ok(patched) = serde_json::to_vec(&resp_json) {
            resp_parts.headers.remove(CONTENT_LENGTH);
            return Response::from_parts(resp_parts, Body::from(patched));
        }
    }

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}

async fn healthz_handler() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "directory-aeo-mcp",
        "binary": "wuewu-mcp",
        "protocol_version": "2026-07-28",
        "endpoint": "/v1/mcp",
        "stateless": true,
    }))
}

pub fn build_http_router(opts: &HttpGatewayOptions) -> Result<Router, String> {
    opts.validate_auth_policy()?;
    let ctx = ToolContext::new(opts.db.clone(), "streamable-http")?;

    let mut allowed_hosts = vec![
        "mcp.wuewu.io".to_string(),
        format!("mcp.wuewu.io:{}", opts.port),
        "wuewu.io".to_string(),
        "wuewu.com".to_string(),
        "localhost".to_string(),
        format!("localhost:{}", opts.port),
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{}", opts.port),
        "0.0.0.0".to_string(),
        format!("0.0.0.0:{}", opts.port),
    ];
    for extra in &opts.extra_allowed_hosts {
        if !extra.trim().is_empty() {
            allowed_hosts.push(extra.trim().to_string());
        }
    }

    let mcp_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_cancellation_token(CancellationToken::new())
        .with_allowed_hosts(allowed_hosts);

    let session_mgr = Arc::new(LocalSessionManager::default());
    let mcp_service = StreamableHttpService::new(
        move || Ok(DirectoryAeoMcpServer::new(ctx.clone())),
        session_mgr,
        mcp_cfg,
    );

    let auth_state = AuthGateState {
        expected_bearer: opts.bearer_token.clone().map(Arc::new),
        allow_unauthenticated: opts.allow_unauthenticated,
    };

    let protected_mcp = Router::new()
        .route_service("/v1/mcp", mcp_service)
        .layer(middleware::from_fn(mcp_2026_compat_middleware))
        .layer(middleware::from_fn_with_state(
            auth_state,
            bearer_auth_middleware,
        ));

    Ok(Router::new()
        .route("/healthz", get(healthz_handler))
        .merge(protected_mcp))
}

pub async fn run_http_server(opts: HttpGatewayOptions) -> Result<(), String> {
    opts.validate_auth_policy()?;
    let app = build_http_router(&opts)?;
    let addr: SocketAddr = format!("{}:{}", opts.host, opts.port)
        .parse()
        .map_err(|e| format!("Invalid bind address {}:{}: {e}", opts.host, opts.port))?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind {addr}: {e}"))?;
    eprintln!(
        "[directory-aeo-mcp] listening on http://{addr}/v1/mcp (MCP 2026-07-28, bearer_gate={})",
        opts.bearer_token.is_some()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("HTTP server error: {e}"))
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

struct Mcp2026StdioTransport<T> {
    inner: T,
}

impl<T> Transport<RoleServer> for Mcp2026StdioTransport<T>
where
    T: Transport<RoleServer> + Send + 'static,
{
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let ServerJsonRpcMessage::Response(resp) = &mut item
            && let ServerResult::InitializeResult(init) = &mut resp.result
        {
            init.protocol_version = ProtocolVersion::V_2026_07_28;
        }
        self.inner.send(item)
    }

    fn receive(&mut self) -> impl Future<Output = Option<ClientJsonRpcMessage>> + Send {
        self.inner.receive()
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

fn wrap_stdio_transport<T, E, A>(raw: T) -> impl Transport<RoleServer, Error = E> + 'static
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    Mcp2026StdioTransport {
        inner: raw.into_transport(),
    }
}

pub async fn run_stdio_server(db: ReadonlyDbConfig) -> Result<(), String> {
    let ctx = ToolContext::new(db, "stdio")?;
    let handler = DirectoryAeoMcpServer::new(ctx);
    let service = serve_server(handler, wrap_stdio_transport(stdio()))
        .await
        .map_err(|e| format!("Failed to start stdio MCP server: {e}"))?;
    service
        .waiting()
        .await
        .map(|_| ())
        .map_err(|e| format!("Stdio MCP session join error: {e}"))
}
