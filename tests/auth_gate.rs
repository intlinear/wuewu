use std::{
    process::{Command, Stdio},
    sync::Mutex,
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use directory_aeo_mcp::{
    db::ReadonlyDbConfig,
    transport::{HttpGatewayOptions, build_http_router, run_http_server},
};
use serde_json::json;
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn opts_from_env(host: &str, port: u16, api_key: Option<&str>) -> HttpGatewayOptions {
    let _guard = ENV_LOCK.lock().expect("env lock");
    // SAFETY: All env mutations in this integration test binary are serialized by ENV_LOCK.
    unsafe {
        match api_key {
            Some(val) => std::env::set_var("WUEWU_MCP_API_KEY", val),
            None => std::env::remove_var("WUEWU_MCP_API_KEY"),
        }
    }
    let opts = HttpGatewayOptions::from_env_and_args(
        host.to_string(),
        port,
        ReadonlyDbConfig::default(),
        vec![format!("{host}:{port}")],
    );
    // SAFETY: Clean up process env immediately after constructing options.
    unsafe {
        std::env::remove_var("WUEWU_MCP_API_KEY");
    }
    opts
}

fn mcp_initialize_request(auth_header: Option<&str>) -> Request<Body> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": { "name": "auth-gate-test", "version": "0.1.0" }
        }
    });
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/mcp")
        .header("Host", "127.0.0.1")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream");
    if let Some(auth) = auth_header {
        builder = builder.header("Authorization", auth);
    }
    builder
        .body(Body::from(payload.to_string()))
        .expect("build mcp request")
}

#[tokio::test]
async fn router_and_server_refuse_to_start_when_api_key_unset_or_blank() {
    for raw_key in [None, Some(""), Some("   \t\n  ")] {
        let opts = opts_from_env("0.0.0.0", 8080, raw_key);
        let router_res = build_http_router(&opts);
        assert!(
            router_res.is_err(),
            "build_http_router must refuse to start when WUEWU_MCP_API_KEY={raw_key:?}"
        );

        let opts_srv = opts_from_env("127.0.0.1", 0, raw_key);
        let srv_res = tokio::time::timeout(Duration::from_millis(300), run_http_server(opts_srv))
            .await
            .expect("run_http_server must return Err immediately without binding");
        assert!(
            srv_res.is_err(),
            "run_http_server must fail closed when WUEWU_MCP_API_KEY={raw_key:?}"
        );
    }
}

#[test]
fn cli_serve_binary_refuses_to_start_without_api_key() {
    let bin = env!("CARGO_BIN_EXE_wuewu-mcp");
    let mut child = Command::new(bin)
        .args(["serve", "--host", "127.0.0.1", "--port", "0"])
        .env_remove("WUEWU_MCP_API_KEY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wuewu-mcp serve");

    let deadline = std::time::Instant::now() + Duration::from_millis(800);
    let exited = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let status = exited.expect(
        "wuewu-mcp serve started listening instead of refusing without WUEWU_MCP_API_KEY",
    );
    assert!(
        !status.success(),
        "wuewu-mcp serve must exit non-zero when WUEWU_MCP_API_KEY is unset"
    );
}

#[tokio::test]
async fn bearer_gate_oneshot_matrix() {
    let token = "test-wuewu-token-alpha-0123456789";
    let opts = opts_from_env("127.0.0.1", 8080, Some(token));
    let app = build_http_router(&opts).expect("build router with token");

    // 1. No Authorization header -> 401
    let res_no_header = app
        .clone()
        .oneshot(mcp_initialize_request(None))
        .await
        .expect("oneshot no header");
    assert_eq!(res_no_header.status(), StatusCode::UNAUTHORIZED);

    // 2. Different-length wrong token -> 401
    let res_wrong = app
        .clone()
        .oneshot(mcp_initialize_request(Some("Bearer wrong")))
        .await
        .expect("oneshot wrong token");
    assert_eq!(res_wrong.status(), StatusCode::UNAUTHORIZED);

    // 3. Same-length wrong token -> 401
    let res_same_len_wrong = app
        .clone()
        .oneshot(mcp_initialize_request(Some(
            "Bearer test-wuewu-token-alpha-0123456780",
        )))
        .await
        .expect("oneshot same-length wrong token");
    assert_eq!(res_same_len_wrong.status(), StatusCode::UNAUTHORIZED);

    // 4. Lowercase scheme "bearer <ok>" -> 200 OK (not 401).
    // Decision: Per RFC 9110 Section 11.1 and wuewu/src/lib/auth.ts, HTTP auth
    // scheme names are case-insensitive; lowercase "bearer " is accepted.
    let lowercase_auth = format!("bearer {token}");
    let res_lower = app
        .clone()
        .oneshot(mcp_initialize_request(Some(&lowercase_auth)))
        .await
        .expect("oneshot lowercase bearer");
    assert_ne!(res_lower.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res_lower.status(), StatusCode::OK);

    // 5. Standard "Bearer <ok>" -> 200 OK (not 401)
    let exact_auth = format!("Bearer {token}");
    let res_ok = app
        .clone()
        .oneshot(mcp_initialize_request(Some(&exact_auth)))
        .await
        .expect("oneshot valid bearer");
    assert_ne!(res_ok.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res_ok.status(), StatusCode::OK);

    // 6. /healthz without Authorization header -> 200 OK
    let health_req = Request::builder()
        .method("GET")
        .uri("/healthz")
        .header("Host", "127.0.0.1")
        .body(Body::empty())
        .expect("build healthz request");
    let res_health = app
        .clone()
        .oneshot(health_req)
        .await
        .expect("oneshot healthz");
    assert_eq!(res_health.status(), StatusCode::OK);
}

#[tokio::test]
async fn allow_unauthenticated_requires_loopback_host() {
    for non_loopback in ["0.0.0.0", "192.0.2.10", "example.com"] {
        let opts = opts_from_env(non_loopback, 8080, None).with_allow_unauthenticated(true);
        assert!(
            build_http_router(&opts).is_err(),
            "allow_unauthenticated must be refused on non-loopback host {non_loopback}"
        );
    }

    for loopback in ["127.0.0.1", "::1", "localhost"] {
        let opts = opts_from_env(loopback, 8080, None).with_allow_unauthenticated(true);
        let app = build_http_router(&opts)
            .unwrap_or_else(|e| panic!("allow_unauthenticated should succeed on {loopback}: {e}"));
        let res = app
            .oneshot(mcp_initialize_request(None))
            .await
            .expect("oneshot loopback unauthenticated");
        assert_eq!(res.status(), StatusCode::OK);
    }
}
