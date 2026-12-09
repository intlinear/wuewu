use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

use directory_aeo_mcp::{
    BUNDLED_SKILL_MD, SKILL_MAX_TOKEN_BUDGET, SKILL_RESOURCE_URI,
    db::{READONLY_SCHEMA_SQL, ReadonlyDbConfig},
    estimate_skill_tokens,
    tools::{
        ToolContext, extract_sitemap_entries, tool_aeo_query_readonly_view,
        tool_seo_aeo_runtime_status, tool_sitemap_parse, tool_sitemap_validate,
    },
    transport::{HttpGatewayOptions, build_http_router},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;

#[test]
fn skill_md_respects_2500_token_budget_and_open_core_boundary() {
    let estimated_tokens = estimate_skill_tokens(BUNDLED_SKILL_MD);
    assert!(
        estimated_tokens <= SKILL_MAX_TOKEN_BUDGET,
        "SKILL.md exceeded token budget: {estimated_tokens} > {SKILL_MAX_TOKEN_BUDGET}"
    );
    assert!(BUNDLED_SKILL_MD.contains("seo_aeo_runtime_status"));
    assert!(BUNDLED_SKILL_MD.contains("sitemap_validate"));
    assert!(BUNDLED_SKILL_MD.contains("aeo_query_readonly_view"));

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!repo_root.join("AGENTS.md").exists());
    assert!(!repo_root.join("CLAUDE.md").exists());
    assert!(!repo_root.join("ledger.jsonl").exists());

    let forbidden_terms = [
        "FableBootstrap",
        "fable_harness",
        "ledger.jsonl",
        "semrush",
        "duckdb",
        "/mnt/c",
    ];
    for rel in [
        "Cargo.toml",
        "SKILL.md",
        "README.md",
        "src/lib.rs",
        "src/main.rs",
        "src/db.rs",
        "src/tools.rs",
        "src/mcp_server.rs",
        "src/transport.rs",
    ] {
        let content = fs::read_to_string(repo_root.join(rel)).expect("read source file");
        let lower = content.to_lowercase();
        for term in forbidden_terms {
            assert!(
                !lower.contains(&term.to_lowercase()),
                "Public open-core file {rel} leaked forbidden term {term:?}"
            );
        }
    }
}

#[test]
fn sitemap_validate_and_parse_match_python_oracle_contract() {
    let dir = tempdir().expect("tempdir");
    let dist = dir.path();

    let index_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap>
    <loc>https://www.rockhoundingdirectory.com/sitemap-0.xml</loc>
    <lastmod>2026-11-25</lastmod>
  </sitemap>
</sitemapindex>"#;

    let child_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://www.rockhoundingdirectory.com/</loc>
    <lastmod>2026-11-25</lastmod>
  </url>
  <url>
    <loc>https://www.rockhoundingdirectory.com/colorado/chaffee-county/</loc>
    <lastmod>2026-11-26</lastmod>
  </url>
</urlset>"#;

    fs::write(dist.join("sitemap-index.xml"), index_xml).unwrap();
    fs::write(dist.join("sitemap.xml"), index_xml).unwrap();
    fs::write(dist.join("sitemap-0.xml"), child_xml).unwrap();

    let valid = tool_sitemap_validate(
        dist.to_str().unwrap(),
        "www.rockhoundingdirectory.com",
        true,
        true,
    );
    assert_eq!(valid["ok"], json!(true), "unexpected validation error: {valid}");
    assert_eq!(valid["total_urls"], json!(2));
    assert_eq!(valid["problem_count"], json!(0));

    // Break trailing slash, duplicate URL, off-host, non-HTTPS, query string, and sitemap.xml copy
    let broken_child = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://www.rockhoundingdirectory.com/no-slash</loc><lastmod>2099-01-01</lastmod></url>
  <url><loc>https://www.rockhoundingdirectory.com/ok/</loc></url>
  <url><loc>https://www.rockhoundingdirectory.com/ok/</loc></url>
  <url><loc>http://other.example.com/page/?q=1</loc></url>
</urlset>"#;
    fs::write(dist.join("sitemap-0.xml"), broken_child).unwrap();
    fs::write(dist.join("sitemap.xml"), "stale").unwrap();

    let broken = tool_sitemap_validate(
        dist.to_str().unwrap(),
        "www.rockhoundingdirectory.com",
        true,
        true,
    );
    assert_eq!(broken["ok"], json!(false));
    let probs = broken["problems"].as_object().unwrap();
    assert!(probs.contains_key("missing_trailing_slash"));
    assert!(probs.contains_key("bad_lastmod"));
    assert!(probs.contains_key("duplicate"));
    assert!(probs.contains_key("off_host"));
    assert!(probs.contains_key("not_https"));
    assert!(probs.contains_key("query_or_fragment"));
    assert!(probs.contains_key("sitemap_xml_not_index_copy"));

    // XXE / DOCTYPE rejection parity
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><urlset/>"#;
    let err = extract_sitemap_entries(xxe).expect_err("XXE must fail");
    assert!(err.contains("SecurityPolicyError"));
}

#[tokio::test]
async fn sqlite_views_enforce_query_only_and_return_aeo_telemetry() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("aeo_snapshot.sqlite");

    {
        let writer = Connection::open(&db_path).expect("seed sqlite");
        writer.execute_batch(READONLY_SCHEMA_SQL).unwrap();
        writer
            .execute(
                "INSERT INTO listings (slug, title, canonical_url, state_code, category, citable_summary, verified_source_url, has_jsonld, lastmod)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
                (
                    "ruby-mountain-co",
                    "Ruby Mountain",
                    "https://www.rockhoundingdirectory.com/colorado/ruby-mountain/",
                    "CO",
                    "garnet",
                    "Public BLM collecting area near Nathrop, Colorado.",
                    "https://www.blm.gov/visit/ruby-mountain",
                    "2026-11-25",
                ),
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO answer_engine_crawls (crawled_at, bot_agent, page_url, http_status, cited_in_answer)
                 VALUES ('2026-12-08T01:00:00Z', 'OAI-SearchBot', 'https://www.rockhoundingdirectory.com/colorado/ruby-mountain/', 200, 1),
                        ('2026-12-08T02:00:00Z', 'Elmo', 'https://www.rockhoundingdirectory.com/colorado/ruby-mountain/', 200, 1)",
                [],
            )
            .unwrap();
    }

    let ro_cfg = ReadonlyDbConfig {
        db_path: Some(db_path),
    };
    let ro_conn = ro_cfg.open_connection().expect("open readonly");
    let write_attempt = ro_conn.execute("DELETE FROM listings", []);
    assert!(
        write_attempt.is_err(),
        "Read-only SQLite connection must block DELETE mutations"
    );

    let ctx = ToolContext::new(ro_cfg, "test").unwrap();
    let crawls = tool_aeo_query_readonly_view(&ctx, "v_answer_engine_crawls", 10);
    assert_eq!(crawls["ok"], json!(true));
    assert_eq!(crawls["query_only"], json!(true));
    assert_eq!(crawls["row_count"], json!(2));

    let injection = tool_aeo_query_readonly_view(&ctx, "listings; DROP TABLE listings", 10);
    assert_eq!(injection["ok"], json!(false));

    // Also test sitemap_parse on a temporary XML file
    let map_file = dir.path().join("single.xml");
    fs::write(
        &map_file,
        r#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://wuewu.io/</loc><lastmod>2026-12-01</lastmod></url></urlset>"#,
    )
    .unwrap();
    let parsed = tool_sitemap_parse(&ctx, map_file.to_str().unwrap(), 100).await;
    assert_eq!(parsed["ok"], json!(true));
    assert_eq!(parsed["total_entries"], json!(1));

    let status = tool_seo_aeo_runtime_status(&ctx);
    assert_eq!(status["ok"], json!(true));
    assert_eq!(status["agent_orchestration_loops"], json!(0));
    assert_eq!(status["sqlite_readonly_ready"], json!(true));
}

#[tokio::test]
async fn streamable_http_gateway_enforces_bearer_auth_and_serves_mcp_2026_07_28() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();

    let opts = HttpGatewayOptions {
        host: "127.0.0.1".to_string(),
        port,
        db: ReadonlyDbConfig::default(),
        extra_allowed_hosts: vec![format!("127.0.0.1:{port}")],
        bearer_token: Some("dogfood-customer0-secret-token".to_string()),
        allow_unauthenticated: false,
    };
    let app = build_http_router(&opts).expect("router");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. /healthz is unauthenticated 200 OK
    let health = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 200);
    let health_json: Value = health.json().await.unwrap();
    assert_eq!(health_json["protocol_version"], json!("2026-07-28"));

    // 2. /v1/mcp without Bearer token -> 401 Unauthorized
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": { "name": "customer0-test", "version": "0.1.0" }
        }
    });
    let unauth = client
        .post(format!("{base}/v1/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // 3. /v1/mcp with valid Customer #0 Bearer token -> 200 OK MCP 2026-07-28 initialize
    let authed_init = client
        .post(format!("{base}/v1/mcp"))
        .header("Authorization", "Bearer dogfood-customer0-secret-token")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(authed_init.status().as_u16(), 200);
    let init_resp: Value = authed_init.json().await.unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], json!("2026-07-28"));
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        json!("directory-aeo-mcp")
    );

    // 4. Stateless 2026-07-28 tools/list & resources/read over /v1/mcp
    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    });
    let tools_resp = client
        .post(format!("{base}/v1/mcp"))
        .header("Authorization", "Bearer dogfood-customer0-secret-token")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Accept", "application/json, text/event-stream")
        .json(&list_body)
        .send()
        .await
        .unwrap();
    assert_eq!(tools_resp.status().as_u16(), 200);
    let tools_json: Value = tools_resp.json().await.unwrap();
    let tools_arr = tools_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools_arr.len(), 11);

    let read_skill_body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": SKILL_RESOURCE_URI }
    });
    let skill_resp = client
        .post(format!("{base}/v1/mcp"))
        .header("Authorization", "Bearer dogfood-customer0-secret-token")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Accept", "application/json, text/event-stream")
        .json(&read_skill_body)
        .send()
        .await
        .unwrap();
    assert_eq!(skill_resp.status().as_u16(), 200);
    let skill_json: Value = skill_resp.json().await.unwrap();
    let skill_text = skill_json["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    assert!(skill_text.contains("directory-aeo-mcp"));

    server_handle.abort();
}

#[test]
fn stdio_binary_cold_boots_and_answers_initialize_jsonrpc() {
    let bin = env!("CARGO_BIN_EXE_wuewu-mcp");
    let started = Instant::now();
    let mut child = Command::new(bin)
        .arg("stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn wuewu-mcp stdio");
    let spawn_elapsed = started.elapsed();

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        let req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"stdio-probe","version":"0.1.0"}}}"#;
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read initialize response");
    let _ = child.kill();
    let _ = child.wait();

    let parsed: Value = serde_json::from_str(&line).expect("valid JSON-RPC line");
    assert_eq!(parsed["result"]["protocolVersion"], json!("2026-07-28"));
    assert!(
        spawn_elapsed.as_millis() < 250,
        "stdio process spawn took unexpectedly long: {spawn_elapsed:?}"
    );
}
