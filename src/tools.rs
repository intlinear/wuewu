use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use quick_xml::{Reader, events::Event};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::db::{ALLOWED_VIEWS, ReadonlyDbConfig};

pub const GSC_API_BASE: &str = "https://searchconsole.googleapis.com";
pub const GOOGLE_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_INDEXNOW_ENDPOINTS: &[&str] = &[
    "https://api.indexnow.org/indexnow",
    "https://yandex.com/indexnow",
];
pub const VALID_GSC_DIMENSIONS: &[&str] = &[
    "country",
    "date",
    "device",
    "page",
    "query",
    "searchAppearance",
];
pub const MAX_SITEMAP_CHILD_URLS: usize = 50_000;
pub const MAX_INDEXNOW_BATCH: usize = 10_000;

#[derive(Clone, Debug)]
pub struct ToolContext {
    pub db: ReadonlyDbConfig,
    pub transport_label: String,
    pub http_client: Client,
    pub gsc_api_base: String,
}

impl ToolContext {
    pub fn new(db: ReadonlyDbConfig, transport_label: impl Into<String>) -> Result<Self, String> {
        install_rustls_ring_provider();
        let http_client = Client::builder()
            .user_agent("wuewu-directory-aeo-mcp/0.1.0")
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|e| format!("Failed to initialize rustls HTTP client: {e}"))?;
        let gsc_api_base = env::var("WUEWU_GSC_API_BASE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| GSC_API_BASE.to_string());
        Ok(Self {
            db,
            transport_label: transport_label.into(),
            http_client,
            gsc_api_base,
        })
    }
}

#[allow(deprecated)]
pub fn install_rustls_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn scrub_secrets(text: &str, extra_secrets: &[String]) -> String {
    let mut cleaned = text.to_string();
    for sec in extra_secrets {
        let trimmed = sec.trim();
        if trimmed.len() >= 4 {
            cleaned = cleaned.replace(trimmed, "[REDACTED]");
        }
    }
    for env_key in [
        "GSC_ACCESS_TOKEN",
        "GSC_CLIENT_SECRET",
        "GSC_REFRESH_TOKEN",
        "INDEXNOW_KEY",
        "WUEWU_MCP_API_KEY",
    ] {
        if let Ok(val) = env::var(env_key) {
            let trimmed = val.trim();
            if trimmed.len() >= 4 {
                cleaned = cleaned.replace(trimmed, "[REDACTED]");
            }
        }
    }
    cleaned
}

pub fn reject_legacy_disk_secret_vars() -> Option<String> {
    let mut found = Vec::new();
    for name in ["GSC_CLIENT", "GSC_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS"] {
        if env::var(name).ok().is_some_and(|v| !v.trim().is_empty()) {
            found.push(name);
        }
    }
    if found.is_empty() {
        None
    } else {
        Some(format!(
            "Detected legacy disk-file credential env var(s) {found:?}, which are ignored by policy. Disk secret files (.env*, .credentials.json) are forbidden."
        ))
    }
}

pub fn validate_https_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| format!("Only valid https:// URLs are permitted; got {raw:?} ({e})"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(format!("Only https:// URLs are permitted; got {raw:?}"));
    }
    Ok(parsed)
}

pub fn is_valid_indexnow_key(key: &str) -> bool {
    (8..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn require_indexnow_key() -> Result<String, String> {
    let key = env::var("INDEXNOW_KEY").unwrap_or_default().trim().to_string();
    if key.is_empty() {
        return Err(
            "MissingSecretError: Missing required secret in process memory: INDEXNOW_KEY. Disk secret files are forbidden; inject INDEXNOW_KEY in memory at process launch."
                .to_string(),
        );
    }
    if !is_valid_indexnow_key(&key) {
        return Err(
            "ValueError: INDEXNOW_KEY in memory violates IndexNow specification (must be 8-128 chars of [A-Za-z0-9-])."
                .to_string(),
        );
    }
    Ok(key)
}

async fn require_gsc_access_token(client: &Client) -> Result<(String, Vec<String>), String> {
    let direct_token = env::var("GSC_ACCESS_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let client_id = env::var("GSC_CLIENT_ID")
        .unwrap_or_default()
        .trim()
        .to_string();
    let client_secret = env::var("GSC_CLIENT_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();
    let refresh_token = env::var("GSC_REFRESH_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let token_uri = env::var("GSC_TOKEN_URI")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| GOOGLE_TOKEN_URI.to_string());

    if !direct_token.is_empty() {
        return Ok((
            direct_token.clone(),
            vec![direct_token, client_secret, refresh_token],
        ));
    }

    let mut missing = Vec::new();
    if client_id.is_empty() {
        missing.push("GSC_CLIENT_ID");
    }
    if client_secret.is_empty() {
        missing.push("GSC_CLIENT_SECRET");
    }
    if refresh_token.is_empty() {
        missing.push("GSC_REFRESH_TOKEN");
    }
    if !missing.is_empty() {
        let legacy = reject_legacy_disk_secret_vars()
            .map(|s| format!(" {s}"))
            .unwrap_or_default();
        return Err(format!(
            "MissingSecretError: Missing required GSC secret(s) in process memory: {} (or provide in-memory GSC_ACCESS_TOKEN).{}",
            missing.join(", "),
            legacy
        ));
    }

    validate_https_url(&token_uri)?;
    let secrets = vec![client_secret.clone(), refresh_token.clone()];

    let form_params = [
        ("refresh_token", refresh_token.as_str()),
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("grant_type", "refresh_token"),
    ];
    let resp = client
        .post(&token_uri)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| format!("GSC OAuth token refresh error: {}", scrub_secrets(&e.to_string(), &secrets)))?;
    let status = resp.status().as_u16();
    let body_text = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        let snippet: String = body_text.chars().take(400).collect();
        return Err(format!(
            "GSC OAuth token refresh failed with HTTP {status}: {}",
            scrub_secrets(&snippet, &secrets)
        ));
    }
    let payload: Value = serde_json::from_str(&body_text)
        .map_err(|e| format!("Invalid JSON from GSC OAuth endpoint: {e}"))?;
    let access_tok = payload
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if access_tok.is_empty() {
        return Err("GSC OAuth token endpoint returned no access_token.".to_string());
    }
    let mut all_secrets = secrets;
    all_secrets.push(access_tok.clone());
    Ok((access_tok, all_secrets))
}

async fn gsc_request(
    ctx: &ToolContext,
    method: reqwest::Method,
    api_path: &str,
    body: Option<Value>,
) -> Value {
    let (token, secrets) = match require_gsc_access_token(&ctx.http_client).await {
        Ok(pair) => pair,
        Err(err) => return json!({ "ok": false, "error": scrub_secrets(&err, &[]) }),
    };

    let url = format!("{}{}", ctx.gsc_api_base.trim_end_matches('/'), api_path);
    let mut req = ctx
        .http_client
        .request(method, &url)
        .bearer_auth(&token)
        .header("Content-Type", "application/json");
    if let Some(b) = body {
        req = req.json(&b);
    }

    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let raw = resp.text().await.unwrap_or_default();
            if (200..300).contains(&status) {
                let parsed = if raw.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }))
                };
                json!({ "ok": true, "status": status, "data": parsed })
            } else {
                let snippet: String = raw.chars().take(600).collect();
                json!({
                    "ok": false,
                    "status": status,
                    "error": scrub_secrets(&snippet, &secrets),
                })
            }
        }
        Err(err) => json!({
            "ok": false,
            "error": scrub_secrets(&err.to_string(), &secrets),
        }),
    }
}

fn quote_gsc_param(value: &str) -> Result<String, String> {
    let cleaned = value.trim();
    if cleaned.is_empty() {
        return Err("ValueError: GSC parameter must not be empty.".to_string());
    }
    let mut encoded = String::with_capacity(cleaned.len() * 3);
    for b in cleaned.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(encoded)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitemapEntry {
    pub loc: String,
    pub lastmod: Option<String>,
}

fn local_tag_name(raw_name: &str) -> String {
    raw_name.rsplit(':').next().unwrap_or(raw_name).to_string()
}

pub fn extract_sitemap_entries(xml_text: &str) -> Result<(String, Vec<SitemapEntry>), String> {
    let prefix_upper: String = xml_text.chars().take(4096).collect::<String>().to_uppercase();
    if prefix_upper.contains("<!DOCTYPE") || prefix_upper.contains("<!ENTITY") {
        return Err(
            "SecurityPolicyError: XML DOCTYPE and ENTITY declarations are forbidden in sitemaps."
                .to_string(),
        );
    }

    let mut reader = Reader::from_str(xml_text);
    reader.config_mut().trim_text(true);

    let mut root_kind: Option<String> = None;
    let mut item_tag = String::new();
    let mut in_item = false;
    let mut current_field: Option<String> = None;
    let mut current_loc: Option<String> = None;
    let mut current_lastmod: Option<String> = None;
    let mut depth: usize = 0;
    let mut entries = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(
                    "SecurityPolicyError: XML DOCTYPE and ENTITY declarations are forbidden in sitemaps."
                        .to_string(),
                );
            }
            Ok(Event::Start(e)) => {
                let tag = local_tag_name(e.name().as_ref());
                if depth == 0 {
                    if tag != "sitemapindex" && tag != "urlset" {
                        return Err(format!(
                            "ValueError: Unsupported sitemap root element <{tag}>; expected <sitemapindex> or <urlset>."
                        ));
                    }
                    item_tag = if tag == "sitemapindex" {
                        "sitemap".to_string()
                    } else {
                        "url".to_string()
                    };
                    root_kind = Some(tag);
                } else if depth == 1 && tag == item_tag {
                    in_item = true;
                    current_loc = None;
                    current_lastmod = None;
                } else if depth == 2 && in_item && (tag == "loc" || tag == "lastmod") {
                    current_field = Some(tag);
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if depth == 0 {
                    let tag = local_tag_name(e.name().as_ref());
                    if tag != "sitemapindex" && tag != "urlset" {
                        return Err(format!(
                            "ValueError: Unsupported sitemap root element <{tag}>; expected <sitemapindex> or <urlset>."
                        ));
                    }
                    root_kind = Some(tag);
                }
            }
            Ok(Event::Text(t)) => {
                if in_item && depth == 3 && let Some(field) = &current_field {
                    let raw_text: &str = t.as_ref();
                    let decoded = quick_xml::escape::unescape(raw_text)
                        .map_err(|e| format!("XML text decode error: {e}"))?
                        .trim()
                        .to_string();
                    if !decoded.is_empty() {
                        if field == "loc" {
                            current_loc = Some(decoded);
                        } else if field == "lastmod" {
                            current_lastmod = Some(decoded);
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let tag = local_tag_name(e.name().as_ref());
                if depth == 2 {
                    current_field = None;
                } else if depth == 1 && in_item && tag == item_tag {
                    if let Some(loc) = current_loc.take() {
                        entries.push(SitemapEntry {
                            loc,
                            lastmod: current_lastmod.take(),
                        });
                    }
                    in_item = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
    }

    let kind = root_kind.ok_or_else(|| "Empty XML document.".to_string())?;
    Ok((kind, entries))
}

pub fn collect_urls_from_dist(dist_path: &Path) -> Result<Vec<String>, String> {
    if !dist_path.exists() || !dist_path.is_dir() {
        return Err(format!(
            "FileNotFoundError: dist_dir does not exist or is not a directory: {}",
            dist_path.display()
        ));
    }
    let canon_dist = fs::canonicalize(dist_path)
        .map_err(|e| format!("Failed to resolve dist_dir {}: {e}", dist_path.display()))?;

    let mut urls = Vec::new();
    let mut seen = BTreeSet::new();
    let index_file = canon_dist.join("sitemap-index.xml");
    if index_file.exists() {
        let xml = fs::read_to_string(&index_file)
            .map_err(|e| format!("Failed reading {}: {e}", index_file.display()))?;
        let (kind, children) = extract_sitemap_entries(&xml)?;
        if kind == "sitemapindex" {
            for item in children {
                if let Ok(parsed) = Url::parse(&item.loc) {
                    let child_name = parsed.path().trim_start_matches('/');
                    let candidate = canon_dist.join(child_name);
                    if let Ok(resolved_child) = fs::canonicalize(&candidate)
                        && resolved_child.starts_with(&canon_dist)
                        && resolved_child.is_file()
                    {
                        let cxml = fs::read_to_string(&resolved_child)
                            .map_err(|e| format!("Failed reading {}: {e}", resolved_child.display()))?;
                        let (ckind, citems) = extract_sitemap_entries(&cxml)?;
                        if ckind == "urlset" {
                            for ci in citems {
                                if seen.insert(ci.loc.clone()) {
                                    urls.push(ci.loc);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if urls.is_empty() {
        let mut child_files: Vec<PathBuf> = fs::read_dir(&canon_dist)
            .map_err(|e| format!("Failed listing {}: {e}", canon_dist.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("sitemap-") && n.ends_with(".xml") && n != "sitemap-index.xml")
            })
            .collect();
        child_files.sort();
        for xml_file in child_files {
            let cxml = fs::read_to_string(&xml_file)
                .map_err(|e| format!("Failed reading {}: {e}", xml_file.display()))?;
            let (ckind, citems) = extract_sitemap_entries(&cxml)?;
            if ckind == "urlset" {
                for ci in citems {
                    if seen.insert(ci.loc.clone()) {
                        urls.push(ci.loc);
                    }
                }
            }
        }
    }

    Ok(urls)
}

fn sha256_hex_12(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Convert Unix epoch days to civil `(year, month, day)` (Howard Hinnant's algorithm, pure stdlib).
fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
    let z = z_in + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

fn utc_today_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (secs / 86_400) as i64
}

fn format_ymd_from_days(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn has_valid_ymd_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 10 {
        return false;
    }
    b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

// ---------------------------------------------------------------------------
// Tool Implementations (Parity with seo_aeo_mcp.py + Read-Only SQL Views)
// ---------------------------------------------------------------------------

pub fn tool_seo_aeo_runtime_status(ctx: &ToolContext) -> Value {
    let gsc_access_ready = env::var("GSC_ACCESS_TOKEN")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let gsc_oauth_ready = ["GSC_CLIENT_ID", "GSC_CLIENT_SECRET", "GSC_REFRESH_TOKEN"]
        .iter()
        .all(|k| env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
    let indexnow_ready = env::var("INDEXNOW_KEY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let bearer_gate_configured = env::var("WUEWU_MCP_API_KEY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let account_type = env::var("WUEWU_ACCOUNT_TYPE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "stateless_unscoped".to_string());
    let sqlite_readonly_ok = ctx.db.open_connection().is_ok();

    json!({
        "ok": true,
        "server": "directory-aeo-mcp",
        "binary": "wuewu-mcp",
        "protocol_version": "2026-07-28",
        "transport": ctx.transport_label,
        "stateless": true,
        "agent_orchestration_loops": 0,
        "disk_secret_files_ignored": true,
        "sqlite_readonly_ready": sqlite_readonly_ok,
        "readonly_views": ALLOWED_VIEWS,
        "account_type": account_type,
        "secrets_in_memory": {
            "bearer_gate_configured": bearer_gate_configured,
            "gsc_access_token_ready": gsc_access_ready,
            "gsc_oauth_refresh_ready": gsc_oauth_ready,
            "indexnow_key_ready": indexnow_ready,
        },
        "legacy_disk_env_warning": reject_legacy_disk_secret_vars(),
    })
}

pub async fn tool_gsc_list_sites(ctx: &ToolContext) -> Value {
    gsc_request(ctx, reqwest::Method::GET, "/webmasters/v3/sites", None).await
}

pub async fn tool_gsc_list_sitemaps(ctx: &ToolContext, site_url: &str) -> Value {
    match quote_gsc_param(site_url) {
        Ok(quoted) => {
            gsc_request(
                ctx,
                reqwest::Method::GET,
                &format!("/webmasters/v3/sites/{quoted}/sitemaps"),
                None,
            )
            .await
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

pub async fn tool_gsc_submit_sitemap(ctx: &ToolContext, site_url: &str, sitemap_url: &str) -> Value {
    if let Err(e) = validate_https_url(sitemap_url) {
        return json!({ "ok": false, "error": format!("SecurityPolicyError: {e}") });
    }
    let quoted_site = match quote_gsc_param(site_url) {
        Ok(q) => q,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let quoted_map = match quote_gsc_param(sitemap_url) {
        Ok(q) => q,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let mut res = gsc_request(
        ctx,
        reqwest::Method::PUT,
        &format!("/webmasters/v3/sites/{quoted_site}/sitemaps/{quoted_map}"),
        None,
    )
    .await;
    if res.get("ok").and_then(Value::as_bool) == Some(true)
        && let Some(obj) = res.as_object_mut()
    {
        obj.insert("submitted".to_string(), Value::String(sitemap_url.to_string()));
    }
    res
}

pub async fn tool_gsc_search_analytics(
    ctx: &ToolContext,
    site_url: &str,
    days: i64,
    dimensions: Option<Vec<String>>,
    row_limit: i64,
) -> Value {
    if !(1..=540).contains(&days) {
        return json!({ "ok": false, "error": "ValueError: days must be between 1 and 540." });
    }
    if !(1..=25_000).contains(&row_limit) {
        return json!({ "ok": false, "error": "ValueError: row_limit must be between 1 and 25000." });
    }
    let dims = dimensions.unwrap_or_else(|| vec!["query".to_string()]);
    let invalid: Vec<&String> = dims
        .iter()
        .filter(|d| !VALID_GSC_DIMENSIONS.contains(&d.as_str()))
        .collect();
    if !invalid.is_empty() {
        return json!({
            "ok": false,
            "error": format!("ValueError: Unsupported GSC dimension(s): {invalid:?}; allowed: {VALID_GSC_DIMENSIONS:?}")
        });
    }
    let quoted_site = match quote_gsc_param(site_url) {
        Ok(q) => q,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let end_days = utc_today_days() - 2;
    let start_days = end_days - days;
    let start_date = format_ymd_from_days(start_days);
    let end_date = format_ymd_from_days(end_days);
    let body = json!({
        "startDate": start_date,
        "endDate": end_date,
        "dimensions": dims,
        "rowLimit": row_limit,
    });
    let mut res = gsc_request(
        ctx,
        reqwest::Method::POST,
        &format!("/webmasters/v3/sites/{quoted_site}/searchAnalytics/query"),
        Some(body),
    )
    .await;
    if res.get("ok").and_then(Value::as_bool) == Some(true)
        && let Some(obj) = res.as_object_mut()
    {
        obj.insert(
            "window".to_string(),
            json!({ "startDate": start_date, "endDate": end_date }),
        );
    }
    res
}

pub async fn tool_gsc_inspect_url(ctx: &ToolContext, site_url: &str, inspection_url: &str) -> Value {
    if let Err(e) = validate_https_url(inspection_url) {
        return json!({ "ok": false, "error": format!("SecurityPolicyError: {e}") });
    }
    let body = json!({
        "inspectionUrl": inspection_url.trim(),
        "siteUrl": site_url.trim(),
    });
    gsc_request(
        ctx,
        reqwest::Method::POST,
        "/v1/urlInspection/index:inspect",
        Some(body),
    )
    .await
}

pub async fn tool_indexnow_verify_key(
    ctx: &ToolContext,
    host: &str,
    dist_dir: Option<&str>,
    check_remote: bool,
) -> Value {
    let clean_host = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_matches('/');
    if clean_host.is_empty() || clean_host.contains('/') {
        return json!({ "ok": false, "error": format!("ValueError: Invalid hostname: {host:?}") });
    }
    let key = match require_indexnow_key() {
        Ok(k) => k,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let fingerprint = sha256_hex_12(&key);

    let local_check = if let Some(d) = dist_dir {
        let key_file = Path::new(d).join(format!("{key}.txt"));
        let exists = key_file.is_file();
        let matches = exists
            && fs::read_to_string(&key_file)
                .map(|c| c.trim() == key)
                .unwrap_or(false);
        json!({
            "checked": true,
            "file_exists": exists,
            "content_matches_key": matches,
        })
    } else {
        Value::Null
    };

    let remote_check = if check_remote {
        let remote_url = format!("https://{clean_host}/{key}.txt");
        match ctx.http_client.get(&remote_url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                let matches = (200..300).contains(&status) && body.trim() == key;
                json!({
                    "checked": true,
                    "status": status,
                    "content_matches_key": matches,
                })
            }
            Err(e) => {
                return json!({
                    "ok": false,
                    "error": scrub_secrets(&e.to_string(), &[key]),
                });
            }
        }
    } else {
        Value::Null
    };

    let local_ok = local_check.is_null()
        || local_check
            .get("content_matches_key")
            .and_then(Value::as_bool)
            == Some(true);
    let remote_ok = remote_check.is_null()
        || remote_check
            .get("content_matches_key")
            .and_then(Value::as_bool)
            == Some(true);

    json!({
        "ok": local_ok && remote_ok,
        "host": clean_host,
        "key_fingerprint_sha256_12": fingerprint,
        "local": local_check,
        "remote": remote_check,
    })
}

pub async fn tool_indexnow_submit(
    ctx: &ToolContext,
    urls: Option<Vec<String>>,
    dist_dir: Option<&str>,
    endpoints: Option<Vec<String>>,
    dry_run: bool,
) -> Value {
    let key = match require_indexnow_key() {
        Ok(k) => k,
        Err(e) => return json!({ "ok": false, "error": e }),
    };

    let mut collected = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(explicit) = urls {
        for u in explicit {
            let trimmed = u.trim().to_string();
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                collected.push(trimmed);
            }
        }
    }
    if let Some(d) = dist_dir {
        match collect_urls_from_dist(Path::new(d)) {
            Ok(dist_urls) => {
                for u in dist_urls {
                    if seen.insert(u.clone()) {
                        collected.push(u);
                    }
                }
            }
            Err(e) => return json!({ "ok": false, "error": scrub_secrets(&e, &[key]) }),
        }
    }
    if collected.is_empty() {
        return json!({
            "ok": false,
            "error": "ValueError: No URLs provided via `urls` and no sitemap URLs found in `dist_dir`."
        });
    }

    let mut hosts = BTreeSet::new();
    for u in &collected {
        match validate_https_url(u) {
            Ok(parsed) => {
                let mut authority = parsed.host_str().unwrap_or_default().to_string();
                if let Some(port) = parsed.port() {
                    authority.push_str(&format!(":{port}"));
                }
                hosts.insert(authority);
            }
            Err(e) => return json!({ "ok": false, "error": format!("SecurityPolicyError: {e}") }),
        }
    }
    if hosts.len() != 1 {
        let list: Vec<String> = hosts.into_iter().collect();
        return json!({
            "ok": false,
            "error": format!("ValueError: IndexNow requires all URLs in a submission to share one host; saw {list:?}")
        });
    }
    let host = hosts.into_iter().next().unwrap_or_default();

    let target_endpoints: Vec<String> = endpoints.unwrap_or_else(|| {
        DEFAULT_INDEXNOW_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    });
    for ep in &target_endpoints {
        if let Err(e) = validate_https_url(ep) {
            return json!({ "ok": false, "error": format!("SecurityPolicyError: {e}") });
        }
    }

    let fingerprint = sha256_hex_12(&key);
    let batches_count = collected.len().div_ceil(MAX_INDEXNOW_BATCH);
    if dry_run {
        return json!({
            "ok": true,
            "dry_run": true,
            "host": host,
            "url_count": collected.len(),
            "batches_per_endpoint": batches_count,
            "endpoints": target_endpoints,
            "key_fingerprint_sha256_12": fingerprint,
        });
    }

    let mut results = Vec::new();
    let mut all_succeeded = true;
    for ep in &target_endpoints {
        for (batch_idx, chunk) in collected.chunks(MAX_INDEXNOW_BATCH).enumerate() {
            let payload = json!({
                "host": host,
                "key": key,
                "keyLocation": format!("https://{host}/{key}.txt"),
                "urlList": chunk,
            });
            match ctx.http_client.post(ep).json(&payload).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let accepted = matches!(status, 200 | 202);
                    all_succeeded = all_succeeded && accepted;
                    if accepted {
                        results.push(json!({
                            "endpoint": ep,
                            "batch": batch_idx,
                            "count": chunk.len(),
                            "status": status,
                            "accepted": true,
                        }));
                    } else {
                        let body = resp.text().await.unwrap_or_default();
                        let snippet: String = body.chars().take(300).collect();
                        results.push(json!({
                            "endpoint": ep,
                            "batch": batch_idx,
                            "count": chunk.len(),
                            "status": status,
                            "accepted": false,
                            "error": scrub_secrets(&snippet, std::slice::from_ref(&key)),
                        }));
                    }
                }
                Err(e) => {
                    all_succeeded = false;
                    results.push(json!({
                        "endpoint": ep,
                        "batch": batch_idx,
                        "count": chunk.len(),
                        "accepted": false,
                        "error": scrub_secrets(&e.to_string(), std::slice::from_ref(&key)),
                    }));
                }
            }
        }
    }

    json!({
        "ok": all_succeeded,
        "dry_run": false,
        "host": host,
        "url_count": collected.len(),
        "key_fingerprint_sha256_12": fingerprint,
        "results": results,
    })
}

pub async fn tool_sitemap_parse(ctx: &ToolContext, source: &str, max_urls: usize) -> Value {
    if !(1..=MAX_SITEMAP_CHILD_URLS).contains(&max_urls) {
        return json!({
            "ok": false,
            "error": format!("ValueError: max_urls must be between 1 and {MAX_SITEMAP_CHILD_URLS}.")
        });
    }
    let src = source.trim();
    let (kind, items) = if src.starts_with("https://") || src.starts_with("http://") {
        if let Err(e) = validate_https_url(src) {
            return json!({ "ok": false, "error": format!("SecurityPolicyError: {e}") });
        }
        let resp = match ctx.http_client.get(src).send().await {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        };
        let xml_text = match resp.text().await {
            Ok(t) => t,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        };
        match extract_sitemap_entries(&xml_text) {
            Ok(pair) => pair,
            Err(e) => return json!({ "ok": false, "error": e }),
        }
    } else {
        let path = Path::new(src);
        if path.is_dir() {
            match collect_urls_from_dist(path) {
                Ok(urls) => {
                    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
                    let total = urls.len();
                    let slice: Vec<String> = urls.into_iter().take(max_urls).collect();
                    return json!({
                        "ok": true,
                        "source": resolved.display().to_string(),
                        "kind": "dist_directory",
                        "total_entries": total,
                        "truncated": total > max_urls,
                        "urls": slice,
                    });
                }
                Err(e) => return json!({ "ok": false, "error": e }),
            }
        }
        if !path.exists() {
            return json!({
                "ok": false,
                "error": format!("FileNotFoundError: Sitemap file not found: {}", path.display())
            });
        }
        let xml_text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        };
        match extract_sitemap_entries(&xml_text) {
            Ok(pair) => pair,
            Err(e) => return json!({ "ok": false, "error": e }),
        }
    };

    let lastmods: BTreeSet<String> = items.iter().filter_map(|i| i.lastmod.clone()).collect();
    let total = items.len();
    let entries_json: Vec<Value> = items
        .into_iter()
        .take(max_urls)
        .map(|i| json!({ "loc": i.loc, "lastmod": i.lastmod }))
        .collect();

    json!({
        "ok": true,
        "source": src,
        "kind": kind,
        "total_entries": total,
        "truncated": total > max_urls,
        "lastmod_min": lastmods.first().cloned(),
        "lastmod_max": lastmods.last().cloned(),
        "entries": entries_json,
    })
}

pub fn tool_sitemap_validate(
    dist_dir: &str,
    expected_host: &str,
    require_trailing_slash: bool,
    require_sitemap_xml_copy: bool,
) -> Value {
    let clean_host = expected_host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_matches('/');
    let raw_dist = Path::new(dist_dir);
    let dist_path = fs::canonicalize(raw_dist).unwrap_or_else(|_| raw_dist.to_path_buf());
    let index_path = dist_path.join("sitemap-index.xml");
    if !index_path.exists() {
        return json!({
            "ok": false,
            "dist": dist_path.display().to_string(),
            "host": clean_host,
            "sitemaps": [],
            "total_urls": 0,
            "problem_count": 1,
            "problems": {
                "missing_sitemap_index": {
                    "count": 1,
                    "examples": [index_path.display().to_string()]
                }
            }
        });
    }

    let index_bytes = match fs::read(&index_path) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "error": e.to_string() }),
    };
    let index_xml = match String::from_utf8(index_bytes.clone()) {
        Ok(s) => s,
        Err(e) => return json!({ "ok": false, "error": format!("UTF-8 error: {e}") }),
    };
    let (kind, child_entries) = match extract_sitemap_entries(&index_xml) {
        Ok(pair) => pair,
        Err(e) => return json!({ "ok": false, "error": e }),
    };

    let mut problems: Vec<(String, String)> = Vec::new();
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut files_summary: Vec<Value> = Vec::new();
    let now_iso = utc_now_iso8601();

    if kind != "sitemapindex" {
        problems.push((
            "invalid_index_root".into(),
            format!("Expected <sitemapindex>, got <{kind}>"),
        ));
    }
    if child_entries.is_empty() {
        problems.push((
            "empty_sitemap_index".into(),
            "sitemap-index.xml lists no child sitemaps".into(),
        ));
    }

    for child in child_entries {
        let parsed_child = match Url::parse(&child.loc) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
            _ => {
                problems.push(("bad_url".into(), child.loc));
                continue;
            }
        };
        let mut child_authority = parsed_child.host_str().unwrap_or_default().to_string();
        if let Some(p) = parsed_child.port() {
            child_authority.push_str(&format!(":{p}"));
        }
        if child_authority != clean_host {
            problems.push(("off_host".into(), format!("{} (index entry)", child.loc)));
        }

        let child_name = parsed_child.path().trim_start_matches('/').to_string();
        let candidate_path = dist_path.join(&child_name);
        let resolved_child = match fs::canonicalize(&candidate_path) {
            Ok(p) if p.starts_with(&dist_path) && p.is_file() => p,
            _ => {
                problems.push(("child_sitemap_missing".into(), child_name));
                continue;
            }
        };

        let child_xml = match fs::read_to_string(&resolved_child) {
            Ok(s) => s,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        };
        let (ckind, url_entries) = match extract_sitemap_entries(&child_xml) {
            Ok(pair) => pair,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        if ckind != "urlset" {
            problems.push((
                "invalid_child_root".into(),
                format!("{child_name}: <{ckind}>"),
            ));
            continue;
        }

        files_summary.push(json!({ "file": child_name, "urls": url_entries.len() }));
        if url_entries.len() > MAX_SITEMAP_CHILD_URLS {
            problems.push((
                "too_many_urls".into(),
                format!(
                    "{child_name}: {} > {MAX_SITEMAP_CHILD_URLS}",
                    url_entries.len()
                ),
            ));
        }

        for entry in url_entries {
            if let Some(lastmod) = &entry.lastmod
                && (!has_valid_ymd_prefix(lastmod) || lastmod.as_str() > now_iso.as_str())
            {
                problems.push(("bad_lastmod".into(), format!("{child_name}: {lastmod}")));
            }

            let raw_has_empty_query_or_frag = entry.loc.contains('?') || entry.loc.contains('#');
            let parsed_url = match Url::parse(&entry.loc) {
                Ok(u) if u.host_str().is_some() => u,
                _ => {
                    problems.push(("bad_url".into(), format!("{child_name}: {}", entry.loc)));
                    continue;
                }
            };
            let mut authority = parsed_url.host_str().unwrap_or_default().to_string();
            if let Some(p) = parsed_url.port() {
                authority.push_str(&format!(":{p}"));
            }
            if authority != clean_host {
                problems.push(("off_host".into(), format!("{child_name}: {}", entry.loc)));
            }
            if parsed_url.scheme() != "https" {
                problems.push(("not_https".into(), format!("{child_name}: {}", entry.loc)));
            }
            if require_trailing_slash && !parsed_url.path().ends_with('/') {
                problems.push((
                    "missing_trailing_slash".into(),
                    format!("{child_name}: {}", entry.loc),
                ));
            }
            if parsed_url.query().is_some()
                || parsed_url.fragment().is_some()
                || raw_has_empty_query_or_frag
            {
                problems.push((
                    "query_or_fragment".into(),
                    format!("{child_name}: {}", entry.loc),
                ));
            }
            if let Some(prev_file) = seen.get(&entry.loc) {
                problems.push((
                    "duplicate".into(),
                    format!("{} in {prev_file} and {child_name}", entry.loc),
                ));
            } else {
                seen.insert(entry.loc, child_name.clone());
            }
        }
    }

    if require_sitemap_xml_copy {
        let root_map = dist_path.join("sitemap.xml");
        let matches = fs::read(&root_map)
            .map(|b| b == index_bytes)
            .unwrap_or(false);
        if !matches {
            problems.push((
                "sitemap_xml_not_index_copy".into(),
                "sitemap.xml missing or differs from sitemap-index.xml".into(),
            ));
        }
    }

    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (pkind, detail) in &problems {
        grouped.entry(pkind.clone()).or_default().push(detail.clone());
    }

    let mut problems_obj = serde_json::Map::new();
    for (k, v) in grouped {
        let examples: Vec<String> = v.iter().take(10).cloned().collect();
        problems_obj.insert(k, json!({ "count": v.len(), "examples": examples }));
    }

    json!({
        "ok": problems.is_empty(),
        "dist": dist_path.display().to_string(),
        "host": clean_host,
        "sitemaps": files_summary,
        "total_urls": seen.len(),
        "problem_count": problems.len(),
        "problems": Value::Object(problems_obj),
    })
}

pub fn tool_aeo_query_readonly_view(ctx: &ToolContext, view: &str, limit: usize) -> Value {
    match ctx.db.query_view(view, limit) {
        Ok(res) => res,
        Err(e) => json!({ "ok": false, "error": e }),
    }
}
