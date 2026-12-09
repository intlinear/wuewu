---
name: directory-aeo-mcp
description: Stateless SEO and Answer-Engine Optimization (AEO) MCP server (`wuewu-mcp` / `wuewu`) providing Google Search Console analytics, IndexNow submission and key verification, deterministic XML sitemap validation, and read-only SQLite AEO telemetry views over `stdio` or Streamable HTTP (`https://mcp.wuewu.io/v1/mcp`).
---

# directory-aeo-mcp (`wuewu-mcp`)

Stateless Rust Model Context Protocol (MCP `2026-07-28`) gateway for static directory portfolios and Answer-Engine Optimization (AEO). Contains zero embedded LLM loops and reads zero plaintext secret files from disk.

## Transports

1. **Local Stdio (`<5 ms` cold boot):**
   ```bash
   wuewu-mcp stdio --db /path/to/readonly_aeo.sqlite
   ```
2. **Cloud Run Streamable HTTP Gateway (`~10-15 MB` RSS):**
   ```bash
   wuewu-mcp serve --port 8080 --db /path/to/readonly_aeo.sqlite
   ```
   - MCP JSON-RPC endpoint: `POST https://mcp.wuewu.io/v1/mcp` (`Authorization: Bearer <WUEWU_MCP_API_KEY>`)
   - Health probe: `GET /healthz`

## In-Memory Credential Contract

Credentials are read strictly from process environment variables injected at launch (never `.env*` or `.credentials.json` files):
- `WUEWU_MCP_API_KEY`: Bearer token required by `serve` mode (`POST /v1/mcp`). Optional `WUEWU_ACCOUNT_TYPE` (e.g. `dogfood_internal` or `public_tier`).
- `GSC_ACCESS_TOKEN` or (`GSC_CLIENT_ID`, `GSC_CLIENT_SECRET`, `GSC_REFRESH_TOKEN`): OAuth2 credentials for Google Search Console APIs.
- `INDEXNOW_KEY`: 8–128 character `[A-Za-z0-9-]` IndexNow verification key.

## MCP Tools

| Tool | Purpose | Key Arguments |
|---|---|---|
| `seo_aeo_runtime_status` | Verify transport mode, SQLite read-only status, and in-memory credential readiness without exposing secret values. | _(none)_ |
| `sitemap_parse` | Parse a local XML sitemap, built `dist/` directory, or remote `https://` sitemap (blocks `<!DOCTYPE` / `<!ENTITY` XXE). | `source`, `max_urls` (1..50000) |
| `sitemap_validate` | Audit `dist/sitemap-index.xml`, child `<urlset>` files, `https://` host match, trailing slashes, duplicates, 50k cap, non-future `YYYY-MM-DD` `lastmod`, and `sitemap.xml` byte parity. | `dist_dir`, `expected_host`, `require_trailing_slash`, `require_sitemap_xml_copy` |
| `indexnow_verify_key` | Verify `INDEXNOW_KEY` format, optional `dist/<key>.txt`, and optional `https://<host>/<key>.txt` using a 12-char SHA-256 fingerprint. | `host`, `dist_dir`, `check_remote` |
| `indexnow_submit` | Batch-submit `https://` URLs (up to 10,000 per request) from an explicit list or `dist/` sitemaps to IndexNow endpoints. | `urls`, `dist_dir`, `endpoints`, `dry_run` |
| `gsc_list_sites` | List Google Search Console properties visible to the in-memory OAuth token. | _(none)_ |
| `gsc_list_sitemaps` | List submitted sitemaps and indexing counts for a GSC property. | `site_url` |
| `gsc_submit_sitemap` | Submit an `https://` sitemap URL to Google Search Console. | `site_url`, `sitemap_url` |
| `gsc_search_analytics` | Query GSC Search Analytics (`clicks`, `impressions`, `ctr`, `position`) across `query`, `page`, `country`, `device`, `searchAppearance`, or `date`. | `site_url`, `days` (1..540), `dimensions`, `row_limit` (1..25000) |
| `gsc_inspect_url` | Inspect canonical indexing state of an `https://` URL via GSC URL Inspection API. | `site_url`, `inspection_url` |
| `aeo_query_readonly_view` | Query pre-defined read-only SQLite AEO views (`PRAGMA query_only = ON`) for GSC lift and `OAI-SearchBot` / `Elmo` citation telemetry. | `view` (`v_directory_listings_aeo`, `v_sitemap_coverage`, `v_gsc_page_lift`, `v_answer_engine_crawls`), `limit` (1..1000) |

## Recommended Agent Workflow

1. Call `seo_aeo_runtime_status` first to confirm transport health and which credentials are loaded in memory.
2. Before deploying static directory updates, run `sitemap_validate` against `dist/` and require `problem_count == 0` and `ok == true`.
3. Verify IndexNow ownership via `indexnow_verify_key` (`dry_run: true` on `indexnow_submit` first, then live batch submission after production deploy).
4. Track search and answer-engine lift weekly by combining `gsc_search_analytics` (`dimensions: ["page", "query"]`) with `aeo_query_readonly_view` (`view: "v_answer_engine_crawls"` for `OAI-SearchBot` and `Elmo` citations).
