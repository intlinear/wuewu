# directory-aeo-mcp (`wuewu-mcp`)

Open-core, stateless Rust MCP (`2026-07-28` JSON-RPC) server for static directory SEO and Answer-Engine Optimization (AEO).

## Architecture & Guarantees
- **Dual Transport:**
  - `wuewu-mcp stdio` (`wuewu stdio`): `<5 ms` local JSON-RPC 2.0 stdio transport (`cargo-dist` compatible).
  - `wuewu-mcp serve --port 8080` (`wuewu serve --port 8080`): `~10–15 MB` RAM `axum` Streamable HTTP + SSE Cloud Run gateway backing `https://mcp.wuewu.io/v1/mcp`.
- **Stateless & Boring:** Built strictly on `tokio`, `rmcp`, `axum`, `serde_json`, `rusqlite` (bundled SQLite), and `reqwest` (`rustls-tls`). Zero heavy C++ FFI crates and zero embedded LLM orchestration loops.
- **Read-Only SQLite Views:** Enforces `PRAGMA query_only = ON` across `sql/readonly_views.sql` (`v_directory_listings_aeo`, `v_sitemap_coverage`, `v_gsc_page_lift`, `v_answer_engine_crawls`).
- **Memory-Only Secrets:** Never reads `.env*` or disk credential files; expects OAuth, IndexNow, and Bearer tokens strictly via in-memory environment variables.
- **Bundled Skill Budget:** Ships [`SKILL.md`](./SKILL.md) guaranteed `<= 2,500` tokens (verified by `cargo test`).
