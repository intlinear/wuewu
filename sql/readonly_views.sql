-- Read-only SQLite AEO & Directory Analytics Views for directory-aeo-mcp (wuewu-mcp)
-- Enforced with PRAGMA query_only = ON; zero write mutations inside MCP query execution.

CREATE TABLE IF NOT EXISTS listings (
    slug TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    canonical_url TEXT NOT NULL UNIQUE,
    state_code TEXT NOT NULL,
    category TEXT NOT NULL,
    citable_summary TEXT NOT NULL,
    verified_source_url TEXT,
    has_jsonld INTEGER NOT NULL DEFAULT 1,
    lastmod TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sitemap_urls (
    loc TEXT PRIMARY KEY,
    sitemap_file TEXT NOT NULL,
    lastmod TEXT,
    http_status INTEGER NOT NULL DEFAULT 200,
    trailing_slash_ok INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS gsc_page_metrics (
    page_url TEXT NOT NULL,
    window_end TEXT NOT NULL,
    clicks INTEGER NOT NULL DEFAULT 0,
    impressions INTEGER NOT NULL DEFAULT 0,
    ctr REAL NOT NULL DEFAULT 0.0,
    avg_position REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (page_url, window_end)
);

CREATE TABLE IF NOT EXISTS answer_engine_crawls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    crawled_at TEXT NOT NULL,
    bot_agent TEXT NOT NULL, -- e.g. 'OAI-SearchBot', 'Elmo', 'ClaudeBot', 'PerplexityBot', 'Googlebot'
    page_url TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    cited_in_answer INTEGER NOT NULL DEFAULT 0
);

CREATE VIEW IF NOT EXISTS v_directory_listings_aeo AS
SELECT
    l.slug,
    l.title,
    l.canonical_url,
    l.state_code,
    l.category,
    LENGTH(l.citable_summary) AS summary_chars,
    CASE WHEN l.verified_source_url IS NOT NULL AND l.verified_source_url <> '' THEN 1 ELSE 0 END AS has_verified_citation,
    l.has_jsonld,
    l.lastmod
FROM listings l;

CREATE VIEW IF NOT EXISTS v_sitemap_coverage AS
SELECT
    s.sitemap_file,
    COUNT(*) AS url_count,
    SUM(CASE WHEN s.http_status = 200 AND s.trailing_slash_ok = 1 THEN 1 ELSE 0 END) AS healthy_urls,
    MIN(s.lastmod) AS lastmod_min,
    MAX(s.lastmod) AS lastmod_max
FROM sitemap_urls s
GROUP BY s.sitemap_file;

CREATE VIEW IF NOT EXISTS v_gsc_page_lift AS
SELECT
    g.page_url,
    g.window_end,
    g.clicks,
    g.impressions,
    ROUND(g.ctr, 4) AS ctr,
    ROUND(g.avg_position, 2) AS avg_position
FROM gsc_page_metrics g
ORDER BY g.impressions DESC, g.clicks DESC;

CREATE VIEW IF NOT EXISTS v_answer_engine_crawls AS
SELECT
    a.bot_agent,
    a.page_url,
    COUNT(*) AS crawl_hits,
    SUM(CASE WHEN a.http_status = 200 THEN 1 ELSE 0 END) AS ok_hits,
    SUM(a.cited_in_answer) AS verified_citations,
    MAX(a.crawled_at) AS last_seen_at
FROM answer_engine_crawls a
GROUP BY a.bot_agent, a.page_url
ORDER BY verified_citations DESC, crawl_hits DESC;
