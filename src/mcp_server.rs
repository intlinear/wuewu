use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        InitializeResult, JsonObject, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
        ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
        Resource, ResourceContents, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde_json::{Value, json};

use crate::{
    BUNDLED_SKILL_MD, SKILL_RESOURCE_URI,
    db::ALLOWED_VIEWS,
    tools::{
        ToolContext, tool_aeo_query_readonly_view, tool_gsc_inspect_url, tool_gsc_list_sitemaps,
        tool_gsc_list_sites, tool_gsc_search_analytics, tool_gsc_submit_sitemap,
        tool_indexnow_submit, tool_indexnow_verify_key, tool_seo_aeo_runtime_status,
        tool_sitemap_parse, tool_sitemap_validate,
    },
};

#[derive(Clone, Debug)]
pub struct DirectoryAeoMcpServer {
    pub ctx: Arc<ToolContext>,
}

impl DirectoryAeoMcpServer {
    pub fn new(ctx: ToolContext) -> Self {
        Self { ctx: Arc::new(ctx) }
    }

    pub fn tool_definitions() -> Vec<Tool> {
        vec![
            make_tool(
                "seo_aeo_runtime_status",
                "Check in-memory credential readiness, transport mode, and SQLite read-only view hygiene (never exposes secret values).",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "gsc_list_sites",
                "List Google Search Console properties accessible to the in-memory OAuth identity.",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "gsc_list_sitemaps",
                "List submitted sitemaps and indexing status in Google Search Console for a site property.",
                json!({
                    "type": "object",
                    "properties": {
                        "site_url": { "type": "string", "description": "GSC site property URL or sc-domain:..." }
                    },
                    "required": ["site_url"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "gsc_submit_sitemap",
                "Submit an https:// sitemap URL to Google Search Console for the specified site property.",
                json!({
                    "type": "object",
                    "properties": {
                        "site_url": { "type": "string" },
                        "sitemap_url": { "type": "string" }
                    },
                    "required": ["site_url", "sitemap_url"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "gsc_search_analytics",
                "Query Google Search Console Search Analytics (clicks, impressions, CTR, position).",
                json!({
                    "type": "object",
                    "properties": {
                        "site_url": { "type": "string" },
                        "days": { "type": "integer", "default": 28, "minimum": 1, "maximum": 540 },
                        "dimensions": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "row_limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 25000 }
                    },
                    "required": ["site_url"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "gsc_inspect_url",
                "Inspect a canonical https:// URL via the Google Search Console URL Inspection API.",
                json!({
                    "type": "object",
                    "properties": {
                        "site_url": { "type": "string" },
                        "inspection_url": { "type": "string" }
                    },
                    "required": ["site_url", "inspection_url"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "indexnow_verify_key",
                "Verify IndexNow key format, optional local dist/<key>.txt file, and optional remote https://<host>/<key>.txt without revealing the key.",
                json!({
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "dist_dir": { "type": "string" },
                        "check_remote": { "type": "boolean", "default": false }
                    },
                    "required": ["host"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "indexnow_submit",
                "Submit https:// URLs (from explicit list or built dist/ sitemaps) to IndexNow endpoints in batches of 10,000.",
                json!({
                    "type": "object",
                    "properties": {
                        "urls": { "type": "array", "items": { "type": "string" } },
                        "dist_dir": { "type": "string" },
                        "endpoints": { "type": "array", "items": { "type": "string" } },
                        "dry_run": { "type": "boolean", "default": false }
                    },
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "sitemap_parse",
                "Parse a local sitemap XML file, built dist/ directory, or remote https:// sitemap URL.",
                json!({
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "max_urls": { "type": "integer", "default": 5000, "minimum": 1, "maximum": 50000 }
                    },
                    "required": ["source"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "sitemap_validate",
                "Validate a static site's built sitemaps in dist/ (host match, HTTPS, trailing slashes, duplicates, 50k cap, non-future YYYY-MM-DD lastmod, and sitemap.xml == sitemap-index.xml).",
                json!({
                    "type": "object",
                    "properties": {
                        "dist_dir": { "type": "string" },
                        "expected_host": { "type": "string", "default": "www.rockhoundingdirectory.com" },
                        "require_trailing_slash": { "type": "boolean", "default": true },
                        "require_sitemap_xml_copy": { "type": "boolean", "default": true }
                    },
                    "required": ["dist_dir"],
                    "additionalProperties": false
                }),
            ),
            make_tool(
                "aeo_query_readonly_view",
                "Query pre-defined read-only SQLite AEO analytics views (PRAGMA query_only = ON) for directory listings, sitemap coverage, GSC lift, and OAI-SearchBot / Elmo citations.",
                json!({
                    "type": "object",
                    "properties": {
                        "view": {
                            "type": "string",
                            "enum": ALLOWED_VIEWS
                        },
                        "limit": {
                            "type": "integer",
                            "default": 50,
                            "minimum": 1,
                            "maximum": 1000
                        }
                    },
                    "required": ["view"],
                    "additionalProperties": false
                }),
            ),
        ]
    }

    pub async fn dispatch_tool(
        &self,
        name: &str,
        args: Option<&JsonObject>,
    ) -> Result<Value, McpError> {
        let empty = JsonObject::new();
        let map = args.unwrap_or(&empty);

        let val = match name {
            "seo_aeo_runtime_status" => tool_seo_aeo_runtime_status(&self.ctx),
            "gsc_list_sites" => tool_gsc_list_sites(&self.ctx).await,
            "gsc_list_sitemaps" => {
                let site_url = req_str(map, "site_url")?;
                tool_gsc_list_sitemaps(&self.ctx, site_url).await
            }
            "gsc_submit_sitemap" => {
                let site_url = req_str(map, "site_url")?;
                let sitemap_url = req_str(map, "sitemap_url")?;
                tool_gsc_submit_sitemap(&self.ctx, site_url, sitemap_url).await
            }
            "gsc_search_analytics" => {
                let site_url = req_str(map, "site_url")?;
                let days = opt_i64(map, "days", 28)?;
                let row_limit = opt_i64(map, "row_limit", 100)?;
                let dimensions = opt_str_vec(map, "dimensions")?;
                tool_gsc_search_analytics(&self.ctx, site_url, days, dimensions, row_limit).await
            }
            "gsc_inspect_url" => {
                let site_url = req_str(map, "site_url")?;
                let inspection_url = req_str(map, "inspection_url")?;
                tool_gsc_inspect_url(&self.ctx, site_url, inspection_url).await
            }
            "indexnow_verify_key" => {
                let host = req_str(map, "host")?;
                let dist_dir = opt_str(map, "dist_dir")?;
                let check_remote = opt_bool(map, "check_remote", false)?;
                tool_indexnow_verify_key(&self.ctx, host, dist_dir, check_remote).await
            }
            "indexnow_submit" => {
                let urls = opt_str_vec(map, "urls")?;
                let dist_dir = opt_str(map, "dist_dir")?;
                let endpoints = opt_str_vec(map, "endpoints")?;
                let dry_run = opt_bool(map, "dry_run", false)?;
                tool_indexnow_submit(&self.ctx, urls, dist_dir, endpoints, dry_run).await
            }
            "sitemap_parse" => {
                let source = req_str(map, "source")?;
                let max_urls = opt_i64(map, "max_urls", 5000)? as usize;
                tool_sitemap_parse(&self.ctx, source, max_urls).await
            }
            "sitemap_validate" => {
                let dist_dir = req_str(map, "dist_dir")?;
                let expected_host =
                    opt_str(map, "expected_host")?.unwrap_or("www.rockhoundingdirectory.com");
                let require_trailing_slash = opt_bool(map, "require_trailing_slash", true)?;
                let require_sitemap_xml_copy = opt_bool(map, "require_sitemap_xml_copy", true)?;
                tool_sitemap_validate(
                    dist_dir,
                    expected_host,
                    require_trailing_slash,
                    require_sitemap_xml_copy,
                )
            }
            "aeo_query_readonly_view" => {
                let view = req_str(map, "view")?;
                let limit = opt_i64(map, "limit", 50)? as usize;
                tool_aeo_query_readonly_view(&self.ctx, view, limit)
            }
            unknown => {
                return Err(McpError::invalid_params(
                    format!("Unknown tool: {unknown}"),
                    None,
                ));
            }
        };
        Ok(val)
    }
}

fn make_tool(name: &'static str, description: &'static str, schema: Value) -> Tool {
    let schema_obj = match schema {
        Value::Object(m) => m,
        _ => JsonObject::new(),
    };
    Tool::new(name, description, Arc::new(schema_obj))
}

fn req_str<'a>(map: &'a JsonObject, key: &str) -> Result<&'a str, McpError> {
    map.get(key).and_then(Value::as_str).ok_or_else(|| {
        McpError::invalid_params(format!("Missing required string parameter `{key}`"), None)
    })
}

fn opt_str<'a>(map: &'a JsonObject, key: &str) -> Result<Option<&'a str>, McpError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        _ => Err(McpError::invalid_params(
            format!("Parameter `{key}` must be a string"),
            None,
        )),
    }
}

fn opt_bool(map: &JsonObject, key: &str, default: bool) -> Result<bool, McpError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(McpError::invalid_params(
            format!("Parameter `{key}` must be a boolean"),
            None,
        )),
    }
}

fn opt_i64(map: &JsonObject, key: &str, default: i64) -> Result<i64, McpError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
            McpError::invalid_params(format!("Parameter `{key}` must be an integer"), None)
        }),
        _ => Err(McpError::invalid_params(
            format!("Parameter `{key}` must be an integer"),
            None,
        )),
    }
}

fn opt_str_vec(map: &JsonObject, key: &str) -> Result<Option<Vec<String>>, McpError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    McpError::invalid_params(
                        format!("Parameter `{key}` must be an array of strings"),
                        None,
                    )
                })?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        _ => Err(McpError::invalid_params(
            format!("Parameter `{key}` must be an array of strings"),
            None,
        )),
    }
}

impl ServerHandler for DirectoryAeoMcpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        let mut cfg = InitializeResult::new(capabilities).with_instructions(
            "Stateless SEO & Answer-Engine Optimization (AEO) MCP server (wuewu-mcp). Read skill://directory-aeo-mcp/SKILL.md for tool workflows.",
        );
        cfg.protocol_version = ProtocolVersion::V_2026_07_28;
        cfg.server_info = Implementation::new("directory-aeo-mcp", env!("CARGO_PKG_VERSION"));
        cfg
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: Self::tool_definitions(),
            ..Default::default()
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        Self::tool_definitions()
            .into_iter()
            .find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let payload = self
            .dispatch_tool(&request.name, request.arguments.as_ref())
            .await?;
        let block = ContentBlock::json(&payload)?;
        Ok(CallToolResult::success(vec![block]).into())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let skill_res = Resource::new(SKILL_RESOURCE_URI, "SKILL.md")
            .with_title("directory-aeo-mcp Agent Skill Guide")
            .with_description("Compact (<=2,500 tokens) SEO & AEO MCP workflow guide")
            .with_mime_type("text/markdown");
        Ok(ListResourcesResult {
            resources: vec![skill_res],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if request.uri == SKILL_RESOURCE_URI {
            let mut content = ResourceContents::text(BUNDLED_SKILL_MD, SKILL_RESOURCE_URI);
            if let ResourceContents::TextResourceContents { mime_type, .. } = &mut content {
                *mime_type = Some("text/markdown".to_string());
            }
            Ok(ReadResourceResult::new(vec![content]).into())
        } else {
            Err(McpError::resource_not_found(
                format!("Resource not found: {}", request.uri),
                None,
            ))
        }
    }
}
