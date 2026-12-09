use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};

pub const READONLY_SCHEMA_SQL: &str = include_str!("../sql/readonly_views.sql");

pub const ALLOWED_VIEWS: &[&str] = &[
    "v_directory_listings_aeo",
    "v_sitemap_coverage",
    "v_gsc_page_lift",
    "v_answer_engine_crawls",
];

#[derive(Clone, Debug, Default)]
pub struct ReadonlyDbConfig {
    pub db_path: Option<PathBuf>,
}

impl ReadonlyDbConfig {
    pub fn open_connection(&self) -> Result<Connection, String> {
        match &self.db_path {
            Some(path) => open_readonly_file(path),
            None => open_ephemeral_readonly_memory(),
        }
    }

    pub fn query_view(&self, view_name: &str, limit: usize) -> Result<Value, String> {
        let trimmed = view_name.trim();
        if !ALLOWED_VIEWS.contains(&trimmed) {
            return Err(format!(
                "Unsupported view {trimmed:?}; allowed read-only views: {ALLOWED_VIEWS:?}"
            ));
        }
        if !(1..=1_000).contains(&limit) {
            return Err("limit must be between 1 and 1000.".to_string());
        }

        let conn = self.open_connection()?;
        let query_only: i64 = conn
            .query_row("PRAGMA query_only;", [], |r| r.get(0))
            .map_err(|e| format!("Failed to verify PRAGMA query_only: {e}"))?;
        if query_only != 1 {
            return Err("Security invariant violated: SQLite connection is not query_only.".into());
        }

        // `trimmed` is strictly validated against the static ALLOWED_VIEWS slice above.
        let sql = format!("SELECT * FROM {trimmed} LIMIT ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("Failed to prepare read-only view query: {e}"))?;
        let col_names: Vec<String> = stmt.column_names().map(ToOwned::to_owned).collect();

        let mut rows_iter = stmt
            .query([limit as i64])
            .map_err(|e| format!("Failed to execute read-only view query: {e}"))?;

        let mut rows = Vec::new();
        while let Some(row) = rows_iter
            .next()
            .map_err(|e| format!("Row fetch error: {e}"))?
        {
            let mut obj = Map::with_capacity(col_names.len());
            for (idx, name) in col_names.iter().enumerate() {
                let val_ref = row
                    .get_ref(idx)
                    .map_err(|e| format!("Column read error at {name}: {e}"))?;
                let json_val = match val_ref {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(i) => json!(i),
                    ValueRef::Real(f) => json!(f),
                    ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(b) => Value::String(format!("<blob:{} bytes>", b.len())),
                };
                obj.insert(name.clone(), json_val);
            }
            rows.push(Value::Object(obj));
        }

        Ok(json!({
            "ok": true,
            "view": trimmed,
            "query_only": true,
            "row_count": rows.len(),
            "rows": rows,
        }))
    }
}

pub fn open_readonly_file(path: &Path) -> Result<Connection, String> {
    if !path.exists() {
        return Err(format!("SQLite database file not found: {}", path.display()));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| format!("Failed to open SQLite DB in read-only mode: {e}"))?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|e| format!("Failed to enforce PRAGMA query_only: {e}"))?;
    Ok(conn)
}

pub fn open_ephemeral_readonly_memory() -> Result<Connection, String> {
    let conn = Connection::open_in_memory()
        .map_err(|e| format!("Failed to open in-memory SQLite DB: {e}"))?;
    conn.execute_batch(READONLY_SCHEMA_SQL)
        .map_err(|e| format!("Failed to initialize read-only views schema: {e}"))?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|e| format!("Failed to lock in-memory SQLite DB to query_only: {e}"))?;
    Ok(conn)
}
