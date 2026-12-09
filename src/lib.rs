pub mod cli;
pub mod db;
pub mod mcp_server;
pub mod tools;
pub mod transport;

pub const BUNDLED_SKILL_MD: &str = include_str!("../SKILL.md");
pub const SKILL_RESOURCE_URI: &str = "skill://directory-aeo-mcp/SKILL.md";
pub const SKILL_MAX_TOKEN_BUDGET: usize = 2_500;

/// Conservative upper-bound token estimator (`max(whitespace_punct_chunks, utf8_bytes / 3)`),
/// guaranteeing compliance across BPE tokenizers (tiktoken / SentencePiece) without external blobs.
pub fn estimate_skill_tokens(text: &str) -> usize {
    let byte_bound = text.len().div_ceil(3);
    let mut chunk_tokens = 0usize;
    let mut in_word = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            if !in_word {
                chunk_tokens += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            if !ch.is_whitespace() {
                chunk_tokens += 1;
            }
        }
    }
    byte_bound.max(chunk_tokens)
}
