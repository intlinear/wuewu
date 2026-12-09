#[tokio::main]
async fn main() {
    directory_aeo_mcp::cli::run_from_env().await;
}
