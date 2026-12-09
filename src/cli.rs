use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::{
    BUNDLED_SKILL_MD,
    db::ReadonlyDbConfig,
    transport::{HttpGatewayOptions, run_http_server, run_stdio_server},
};

#[derive(Parser, Debug)]
#[command(
    name = "wuewu-mcp",
    version,
    about = "Stateless dual-transport SEO & Answer-Engine Optimization (AEO) MCP server (MCP 2026-07-28)"
)]
struct Cli {
    /// Optional path to a read-only SQLite database backing AEO analytics views
    #[arg(long, global = true, env = "WUEWU_SQLITE_PATH")]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run over local JSON-RPC stdio (<5 ms cold boot)
    Stdio,
    /// Run stateless Streamable HTTP/SSE gateway (e.g. Cloud Run on --port 8080)
    Serve {
        /// Bind address
        #[arg(long, default_value = "0.0.0.0", env = "HOST")]
        host: String,
        /// TCP port (Cloud Run default: 8080)
        #[arg(long, default_value_t = 8080, env = "PORT")]
        port: u16,
        /// Additional allowed Host header values for DNS-rebinding protection
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
        /// Allow unauthenticated HTTP requests (only permitted on loopback hosts)
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,
    },
    /// Print the bundled SKILL.md (<=2,500 tokens) to stdout
    Skill,
}

pub async fn run_from_env() {
    let cli = Cli::parse();
    let db_cfg = ReadonlyDbConfig { db_path: cli.db };

    let result = match cli.command.unwrap_or(Commands::Stdio) {
        Commands::Stdio => run_stdio_server(db_cfg).await,
        Commands::Serve {
            host,
            port,
            allowed_hosts,
            allow_unauthenticated,
        } => {
            let opts = HttpGatewayOptions::from_env_and_args(host, port, db_cfg, allowed_hosts)
                .with_allow_unauthenticated(allow_unauthenticated);
            run_http_server(opts).await
        }
        Commands::Skill => {
            print!("{BUNDLED_SKILL_MD}");
            Ok(())
        }
    };

    if let Err(err) = result {
        eprintln!("[directory-aeo-mcp] fatal: {err}");
        std::process::exit(1);
    }
}
