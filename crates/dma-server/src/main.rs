use clap::Parser;
use dma_server::{build_router, AppState};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "android-dma-server",
    version,
    about = "Loopback OpenAPI 3.1 REST server for Android DMA Workbench (lilyco-webview)"
)]
struct Args {
    /// Loopback bind address (default: 127.0.0.1:8742).
    #[arg(long, env = "DMA_BIND", default_value = "127.0.0.1:8742")]
    bind: SocketAddr,
    /// Optional built web frontend directory to serve at `/`.
    #[arg(long, env = "DMA_STATIC_DIR", default_value = "web/dist")]
    static_dir: PathBuf,
    /// Optional externalized bilingual i18n TOML path.
    #[arg(long, env = "DMA_I18N_PATH", default_value = "config/i18n.toml")]
    i18n_path: PathBuf,
    /// Name the process leader `LS` at startup so `lsdriver.c` ConnectThread finds
    /// this server when `/api/kernel/*` opens the shared mapping from a worker thread.
    #[arg(long, env = "DMA_KERNEL_HANDSHAKE", default_value_t = false)]
    kernel_handshake: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.kernel_handshake {
        dma_kernel::set_current_thread_comm("LS")
            .map_err(|e| format!("failed to set process comm to LS: {e}"))?;
        eprintln!("kernel handshake enabled: process comm set to LS");
    }
    if !args.bind.ip().is_loopback() {
        return Err("android-dma-server only binds to loopback addresses (127.0.0.1 / ::1)".into());
    }
    let state = AppState {
        i18n_path: Some(args.i18n_path),
        ..AppState::default()
    };
    let app = build_router(state, Some(args.static_dir));
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    let local_addr = listener.local_addr()?;
    eprintln!("android-dma-server listening on http://{local_addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
