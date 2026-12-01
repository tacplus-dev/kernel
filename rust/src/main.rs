// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;

#[tokio::main]
async fn main() {
    // The chassis's redacting logger, before anything logs: tracing takes one global subscriber per process.
    if let Err(e) = logger::install_bootstrap() {
        eprintln!("FATAL: could not install the redacting logger: {e}");
        std::process::exit(1);
    }
    if let Err(e) = run().await {
        tracing::error!(error = %e, "kernel failed");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let cfg = kernel::config::load(&args)?;

    // A snapshot that exists but cannot be read stops the kernel, as it stops the Java kernel: booting as a cold
    // start would drop every revocation and grant it holds.
    let disk_dir = kernel::config::disk_dir(&cfg);
    let state = match kernel::snapshot::load(disk_dir)? {
        Some(state) => state,
        None => {
            tracing::info!(disk_dir = %disk_dir.display(), "no kernel disk snapshot: cold start, serving no state");
            Default::default()
        }
    };

    let addr = kernel::config::listen_addr(&cfg);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "kernel (rust) serving");
    kernel::serve(listener, state).await?;
    Ok(())
}
