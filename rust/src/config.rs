// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! `kernel.Config`, found as the Java kernel's `Bootstrap.resolveConfig` finds it: `--config`/`-c <path>`, else
//! `BOOTSTRAP_CONFIG`, else `config.yaml`, `config.json` or `config.toml` in the working directory; then defaults
//! and validation. The Java kernel's env-var overlay (`Helpers.configFromEnvVar`) is not read yet.

use std::error::Error;
use std::path::{Path, PathBuf};

use kernel_model::types::services::kernel::{config_defaults, config_from_bytes, Config};

/// The diskstore base when `Config.disk_dir` is empty, as the Java kernel's `IdentitySnapshot`.
const DEFAULT_DISK_DIR: &str = "/var/lib/kernel";

pub fn load(args: &[String]) -> Result<Config, Box<dyn Error>> {
    let path = config_path(args, std::env::var("BOOTSTRAP_CONFIG").ok())
        .ok_or("no config found: provide --config <path>, set BOOTSTRAP_CONFIG or place config.yaml in the working directory")?;
    let data =
        std::fs::read(&path).map_err(|e| format!("reading config file {}: {e}", path.display()))?;
    let mut cfg = config_from_bytes(&data)
        .map_err(|e| format!("parsing config file {}: {e}", path.display()))?;
    config_defaults(&mut cfg);
    cfg.validate().map_err(|e| format!("invalid config: {e}"))?;
    Ok(cfg)
}

fn config_path(args: &[String], env: Option<String>) -> Option<PathBuf> {
    if let Some(i) = args.iter().position(|a| a == "--config" || a == "-c") {
        if let Some(path) = args.get(i + 1) {
            return Some(PathBuf::from(path));
        }
    }
    if let Some(path) = env.filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    ["config.yaml", "config.json", "config.toml"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

/// The snapshot's base directory.
pub fn disk_dir(cfg: &Config) -> &Path {
    Path::new(if cfg.disk_dir.is_empty() {
        DEFAULT_DISK_DIR
    } else {
        &cfg.disk_dir
    })
}

/// The gRPC listen address, `Config.listener`.
pub fn listen_addr(cfg: &Config) -> String {
    let listener = cfg.listener.clone().unwrap_or_default();
    format!("{}:{}", listener.host, listener.port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_flag_wins_over_the_env() {
        assert_eq!(
            config_path(
                &args(&["kernel", "--config", "/etc/kernel.yaml"]),
                Some("/env.yaml".into())
            ),
            Some(PathBuf::from("/etc/kernel.yaml"))
        );
        assert_eq!(
            config_path(&args(&["kernel", "-c", "/etc/kernel.yaml"]), None),
            Some(PathBuf::from("/etc/kernel.yaml"))
        );
    }

    #[test]
    fn the_env_names_the_file_without_a_flag() {
        assert_eq!(
            config_path(&args(&["kernel"]), Some("/env.yaml".into())),
            Some(PathBuf::from("/env.yaml"))
        );
    }

    #[test]
    fn a_config_takes_the_java_kernels_defaults() {
        let mut cfg = config_from_bytes(b"{}").unwrap();
        config_defaults(&mut cfg);
        assert_eq!(listen_addr(&cfg), "0.0.0.0:5000");
        assert_eq!(disk_dir(&cfg), Path::new("data/kernel"));
    }
}
