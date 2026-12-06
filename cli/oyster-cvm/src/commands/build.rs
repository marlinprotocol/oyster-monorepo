use crate::types::{Dependency, Platform};
use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use tracing::info;

/// Build enclave image
#[derive(Args)]
pub struct BuildArgs {
    /// Platform (amd64 or arm64)
    #[arg(short, long)]
    platform: Platform,

    /// Path to docker-compose.yml file
    #[arg(short = 'c', long)]
    docker_compose: String,

    /// List of Docker image .tar file paths
    #[arg(short = 'i', long, default_value = "")]
    docker_images: Vec<String>,

    /// Output folder name
    #[arg(short, long, default_value = "result")]
    output: String,

    /// Git commit reference for oyster-monorepo
    #[arg(
            short = 'r',
            long,
            default_value = "oyster-cvm-v5.2.0" // the release tag with this version's docker-enclave SDK
        )]
    commit_ref: String,
}

pub fn build_oyster_image(args: BuildArgs) -> Result<()> {
    info!("Building oyster-cvm image with:");
    info!("  Platform: {}", args.platform.as_str());
    info!("  Docker compose: {}", args.docker_compose);
    info!("  Commit ref: {}", args.commit_ref);

    let platform = args.platform;

    let images: Vec<&String> = args
        .docker_images
        .iter()
        .filter(|i| !i.is_empty())
        .collect();
    if !images.is_empty() {
        info!(
            "  Docker images: {}",
            images
                .iter()
                .map(|i| i.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }

    let compose = nix_path(&args.docker_compose, "docker-compose file")?;
    let images = images
        .iter()
        .map(|image| nix_path(image, "Docker image"))
        .collect::<Result<Vec<_>>>()?
        .join(" ");

    let nix_expr = format!(
        r#"((builtins.getFlake "github:marlinprotocol/oyster-monorepo/{}").packages.{}.musl.sdks.docker-enclave.override {{compose={};dockerImages=[{}];}}).default"#,
        args.commit_ref,
        platform.nix_arch(),
        compose,
        images
    );

    // TODO: Have to explicitly fill in the cache here to make it work
    // See if there is a better way
    let mut cmd = Command::new("nix")
        .args([
            "build",
            "--impure",
            "--option",
            "substituters",
            "https://cache.nixos.org https://oyster.cachix.org",
            "--option",
            "trusted-public-keys",
            "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY= oyster.cachix.org-1:QEXLEQvMA7jPLn4VZWVk9vbtypkXhwZknX+kFgDpYQY=",
            "--system",
            platform.nix_arch(),
            "--expr",
            &nix_expr,
            "-vL",
            "--out-link",
            &args.output,
        ])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                anyhow!(
                    "Nix was not found. Building an image needs Nix, install it from {} and check with `oyster-cvm doctor --check-nix`",
                    Dependency::Nix.install_url()
                )
            } else {
                anyhow!(err).context("Failed to execute Nix build command")
            }
        })?;

    let stdout = cmd.stdout.take().unwrap();
    let stdout_reader = BufReader::new(stdout);

    // Stream nix output through tracing with .context()?
    for line_result in stdout_reader.lines() {
        let line = line_result.context("Failed to read line from stdout")?;
        info!(target: "nix", "{}", line);
    }

    // the output is streamed above, the exit status says whether the build worked
    let status = cmd.wait().context("Failed to wait for the Nix build")?;
    check_build_status(status.success(), &status.to_string())?;

    info!("Build finished");

    Ok(())
}

/// A Nix expression for a file on this machine.
/// The path is made absolute, since Nix reads a bare name such as docker-compose.yml as a
/// variable, and written as a string so that any character in it is kept.
fn nix_path(path: &str, what: &str) -> Result<String> {
    let absolute =
        std::fs::canonicalize(path).with_context(|| format!("Cannot read the {what} {path}"))?;
    let absolute = absolute
        .to_str()
        .ok_or_else(|| anyhow!("The path of the {what} {path} is not valid UTF-8"))?;
    Ok(format!("(/. + \"{}\")", nix_string_escape(absolute)))
}

fn nix_string_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${")
}

fn check_build_status(success: bool, status: &str) -> Result<()> {
    if !success {
        bail!("Nix build failed ({status}), no image was built. See the Nix output above");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_nix_build_is_an_error() {
        assert!(check_build_status(true, "exit status: 0").is_ok());
        let err = check_build_status(false, "exit status: 1").unwrap_err();
        assert!(err.to_string().contains("exit status: 1"));
    }

    #[test]
    fn bare_file_name_becomes_an_absolute_nix_path() {
        // cargo runs tests in the package directory, which has a Cargo.toml
        let expected = std::fs::canonicalize("Cargo.toml").unwrap();
        assert_eq!(
            nix_path("Cargo.toml", "docker-compose file").unwrap(),
            format!("(/. + \"{}\")", expected.display())
        );
    }

    #[test]
    fn missing_file_is_an_error() {
        let err = nix_path("/does/not/exist.yml", "docker-compose file").unwrap_err();
        assert!(err.to_string().contains("/does/not/exist.yml"));
    }

    #[test]
    fn nix_string_is_escaped() {
        assert_eq!(
            nix_string_escape(r#"/a "b" ${c} \d"#),
            r#"/a \"b\" \${c} \\d"#
        );
    }
}
