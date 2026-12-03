use std::fs;

use alloy::{
    primitives::{Address, B256},
    signers::{
        SignerSync,
        k256::sha2::{Digest, Sha256},
    },
    sol,
    sol_types::{SolStruct, eip712_domain},
};
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use crate::{args::wallet::WalletArgs, deployment::evm::parse_private_key};

sol! {
    struct OperatorTermsEntry {
        address operator;
        string termsVersion;
        string termsUrl;
        bytes32 termsSha256;
        uint64 effectiveAt;
    }
}

/// Operator terms commands
#[derive(Parser)]
pub struct TermsArgs {
    #[command(subcommand)]
    terms_cmd: TermsCommands,
}

#[derive(Subcommand, Debug)]
enum TermsCommands {
    /// Sign a version of your operator terms with the provider key and print the
    /// entry for the control plane terms file
    Sign(TermsSignArgs),
}

#[derive(Args, Debug)]
struct TermsSignArgs {
    /// Provider wallet
    #[command(flatten)]
    wallet: WalletArgs,

    /// URL the terms document is served at
    #[arg(long)]
    terms_url: String,

    /// Version label, e.g. 2
    #[arg(long)]
    terms_version: String,

    /// Unix time from which this version is in effect
    #[arg(long)]
    effective_at: u64,

    /// Local copy of the document to hash instead of fetching the URL,
    /// it must be byte for byte what the URL serves
    #[arg(long)]
    document: Option<String>,

    /// Provider address registered on the market, defaults to the wallet address,
    /// set it when the provider is a contract which accepts the wallet's signatures
    #[arg(long)]
    operator: Option<String>,

    /// Chain id of the signing domain
    #[arg(long, default_value_t = 42161)]
    chain_id: u64,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
struct TermsEntry {
    version: String,
    url: String,
    sha256: String,
    effective_at: u64,
    signature: String,
}

pub async fn terms(args: TermsArgs) -> Result<()> {
    match args.terms_cmd {
        TermsCommands::Sign(args) => terms_sign(args).await,
    }
}

async fn terms_sign(args: TermsSignArgs) -> Result<()> {
    if !args.terms_url.starts_with("https://") && !args.terms_url.starts_with("http://") {
        bail!("Terms URL must be http or https");
    }
    if args.terms_version.is_empty() || args.terms_version.len() > 64 {
        bail!("Terms version must be 1 to 64 characters");
    }

    let signer = parse_private_key(&args.wallet.load_required()?)?;

    let document = match &args.document {
        Some(path) => fs::read(path).context("Failed to read the terms document")?,
        None => {
            let res = reqwest::get(&args.terms_url)
                .await
                .context("Failed to fetch the terms document")?;
            if !res.status().is_success() {
                bail!("Failed to fetch the terms document: HTTP {}", res.status());
            }
            res.bytes()
                .await
                .context("Failed to read the terms document")?
                .to_vec()
        }
    };

    let operator = match &args.operator {
        Some(operator) => operator.parse().context("Invalid operator address")?,
        None => signer.address(),
    };

    let entry = sign_entry(
        &signer,
        operator,
        &args.terms_version,
        &args.terms_url,
        &document,
        args.effective_at,
        args.chain_id,
    )?;

    println!("{}", serde_json::to_string_pretty(&entry)?);

    Ok(())
}

fn sign_entry(
    signer: &impl SignerSync,
    operator: Address,
    version: &str,
    url: &str,
    document: &[u8],
    effective_at: u64,
    chain_id: u64,
) -> Result<TermsEntry> {
    let sha256 = B256::from_slice(&Sha256::digest(document));

    let domain = eip712_domain! {
        name: "Oyster Operator Terms",
        version: "1",
        chain_id: chain_id,
    };
    let message = OperatorTermsEntry {
        operator,
        termsVersion: version.into(),
        termsUrl: url.into(),
        termsSha256: sha256,
        effectiveAt: effective_at,
    };
    let digest = message.eip712_signing_hash(&domain);
    let signature = signer
        .sign_hash_sync(&digest)
        .context("Failed to sign the terms entry")?;

    Ok(TermsEntry {
        version: version.into(),
        url: url.into(),
        sha256: sha256.to_string(),
        effective_at,
        signature: alloy::hex::encode_prefixed(signature.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // reference values computed with ethers v6 (Wallet.signTypedData), the same vectors
    // are checked by the control plane
    #[test]
    fn signs_like_ethers() {
        let signer =
            parse_private_key("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
                .unwrap();
        assert_eq!(
            signer.address().to_string(),
            "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"
        );

        let cases = [
            (
                42161,
                "0x31f115d2f4d878fe2dbf3ab21a45a35b35e42896769c23df7c727a2192b8af2a770438c47b0264a98e2f87afee4bda1315749f28d07a8790ae506f732c19c4e91c",
            ),
            (
                31337,
                "0xa0d4dac0ac56effdcec0d5b0c8ff3b6f60b1de26ac0f6c4de64d3b4fcb2c4af56eb2971879150e63679a04a6281940e692af00cc3daaaf87ed2b25262f80f3551b",
            ),
        ];
        for (chain_id, signature) in cases {
            let entry = sign_entry(
                &signer,
                signer.address(),
                "2",
                "https://example.com/terms-v2.txt",
                b"operator terms v2\n",
                1798600000,
                chain_id,
            )
            .unwrap();
            assert_eq!(
                entry,
                TermsEntry {
                    version: "2".into(),
                    url: "https://example.com/terms-v2.txt".into(),
                    sha256: "0xa6b36962cd021e1ea93e3aaf44331583ca18e59cd7163c0a7f3705e7ca6d1930"
                        .into(),
                    effective_at: 1798600000,
                    signature: signature.into(),
                }
            );
        }
    }

    #[test]
    fn entry_json_matches_terms_file_format() {
        let entry = TermsEntry {
            version: "1".into(),
            url: "https://example.com/v1.txt".into(),
            sha256: "0x00".into(),
            effective_at: 5,
            signature: "0x01".into(),
        };
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            serde_json::json!({
                "version": "1",
                "url": "https://example.com/v1.txt",
                "sha256": "0x00",
                "effectiveAt": 5,
                "signature": "0x01",
            })
        );
    }
}
