// Operator terms
//
// The operator publishes versions of its terms in a terms file, each entry signed with the
// provider key. Job owners accept a version by signing an EIP-712 message which is posted
// to the control plane and stored in Postgres. The job managers ask a TermsGate whether a
// job may run, see market.rs.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use alloy_primitives::{Address, Bytes, Signature, B256};
use alloy_sol_types::{eip712_domain, sol, Eip712Domain, SolCall, SolStruct};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Row};
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::market::validate_image_url;

pub const DOMAIN_NAME: &str = "Oyster Operator Terms";
pub const DOMAIN_VERSION: &str = "1";
pub const ACCEPTANCE_STATEMENT: &str =
    "I have read and accept this operator's terms for my jobs with it.";
// allowed difference between issuedAt and the server clock
pub const MAX_CLOCK_SKEW: u64 = 600;
// EIP-1271 magic value
pub const EIP1271_MAGIC: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

sol! {
    #[derive(Debug)]
    struct OperatorTermsEntry {
        address operator;
        string termsVersion;
        string termsUrl;
        bytes32 termsSha256;
        uint64 effectiveAt;
    }

    #[derive(Debug)]
    struct OperatorTermsAcceptance {
        string statement;
        address signer;
        address operator;
        string termsUrl;
        bytes32 termsSha256;
        string termsVersion;
        uint64 effectiveAt;
        uint64 issuedAt;
        bytes32 nonce;
    }

    function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4 magicValue);
}

pub fn domain(chain_id: u64) -> Eip712Domain {
    eip712_domain! {
        name: DOMAIN_NAME,
        version: DOMAIN_VERSION,
        chain_id: chain_id,
    }
}

// ------------------------------------------------------------------------------------------------
// terms file
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TermsVersion {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub effective_at: u64,
    pub signature: String,
}

impl TermsVersion {
    pub fn terms_ref(&self) -> TermsRef {
        TermsRef {
            version: self.version.clone(),
            sha256: self.sha256.clone(),
            effective_at: self.effective_at,
        }
    }

    pub fn entry(&self, operator: Address) -> Result<OperatorTermsEntry> {
        Ok(OperatorTermsEntry {
            operator,
            termsVersion: self.version.clone(),
            termsUrl: self.url.clone(),
            termsSha256: parse_b256(&self.sha256)?,
            effectiveAt: self.effective_at,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TermsFile {
    versions: Vec<TermsVersion>,
}

// 0x followed by 64 lowercase hex digits, callers lowercase first
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 66
        && s.starts_with("0x")
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_b256(s: &str) -> Result<B256> {
    let Some(hex) = s.strip_prefix("0x") else {
        bail!("missing 0x prefix");
    };
    if hex.len() != 64 {
        bail!("not 32 bytes");
    }
    let bytes = alloy_primitives::hex::decode(hex).context("not hex")?;
    Ok(B256::from_slice(&bytes))
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let Some(hex) = s.strip_prefix("0x") else {
        bail!("missing 0x prefix");
    };
    if hex.is_empty() {
        bail!("empty");
    }
    alloy_primitives::hex::decode(hex).context("not hex")
}

// 0x followed by 40 hex digits, any case, no checksum check
pub fn parse_address(s: &str) -> Result<Address> {
    let Some(hex) = s.strip_prefix("0x") else {
        bail!("missing 0x prefix");
    };
    if hex.len() != 40 {
        bail!("not 20 bytes");
    }
    let bytes = alloy_primitives::hex::decode(hex).context("not hex")?;
    Ok(Address::from_slice(&bytes))
}

pub fn parse_terms_file(contents: &str) -> Result<Vec<TermsVersion>> {
    let file: TermsFile = serde_json::from_str(contents).context("invalid terms file")?;
    if file.versions.is_empty() {
        bail!("terms file has no versions");
    }

    let mut versions = Vec::with_capacity(file.versions.len());
    for (idx, mut v) in file.versions.into_iter().enumerate() {
        if v.version.is_empty() || v.version.len() > 64 {
            bail!("version {idx}: version must be 1 to 64 characters");
        }
        if versions
            .iter()
            .any(|p: &TermsVersion| p.version == v.version)
        {
            bail!("version {idx}: duplicate version {:?}", v.version);
        }
        validate_image_url(&v.url).with_context(|| format!("version {idx}: bad url"))?;
        // compared case-insensitively, served lowercase
        v.sha256 = v.sha256.to_lowercase();
        if !is_sha256_hex(&v.sha256) {
            bail!("version {idx}: sha256 must be 0x followed by 64 hex digits");
        }
        if v.signature.len() > 8192 {
            bail!("version {idx}: signature is too long");
        }
        parse_hex_bytes(&v.signature)
            .with_context(|| format!("version {idx}: signature must be 0x prefixed hex"))?;
        v.signature = v.signature.to_lowercase();
        if let Some(prev) = versions.last() {
            let prev: &TermsVersion = prev;
            if v.effective_at <= prev.effective_at {
                bail!("version {idx}: effectiveAt must be strictly increasing");
            }
        }
        // stored in bigint columns and compared with signed timestamps
        if v.effective_at > i64::MAX as u64 {
            bail!("version {idx}: effectiveAt is out of range");
        }
        versions.push(v);
    }

    Ok(versions)
}

// latest version with effectiveAt <= now
pub fn current_at(versions: &[TermsVersion], now: u64) -> Option<&TermsVersion> {
    versions.iter().rev().find(|v| v.effective_at <= now)
}

// earliest version with effectiveAt > now
pub fn next_at(versions: &[TermsVersion], now: u64) -> Option<&TermsVersion> {
    versions.iter().find(|v| v.effective_at > now)
}

// a signature by the expected address without asking the chain, used for warnings only
fn recovers_to(digest: B256, signature: &[u8], expected: Address) -> bool {
    if signature.len() != 65 {
        return false;
    }
    let Ok(sig) = Signature::from_raw(signature) else {
        return false;
    };
    sig.recover_address_from_prehash(&digest)
        .map(|a| a == expected)
        .unwrap_or(false)
}

// clients refuse terms whose entry signature is wrong, tell the operator early
fn warn_on_bad_entry_signatures(versions: &[TermsVersion], operator: Address, chain_id: u64) {
    let domain = domain(chain_id);
    for v in versions {
        let Ok(entry) = v.entry(operator) else {
            continue;
        };
        let digest = entry.eip712_signing_hash(&domain);
        let sig = parse_hex_bytes(&v.signature).unwrap_or_default();
        if !recovers_to(digest, &sig, operator) {
            warn!(
                version = v.version,
                %operator,
                "Terms entry signature does not recover to the provider address, clients will refuse it unless the provider is a contract which accepts it (EIP-1271)"
            );
        }
    }
}

// ------------------------------------------------------------------------------------------------
// decisions, used by the job managers
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsRef {
    pub version: String,
    pub sha256: String,
    pub effective_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TermsDecision {
    // the job may run
    // required is the version the job is judged against, warning is set when the job
    // metadata does not carry the right terms but enforcement does not apply to it
    Allow {
        required: Option<TermsRef>,
        warning: Option<&'static str>,
    },
    // the job never satisfied the terms, it is not launched
    Refuse {
        required: Option<TermsRef>,
        reason: &'static str,
    },
    // the owner accepted the terms the job was opened with, but not the version in
    // effect now, since is when that version took effect for the job
    Stop {
        required: TermsRef,
        since: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobTermsState {
    Ok,
    StoppedTerms,
    RefusedTerms,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTermsStatus {
    pub state: JobTermsState,
    pub required: Option<TermsRef>,
    pub stopped_at: Option<u64>,
}

// what the job managers need from the terms, a trait so tests can drive it
pub trait TermsGate: Send + Sync {
    // judge a job by its open time, the terms in its metadata and the stored acceptances
    fn decide(
        &self,
        owner: &str,
        opened_at: u64,
        metadata_terms: Option<&str>,
        now: u64,
    ) -> TermsDecision;

    // the next time a version takes effect, decisions can change then
    fn next_change_after(&self, now: u64) -> Option<u64>;

    // changes whenever acceptances are stored or the terms file is reloaded
    fn changes(&self) -> watch::Receiver<u64>;

    // state shown by GET /terms/job/{jobId}, None once the job manager exits
    fn report(&self, job_id: &str, status: Option<JobTermsStatus>);
}

pub fn decide(
    versions: &[TermsVersion],
    required_from: Option<u64>,
    has_accepted: impl Fn(&str) -> bool,
    opened_at: u64,
    metadata_terms: Option<&str>,
    now: u64,
) -> TermsDecision {
    let current_now = current_at(versions, now);

    // the versions the job could have been opened with, the current one at open time,
    // or the next one, accepted early
    let at_open = current_at(versions, opened_at);
    let next_at_open = next_at(versions, opened_at);
    let md_version = metadata_terms.and_then(|h| {
        let h = h.to_lowercase();
        [at_open, next_at_open]
            .into_iter()
            .flatten()
            .find(|v| v.sha256 == h)
    });

    let enforced = matches!(required_from, Some(from) if opened_at >= from);
    if !enforced {
        let warning = match (metadata_terms, md_version) {
            (None, _) => Some("job metadata has no terms"),
            (Some(_), None) => Some("job metadata terms do not match the terms at open time"),
            _ => None,
        };
        return TermsDecision::Allow {
            required: current_now.map(TermsVersion::terms_ref),
            warning,
        };
    }

    let Some(md_version) = md_version else {
        return TermsDecision::Refuse {
            required: at_open.or(next_at_open).map(TermsVersion::terms_ref),
            reason: if metadata_terms.is_none() {
                "job metadata has no terms"
            } else {
                "job metadata terms do not match the terms at open time"
            },
        };
    };

    // the later of the version the job was opened with and the version in effect now
    let required = match current_now {
        Some(cur) if cur.effective_at > md_version.effective_at => cur,
        _ => md_version,
    };

    if has_accepted(&required.sha256) {
        TermsDecision::Allow {
            required: Some(required.terms_ref()),
            warning: None,
        }
    } else if !has_accepted(&md_version.sha256) {
        TermsDecision::Refuse {
            required: Some(required.terms_ref()),
            reason: "owner has not accepted the terms",
        }
    } else {
        TermsDecision::Stop {
            required: required.terms_ref(),
            since: required.effective_at.max(opened_at),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// storage
// ------------------------------------------------------------------------------------------------

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq)]
pub struct AcceptanceRecord {
    pub signer: String,
    pub operator: String,
    pub terms_version: String,
    pub terms_sha256: String,
    pub terms_url: String,
    pub issued_at: i64,
    pub nonce: String,
    pub signature: String,
    pub message: Value,
    pub source: Option<String>,
    // unix seconds, set by the store
    pub received_at: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InsertOutcome {
    Inserted { received_at: i64 },
    // the same signature was posted before
    Duplicate,
    NonceUsed,
}

pub trait AcceptanceStore: Send + Sync {
    fn insert<'a>(&'a self, record: &'a AcceptanceRecord) -> BoxFuture<'a, Result<InsertOutcome>>;
    fn load<'a>(&'a self, operator: &'a str) -> BoxFuture<'a, Result<Vec<AcceptanceRecord>>>;
}

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(db_url: &str) -> Result<Self> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(db_url)
            .await
            .context("failed to connect to the terms database")?;
        let store = PgStore { pool };
        store.create_table().await?;
        Ok(store)
    }

    async fn create_table(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS operator_terms_acceptances (
                id BIGSERIAL PRIMARY KEY,
                signer TEXT NOT NULL,
                operator TEXT NOT NULL,
                terms_version TEXT NOT NULL,
                terms_sha256 TEXT NOT NULL,
                terms_url TEXT NOT NULL,
                issued_at BIGINT NOT NULL,
                nonce TEXT NOT NULL UNIQUE,
                signature TEXT NOT NULL,
                message JSONB NOT NULL,
                source TEXT,
                received_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .context("failed to create operator_terms_acceptances, the database user needs CREATE on the schema, or use --terms-db-url")?;

        sqlx::query(
            r#"
            CREATE INDEX IF NOT EXISTS operator_terms_acceptances_signer_sha256
            ON operator_terms_acceptances (signer, terms_sha256)
            "#,
        )
        .execute(&self.pool)
        .await
        .context("failed to create operator_terms_acceptances index")?;

        Ok(())
    }
}

impl AcceptanceStore for PgStore {
    fn insert<'a>(&'a self, r: &'a AcceptanceRecord) -> BoxFuture<'a, Result<InsertOutcome>> {
        Box::pin(async move {
            let row = sqlx::query(
                r#"
                INSERT INTO operator_terms_acceptances
                    (signer, operator, terms_version, terms_sha256, terms_url, issued_at, nonce, signature, message, source)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (nonce) DO NOTHING
                RETURNING EXTRACT(EPOCH FROM received_at)::BIGINT AS received_at
                "#,
            )
            .bind(&r.signer)
            .bind(&r.operator)
            .bind(&r.terms_version)
            .bind(&r.terms_sha256)
            .bind(&r.terms_url)
            .bind(r.issued_at)
            .bind(&r.nonce)
            .bind(&r.signature)
            .bind(&r.message)
            .bind(&r.source)
            .fetch_optional(&self.pool)
            .await
            .context("failed to insert acceptance")?;

            if let Some(row) = row {
                return Ok(InsertOutcome::Inserted {
                    received_at: row.get::<i64, _>("received_at"),
                });
            }

            let existing = sqlx::query(
                "SELECT signer, signature FROM operator_terms_acceptances WHERE nonce = $1",
            )
            .bind(&r.nonce)
            .fetch_one(&self.pool)
            .await
            .context("failed to read acceptance")?;

            if existing.get::<String, _>("signer") == r.signer
                && existing.get::<String, _>("signature") == r.signature
            {
                Ok(InsertOutcome::Duplicate)
            } else {
                Ok(InsertOutcome::NonceUsed)
            }
        })
    }

    fn load<'a>(&'a self, operator: &'a str) -> BoxFuture<'a, Result<Vec<AcceptanceRecord>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                r#"
                SELECT signer, operator, terms_version, terms_sha256, terms_url, issued_at, nonce,
                       signature, message, source,
                       EXTRACT(EPOCH FROM received_at)::BIGINT AS received_at
                FROM operator_terms_acceptances
                WHERE operator = $1
                ORDER BY id ASC
                "#,
            )
            .bind(operator)
            .fetch_all(&self.pool)
            .await
            .context("failed to load acceptances")?;

            Ok(rows
                .into_iter()
                .map(|row| AcceptanceRecord {
                    signer: row.get("signer"),
                    operator: row.get("operator"),
                    terms_version: row.get("terms_version"),
                    terms_sha256: row.get("terms_sha256"),
                    terms_url: row.get("terms_url"),
                    issued_at: row.get("issued_at"),
                    nonce: row.get("nonce"),
                    signature: row.get("signature"),
                    message: row.get("message"),
                    source: row.get("source"),
                    received_at: row.get("received_at"),
                })
                .collect())
        })
    }
}

// in memory store for tests
#[derive(Default)]
pub struct MemStore {
    pub records: Mutex<Vec<AcceptanceRecord>>,
    pub now: Mutex<i64>,
}

impl AcceptanceStore for MemStore {
    fn insert<'a>(&'a self, r: &'a AcceptanceRecord) -> BoxFuture<'a, Result<InsertOutcome>> {
        Box::pin(async move {
            let mut records = self.records.lock().unwrap();
            if let Some(existing) = records.iter().find(|e| e.nonce == r.nonce) {
                return Ok(
                    if existing.signer == r.signer && existing.signature == r.signature {
                        InsertOutcome::Duplicate
                    } else {
                        InsertOutcome::NonceUsed
                    },
                );
            }
            let received_at = *self.now.lock().unwrap();
            let mut r = r.clone();
            r.received_at = received_at;
            records.push(r);
            Ok(InsertOutcome::Inserted { received_at })
        })
    }

    fn load<'a>(&'a self, operator: &'a str) -> BoxFuture<'a, Result<Vec<AcceptanceRecord>>> {
        Box::pin(async move {
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.operator == operator)
                .cloned()
                .collect())
        })
    }
}

// ------------------------------------------------------------------------------------------------
// chain access for EIP-1271
// ------------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub enum RpcError {
    // transport or node errors, the request can be retried
    Unavailable(String),
    // the call reverted
    Reverted,
}

pub struct HttpRpc {
    url: String,
    client: reqwest::Client,
}

impl HttpRpc {
    pub fn new(url: String) -> Self {
        HttpRpc {
            url,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("failed to build http client"),
        }
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let res = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| RpcError::Unavailable(e.to_string()))?;
        if !res.status().is_success() {
            return Err(RpcError::Unavailable(format!("http {}", res.status())));
        }
        let res = res
            .bytes()
            .await
            .map_err(|e| RpcError::Unavailable(e.to_string()))?;
        let res: Value =
            serde_json::from_slice(&res).map_err(|e| RpcError::Unavailable(e.to_string()))?;

        if let Some(err) = res.get("error") {
            // code 3 and "execution reverted" are how nodes report reverts
            let code = err.get("code").and_then(Value::as_i64);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if code == Some(3) || message.to_lowercase().contains("revert") {
                return Err(RpcError::Reverted);
            }
            return Err(RpcError::Unavailable(err.to_string()));
        }

        res.get("result")
            .cloned()
            .ok_or_else(|| RpcError::Unavailable("no result".into()))
    }

    fn hex_result(value: Value) -> Result<Vec<u8>, RpcError> {
        let s = value
            .as_str()
            .ok_or_else(|| RpcError::Unavailable("result is not a string".into()))?;
        let s = s.strip_prefix("0x").unwrap_or(s);
        alloy_primitives::hex::decode(s).map_err(|e| RpcError::Unavailable(e.to_string()))
    }

    pub async fn get_code(&self, address: Address) -> Result<Vec<u8>, RpcError> {
        let res = self
            .request(
                "eth_getCode",
                serde_json::json!([address.to_string(), "latest"]),
            )
            .await?;
        Self::hex_result(res)
    }

    pub async fn call(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        let res = self
            .request(
                "eth_call",
                serde_json::json!([
                    { "to": to.to_string(), "data": Bytes::from(data).to_string() },
                    "latest"
                ]),
            )
            .await?;
        Self::hex_result(res)
    }
}

#[derive(Debug, PartialEq)]
pub enum VerifyError {
    BadSignature,
    RpcUnavailable,
}

// ecrecover, then EIP-1271 if the signer has code
pub async fn verify_signature(
    rpc: Option<&HttpRpc>,
    signer: Address,
    digest: B256,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if recovers_to(digest, signature, signer) {
        return Ok(());
    }

    // contracts can only be asked through an rpc
    let Some(rpc) = rpc else {
        return Err(VerifyError::BadSignature);
    };

    let code = rpc.get_code(signer).await.map_err(|err| {
        error!(?err, "eth_getCode failed");
        VerifyError::RpcUnavailable
    })?;
    if code.is_empty() {
        return Err(VerifyError::BadSignature);
    }

    let data = isValidSignatureCall {
        hash: digest,
        signature: Bytes::copy_from_slice(signature),
    }
    .abi_encode();

    match rpc.call(signer, data).await {
        // the return value is a bytes4 left aligned in a 32 byte word
        Ok(ret) if ret.len() >= 4 && ret[..4] == EIP1271_MAGIC => Ok(()),
        Ok(_) | Err(RpcError::Reverted) => Err(VerifyError::BadSignature),
        Err(err) => {
            error!(?err, "eth_call failed");
            Err(VerifyError::RpcUnavailable)
        }
    }
}

// ------------------------------------------------------------------------------------------------
// shared terms state
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Accepted {
    pub version: String,
    pub sha256: String,
    pub accepted_at: i64,
}

pub struct Terms {
    path: Option<PathBuf>,
    versions: RwLock<Arc<Vec<TermsVersion>>>,
    pub required_from: Option<u64>,
    pub chain_id: u64,
    pub operator: Address,
    // keyed by lowercase signer
    acceptances: Mutex<HashMap<String, Vec<Accepted>>>,
    // keyed by job id
    jobs: Mutex<HashMap<String, JobTermsStatus>>,
    store: Box<dyn AcceptanceStore>,
    pub rpc: Option<HttpRpc>,
    changes: watch::Sender<u64>,
}

impl Terms {
    pub async fn new(
        path: Option<PathBuf>,
        versions: Vec<TermsVersion>,
        required_from: Option<u64>,
        chain_id: u64,
        operator: Address,
        store: Box<dyn AcceptanceStore>,
        rpc: Option<HttpRpc>,
    ) -> Result<Self> {
        let operator_str = operator.to_string().to_lowercase();
        let records = store
            .load(&operator_str)
            .await
            .context("failed to load stored acceptances")?;

        let mut acceptances: HashMap<String, Vec<Accepted>> = HashMap::new();
        for r in records {
            let list = acceptances.entry(r.signer.clone()).or_default();
            if !list.iter().any(|a| a.sha256 == r.terms_sha256) {
                list.push(Accepted {
                    version: r.terms_version,
                    sha256: r.terms_sha256,
                    accepted_at: r.received_at,
                });
            }
        }
        info!(owners = acceptances.len(), "Loaded terms acceptances");

        warn_on_bad_entry_signatures(&versions, operator, chain_id);

        Ok(Terms {
            path,
            versions: RwLock::new(Arc::new(versions)),
            required_from,
            chain_id,
            operator,
            acceptances: Mutex::new(acceptances),
            jobs: Mutex::new(HashMap::new()),
            store,
            rpc,
            changes: watch::channel(0).0,
        })
    }

    pub async fn from_file(
        path: PathBuf,
        required_from: Option<u64>,
        chain_id: u64,
        operator: Address,
        store: Box<dyn AcceptanceStore>,
        rpc: Option<HttpRpc>,
    ) -> Result<Self> {
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read terms file {}", path.display()))?;
        let versions = parse_terms_file(&contents)?;
        Self::new(
            Some(path),
            versions,
            required_from,
            chain_id,
            operator,
            store,
            rpc,
        )
        .await
    }

    pub fn versions(&self) -> Arc<Vec<TermsVersion>> {
        self.versions.read().unwrap().clone()
    }

    fn notify(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn set_versions(&self, versions: Vec<TermsVersion>) {
        {
            let mut guard = self.versions.write().unwrap();
            if **guard == versions {
                return;
            }
            *guard = Arc::new(versions);
        }
        info!("Terms versions updated");
        self.notify();
    }

    // re-read the terms file, the old versions stay in place on errors
    pub fn reload(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read terms file {}", path.display()))?;
        let versions = parse_terms_file(&contents)?;
        warn_on_bad_entry_signatures(&versions, self.operator, self.chain_id);
        self.set_versions(versions);
        Ok(())
    }

    // reload on SIGHUP and when the file changes
    pub async fn watch_file(self: Arc<Self>) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let stamp = |p: &PathBuf| {
            std::fs::metadata(p)
                .ok()
                .map(|m| (m.modified().ok(), m.len()))
        };
        let mut last = stamp(&path);
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(err) => {
                error!(
                    ?err,
                    "Failed to listen for SIGHUP, terms reload on file change only"
                );
                None
            }
        };

        loop {
            let forced = tokio::select! {
                Some(()) = async { match hup.as_mut() { Some(h) => h.recv().await, None => None } } => true,
                () = tokio::time::sleep(Duration::from_secs(5)) => false,
            };
            let now = stamp(&path);
            if !forced && now == last {
                continue;
            }
            last = now;
            info!(forced, "Reloading terms file");
            if let Err(err) = self.reload() {
                error!(
                    ?err,
                    "Failed to reload terms file, keeping the previous versions"
                );
            }
        }
    }

    pub fn now() -> u64 {
        use std::time::SystemTime;
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    pub fn current_and_next(&self, now: u64) -> (Option<TermsVersion>, Option<TermsVersion>) {
        let versions = self.versions();
        (
            current_at(&versions, now).cloned(),
            next_at(&versions, now).cloned(),
        )
    }

    pub fn accepted(&self, signer: &str) -> Vec<Accepted> {
        self.acceptances
            .lock()
            .unwrap()
            .get(&signer.to_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    pub fn has_accepted(&self, signer: &str, sha256: &str) -> bool {
        self.acceptances
            .lock()
            .unwrap()
            .get(&signer.to_lowercase())
            .is_some_and(|l| l.iter().any(|a| a.sha256 == sha256))
    }

    // record an acceptance without a signature, for tests
    #[cfg(test)]
    pub fn add_acceptance(&self, signer: &str, version: &TermsVersion, accepted_at: i64) {
        self.acceptances
            .lock()
            .unwrap()
            .entry(signer.to_lowercase())
            .or_default()
            .push(Accepted {
                version: version.version.clone(),
                sha256: version.sha256.clone(),
                accepted_at,
            });
        self.notify();
    }

    pub fn job_status(&self, job_id: &str) -> Option<JobTermsStatus> {
        self.jobs.lock().unwrap().get(job_id).cloned()
    }

    // verify and store an acceptance, see POST /terms/acceptance
    pub async fn accept(
        &self,
        message: Value,
        signature: &str,
        source: Option<String>,
        now: u64,
    ) -> Result<String, AcceptError> {
        let m: AcceptanceMessage =
            serde_json::from_value(message.clone()).map_err(|_| AcceptError::BadRequest)?;
        let signer = parse_address(&m.signer).map_err(|_| AcceptError::BadRequest)?;
        let operator = parse_address(&m.operator).map_err(|_| AcceptError::BadRequest)?;
        let sha = parse_b256(&m.terms_sha256).map_err(|_| AcceptError::BadRequest)?;
        let nonce = parse_b256(&m.nonce).map_err(|_| AcceptError::BadRequest)?;
        if signature.len() > 4096 {
            return Err(AcceptError::BadRequest);
        }
        let sig = parse_hex_bytes(signature).map_err(|_| AcceptError::BadRequest)?;

        if m.statement != ACCEPTANCE_STATEMENT {
            return Err(AcceptError::BadStatement);
        }
        if operator != self.operator {
            return Err(AcceptError::WrongOperator);
        }

        let sha_hex = sha.to_string();
        let (current, next) = self.current_and_next(now);
        let Some(version) = [current, next].into_iter().flatten().find(|v| {
            v.version == m.terms_version
                && v.url == m.terms_url
                && v.sha256 == sha_hex
                && v.effective_at == m.effective_at
        }) else {
            return Err(AcceptError::UnknownTerms);
        };

        if now.abs_diff(m.issued_at) > MAX_CLOCK_SKEW {
            return Err(AcceptError::Stale);
        }

        let typed = OperatorTermsAcceptance {
            statement: m.statement.clone(),
            signer,
            operator,
            termsUrl: m.terms_url.clone(),
            termsSha256: sha,
            termsVersion: m.terms_version.clone(),
            effectiveAt: m.effective_at,
            issuedAt: m.issued_at,
            nonce,
        };
        let digest = typed.eip712_signing_hash(&domain(self.chain_id));

        verify_signature(self.rpc.as_ref(), signer, digest, &sig)
            .await
            .map_err(|e| match e {
                VerifyError::BadSignature => AcceptError::BadSignature,
                VerifyError::RpcUnavailable => AcceptError::RpcUnavailable,
            })?;

        let signer_str = signer.to_string().to_lowercase();
        let record = AcceptanceRecord {
            signer: signer_str.clone(),
            operator: operator.to_string().to_lowercase(),
            terms_version: version.version.clone(),
            terms_sha256: version.sha256.clone(),
            terms_url: version.url.clone(),
            // within MAX_CLOCK_SKEW of now
            issued_at: m.issued_at as i64,
            nonce: nonce.to_string(),
            signature: alloy_primitives::hex::encode_prefixed(&sig),
            message,
            source,
            received_at: 0,
        };

        match self.store.insert(&record).await {
            Ok(InsertOutcome::Inserted { received_at }) => {
                info!(
                    signer = signer_str,
                    version = version.version,
                    "Terms accepted"
                );
                {
                    let mut acceptances = self.acceptances.lock().unwrap();
                    let list = acceptances.entry(signer_str).or_default();
                    if !list.iter().any(|a| a.sha256 == version.sha256) {
                        list.push(Accepted {
                            version: version.version.clone(),
                            sha256: version.sha256.clone(),
                            accepted_at: received_at,
                        });
                    }
                }
                self.notify();
                Ok(version.version)
            }
            Ok(InsertOutcome::Duplicate) => Ok(version.version),
            Ok(InsertOutcome::NonceUsed) => Err(AcceptError::NonceUsed),
            Err(err) => {
                error!(?err, "Failed to store acceptance");
                Err(AcceptError::Internal)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AcceptanceMessage {
    statement: String,
    signer: String,
    operator: String,
    terms_url: String,
    terms_sha256: String,
    terms_version: String,
    effective_at: u64,
    issued_at: u64,
    nonce: String,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AcceptError {
    BadRequest,
    BadStatement,
    WrongOperator,
    UnknownTerms,
    Stale,
    NonceUsed,
    BadSignature,
    TermsNotConfigured,
    RpcUnavailable,
    Internal,
}

impl AcceptError {
    pub fn code(&self) -> &'static str {
        match self {
            AcceptError::BadRequest => "bad_request",
            AcceptError::BadStatement => "bad_statement",
            AcceptError::WrongOperator => "wrong_operator",
            AcceptError::UnknownTerms => "unknown_terms",
            AcceptError::Stale => "stale",
            AcceptError::NonceUsed => "nonce_used",
            AcceptError::BadSignature => "bad_signature",
            AcceptError::TermsNotConfigured => "terms_not_configured",
            AcceptError::RpcUnavailable => "rpc_unavailable",
            AcceptError::Internal => "internal",
        }
    }
}

impl TermsGate for Terms {
    fn decide(
        &self,
        owner: &str,
        opened_at: u64,
        metadata_terms: Option<&str>,
        now: u64,
    ) -> TermsDecision {
        let versions = self.versions();
        decide(
            &versions,
            self.required_from,
            |sha| self.has_accepted(owner, sha),
            opened_at,
            metadata_terms,
            now,
        )
    }

    fn next_change_after(&self, now: u64) -> Option<u64> {
        next_at(&self.versions(), now).map(|v| v.effective_at)
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn report(&self, job_id: &str, status: Option<JobTermsStatus>) {
        let mut jobs = self.jobs.lock().unwrap();
        match status {
            Some(status) => {
                jobs.insert(job_id.to_lowercase(), status);
            }
            None => {
                jobs.remove(&job_id.to_lowercase());
            }
        }
    }
}

pub fn ensure_terms_args(terms_file: &Option<String>, required_from: Option<u64>) -> Result<()> {
    if required_from.is_some() && terms_file.is_none() {
        return Err(anyhow!("--terms-required-from needs --terms-file"));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
//                                                   TESTS
// ------------------------------------------------------------------------------------------------

#[cfg(test)]
pub mod tests {
    use super::*;

    use alloy_primitives::{address, b256};

    // reference values computed with ethers v6 (TypedDataEncoder, Wallet.signTypedData)
    pub const PROVIDER_KEY: B256 =
        b256!("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    pub const PROVIDER: Address = address!("2c7536E3605D9C16a7a3D7b1898e529396a65c23");
    pub const OWNER_KEY: B256 =
        b256!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    pub const OWNER: Address = address!("FCAd0B19bB29D4674531d6f115237E16AfCE377c");
    // sha256("operator terms v2\n")
    pub const DOC_SHA256: &str =
        "0xa6b36962cd021e1ea93e3aaf44331583ca18e59cd7163c0a7f3705e7ca6d1930";
    pub const URL: &str = "https://example.com/terms-v2.txt";
    pub const EFFECTIVE_AT: u64 = 1798600000;
    pub const ISSUED_AT: u64 = 1798600100;

    struct Vector {
        chain_id: u64,
        domain_separator: B256,
        entry_hash: B256,
        entry_sig: &'static str,
        acceptance_hash: B256,
        acceptance_sig: &'static str,
    }

    const VECTORS: [Vector; 2] = [
        Vector {
            chain_id: 42161,
            domain_separator: b256!("a7ffd57978201bee7ed07929b5fe48e54a2043f25ea04adcbd6822e62bcbed01"),
            entry_hash: b256!("551f892533e7ce2d235ec6877239e34f6df512a80ccb1997171e07378fa45156"),
            entry_sig: "0x31f115d2f4d878fe2dbf3ab21a45a35b35e42896769c23df7c727a2192b8af2a770438c47b0264a98e2f87afee4bda1315749f28d07a8790ae506f732c19c4e91c",
            acceptance_hash: b256!("2632e8add1eb8606b7f38b80b4a591797e7e41afd0cede235fcd82812ae65bd6"),
            acceptance_sig: "0x2797f564750074c8d5468086b184ed808b2a8ffff06f62d7d16a4b1f139243c634bed430579f916185da3874f8cceb62702ed7ca7b78ad548414a8b692e2b6331b",
        },
        Vector {
            chain_id: 31337,
            domain_separator: b256!("f6a62af3de40eee4ecf9675dc0c773bf96cc91abd76ec21406e4a20966a17703"),
            entry_hash: b256!("b6db4277d65f67e3084a4128a8d310ccc16f08d94dfd621a235834b33f0ad956"),
            entry_sig: "0xa0d4dac0ac56effdcec0d5b0c8ff3b6f60b1de26ac0f6c4de64d3b4fcb2c4af56eb2971879150e63679a04a6281940e692af00cc3daaaf87ed2b25262f80f3551b",
            acceptance_hash: b256!("1d42f892c12ac61b5f4eafb1fa5728f1f0d4cc4b724de76e6736031e916e1c5f"),
            acceptance_sig: "0xfa4946de4e0b6958dd359acefa030d4769ce191bb0c7c5a35df849a41171da551c800452ccdf0137e57d136c3c0e27347d678af1419f399b42f3a129702999041b",
        },
    ];

    fn vector_entry() -> OperatorTermsEntry {
        OperatorTermsEntry {
            operator: PROVIDER,
            termsVersion: "2".into(),
            termsUrl: URL.into(),
            termsSha256: parse_b256(DOC_SHA256).unwrap(),
            effectiveAt: EFFECTIVE_AT,
        }
    }

    fn vector_acceptance() -> OperatorTermsAcceptance {
        OperatorTermsAcceptance {
            statement: ACCEPTANCE_STATEMENT.into(),
            signer: OWNER,
            operator: PROVIDER,
            termsUrl: URL.into(),
            termsSha256: parse_b256(DOC_SHA256).unwrap(),
            termsVersion: "2".into(),
            effectiveAt: EFFECTIVE_AT,
            issuedAt: ISSUED_AT,
            nonce: B256::repeat_byte(0x11),
        }
    }

    #[test]
    fn test_typed_data_vectors() {
        for v in VECTORS {
            let domain = domain(v.chain_id);
            assert_eq!(
                domain.separator(),
                v.domain_separator,
                "chain {}",
                v.chain_id
            );
            let entry = vector_entry().eip712_signing_hash(&domain);
            assert_eq!(entry, v.entry_hash, "chain {}", v.chain_id);
            let acc = vector_acceptance().eip712_signing_hash(&domain);
            assert_eq!(acc, v.acceptance_hash, "chain {}", v.chain_id);

            // ethers signatures recover to the expected addresses
            let sig = parse_hex_bytes(v.entry_sig).unwrap();
            assert!(recovers_to(entry, &sig, PROVIDER));
            let sig = parse_hex_bytes(v.acceptance_sig).unwrap();
            assert!(recovers_to(acc, &sig, OWNER));
            assert!(!recovers_to(acc, &sig, PROVIDER));
        }
    }

    pub fn version(v: &str, sha_byte: u8, effective_at: u64) -> TermsVersion {
        TermsVersion {
            version: v.into(),
            url: format!("https://example.com/terms-v{v}.txt"),
            sha256: format!("0x{}", format!("{sha_byte:02x}").repeat(32)),
            effective_at,
            signature: "0x01".into(),
        }
    }

    #[test]
    fn test_parse_terms_file() {
        let ok = r#"{ "versions": [
            { "version": "1", "url": "https://example.com/v1.txt", "sha256": "0xAA00000000000000000000000000000000000000000000000000000000000000", "effectiveAt": 100, "signature": "0xABCD" },
            { "version": "2", "url": "https://example.com/v2.txt", "sha256": "0x2200000000000000000000000000000000000000000000000000000000000000", "effectiveAt": 200, "signature": "0x01" }
        ] }"#;
        let versions = parse_terms_file(ok).unwrap();
        assert_eq!(versions.len(), 2);
        // normalised to lowercase
        assert_eq!(
            versions[0].sha256,
            "0xaa00000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(versions[0].signature, "0xabcd");

        let entry = |v: &str, sha: &str, at: u64, sig: &str| {
            format!(
                r#"{{ "version": "{v}", "url": "https://example.com/{v}.txt", "sha256": "{sha}", "effectiveAt": {at}, "signature": "{sig}" }}"#
            )
        };
        let sha = format!("0x{}", "11".repeat(32));
        let file = |entries: Vec<String>| format!(r#"{{ "versions": [{}] }}"#, entries.join(","));

        // not strictly increasing
        assert!(parse_terms_file(&file(vec![
            entry("1", &sha, 100, "0x01"),
            entry("2", &sha, 100, "0x01")
        ]))
        .is_err());
        assert!(parse_terms_file(&file(vec![
            entry("1", &sha, 200, "0x01"),
            entry("2", &sha, 100, "0x01")
        ]))
        .is_err());
        // duplicate version
        assert!(parse_terms_file(&file(vec![
            entry("1", &sha, 100, "0x01"),
            entry("1", &sha, 200, "0x01")
        ]))
        .is_err());
        // bad sha256
        assert!(parse_terms_file(&file(vec![entry("1", "0x1234", 100, "0x01")])).is_err());
        assert!(parse_terms_file(&file(vec![entry("1", &"11".repeat(33), 100, "0x01")])).is_err());
        assert!(parse_terms_file(&file(vec![entry(
            "1",
            &format!("0x{}", "zz".repeat(32)),
            100,
            "0x01"
        )]))
        .is_err());
        // bad signature
        assert!(parse_terms_file(&file(vec![entry("1", &sha, 100, "abcd")])).is_err());
        assert!(parse_terms_file(&file(vec![entry("1", &sha, 100, "0x")])).is_err());
        assert!(parse_terms_file(&file(vec![entry("1", &sha, 100, "0xabc")])).is_err());
        // empty, unknown fields, bad url
        assert!(parse_terms_file(r#"{ "versions": [] }"#).is_err());
        assert!(parse_terms_file(r#"{ "versions": [], "x": 1 }"#).is_err());
        assert!(parse_terms_file(&file(vec![
            entry("1", &sha, 100, "0x01").replace("https://", "ftp://")
        ]))
        .is_err());
    }

    #[test]
    fn test_current_next_selection() {
        let versions = vec![
            version("1", 1, 100),
            version("2", 2, 200),
            version("3", 3, 300),
        ];
        assert_eq!(current_at(&versions, 99), None);
        assert_eq!(next_at(&versions, 99).unwrap().version, "1");
        assert_eq!(current_at(&versions, 100).unwrap().version, "1");
        assert_eq!(next_at(&versions, 100).unwrap().version, "2");
        assert_eq!(current_at(&versions, 250).unwrap().version, "2");
        assert_eq!(next_at(&versions, 250).unwrap().version, "3");
        assert_eq!(current_at(&versions, 300).unwrap().version, "3");
        assert_eq!(next_at(&versions, 300), None);
    }

    #[test]
    fn test_decide() {
        let versions = vec![version("1", 1, 100), version("2", 2, 200)];
        let v1 = versions[0].sha256.clone();
        let v2 = versions[1].sha256.clone();
        let none = |_: &str| false;
        let only_v1 = |s: &str| s == v1;
        let only_v2 = |s: &str| s == v2;

        // no cutoff, only logged
        assert!(matches!(
            decide(&versions, None, none, 150, None, 150),
            TermsDecision::Allow {
                warning: Some(_),
                ..
            }
        ));
        // opened before the cutoff, exempt
        assert!(matches!(
            decide(&versions, Some(120), none, 110, None, 250),
            TermsDecision::Allow { .. }
        ));
        // missing and wrong hash
        assert!(matches!(
            decide(&versions, Some(100), only_v1, 150, None, 150),
            TermsDecision::Refuse { .. }
        ));
        assert!(matches!(
            decide(&versions, Some(100), only_v1, 150, Some("0x1234"), 150),
            TermsDecision::Refuse { .. }
        ));
        // not accepted
        assert!(matches!(
            decide(&versions, Some(100), none, 150, Some(&v1), 150),
            TermsDecision::Refuse { .. }
        ));
        // accepted, hash compared case-insensitively
        assert!(matches!(
            decide(
                &versions,
                Some(100),
                only_v1,
                150,
                Some(&v1.to_uppercase().replace("0X", "0x")),
                150
            ),
            TermsDecision::Allow { warning: None, .. }
        ));
        // next version accepted early
        assert!(matches!(
            decide(&versions, Some(100), only_v2, 150, Some(&v2), 150),
            TermsDecision::Allow { warning: None, .. }
        ));
        // v2 took effect, owner only accepted v1
        assert_eq!(
            decide(&versions, Some(100), only_v1, 150, Some(&v1), 250),
            TermsDecision::Stop {
                required: versions[1].terms_ref(),
                since: 200
            }
        );
        // accepted v2 as well
        let both = |s: &str| s == v1 || s == v2;
        assert!(matches!(
            decide(&versions, Some(100), both, 150, Some(&v1), 250),
            TermsDecision::Allow { .. }
        ));
        // hash of a version not current or next at open time
        assert!(matches!(
            decide(&versions, Some(100), both, 250, Some(&v1), 250),
            TermsDecision::Refuse { .. }
        ));
    }

    // a minimal JSON-RPC node, code at CONTRACT returns the magic value for MAGIC_SIG
    pub mod stub_rpc {
        use super::*;
        use axum::{extract::State, routing::post, Json, Router};

        pub const CONTRACT: Address = address!("00000000000000000000000000000000000c0de0");
        pub const MAGIC_SIG: &[u8] = b"contract says yes";

        #[derive(Clone, Copy)]
        pub enum Mode {
            Normal,
            Broken,
        }

        async fn handle(State(mode): State<Mode>, Json(req): Json<Value>) -> Json<Value> {
            if let Mode::Broken = mode {
                return Json(
                    serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32603, "message": "internal error" } }),
                );
            }
            let method = req["method"].as_str().unwrap();
            let params = &req["params"];
            let result = match method {
                "eth_getCode" => {
                    let addr = parse_address(params[0].as_str().unwrap()).unwrap();
                    if addr == CONTRACT { "0x6001" } else { "0x" }.to_string()
                }
                "eth_call" => {
                    let data = parse_hex_bytes(params[0]["data"].as_str().unwrap()).unwrap();
                    let call = isValidSignatureCall::abi_decode(&data).unwrap();
                    if call.signature.as_ref() != MAGIC_SIG {
                        return Json(
                            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": 3, "message": "execution reverted" } }),
                        );
                    }
                    let mut word = [0u8; 32];
                    word[..4].copy_from_slice(&EIP1271_MAGIC);
                    alloy_primitives::hex::encode_prefixed(word)
                }
                _ => panic!("unexpected method {method}"),
            };
            Json(serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result }))
        }

        pub async fn start(mode: Mode) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = Router::new().route("/", post(handle)).with_state(mode);
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            format!("http://{addr}")
        }
    }

    #[tokio::test]
    async fn test_verify_signature_eip1271() {
        let digest = B256::repeat_byte(7);
        let url = stub_rpc::start(stub_rpc::Mode::Normal).await;
        let rpc = HttpRpc::new(url);

        // contract accepts
        assert_eq!(
            verify_signature(Some(&rpc), stub_rpc::CONTRACT, digest, stub_rpc::MAGIC_SIG).await,
            Ok(())
        );
        // contract reverts
        assert_eq!(
            verify_signature(Some(&rpc), stub_rpc::CONTRACT, digest, b"nope").await,
            Err(VerifyError::BadSignature)
        );
        // no code at the signer
        assert_eq!(
            verify_signature(Some(&rpc), OWNER, digest, b"nope").await,
            Err(VerifyError::BadSignature)
        );
        // no rpc configured
        assert_eq!(
            verify_signature(None, stub_rpc::CONTRACT, digest, stub_rpc::MAGIC_SIG).await,
            Err(VerifyError::BadSignature)
        );
        // node errors
        let broken = HttpRpc::new(stub_rpc::start(stub_rpc::Mode::Broken).await);
        assert_eq!(
            verify_signature(
                Some(&broken),
                stub_rpc::CONTRACT,
                digest,
                stub_rpc::MAGIC_SIG
            )
            .await,
            Err(VerifyError::RpcUnavailable)
        );
        // node down
        let down = HttpRpc::new("http://127.0.0.1:1".into());
        assert_eq!(
            verify_signature(Some(&down), stub_rpc::CONTRACT, digest, stub_rpc::MAGIC_SIG).await,
            Err(VerifyError::RpcUnavailable)
        );
    }

    // terms with v2 of the reference vectors as the current version on chain 42161
    pub async fn vector_terms(rpc: Option<HttpRpc>) -> Terms {
        let versions = vec![
            version("1", 1, EFFECTIVE_AT - 1000),
            TermsVersion {
                version: "2".into(),
                url: URL.into(),
                sha256: DOC_SHA256.into(),
                effective_at: EFFECTIVE_AT,
                signature: VECTORS[0].entry_sig.into(),
            },
        ];
        Terms::new(
            None,
            versions,
            Some(0),
            42161,
            PROVIDER,
            Box::new(MemStore::default()),
            rpc,
        )
        .await
        .unwrap()
    }

    pub fn vector_message() -> Value {
        serde_json::json!({
            "statement": ACCEPTANCE_STATEMENT,
            "signer": OWNER.to_string(),
            "operator": PROVIDER.to_string().to_lowercase(),
            "termsUrl": URL,
            "termsSha256": DOC_SHA256,
            "termsVersion": "2",
            "effectiveAt": EFFECTIVE_AT,
            "issuedAt": ISSUED_AT,
            "nonce": format!("0x{}", "11".repeat(32)),
        })
    }

    pub fn sign_message(m: &Value, key: B256) -> String {
        use alloy_primitives::hex;
        let typed = OperatorTermsAcceptance {
            statement: m["statement"].as_str().unwrap().into(),
            signer: parse_address(m["signer"].as_str().unwrap()).unwrap(),
            operator: parse_address(m["operator"].as_str().unwrap()).unwrap(),
            termsUrl: m["termsUrl"].as_str().unwrap().into(),
            termsSha256: parse_b256(m["termsSha256"].as_str().unwrap()).unwrap(),
            termsVersion: m["termsVersion"].as_str().unwrap().into(),
            effectiveAt: m["effectiveAt"].as_u64().unwrap(),
            issuedAt: m["issuedAt"].as_u64().unwrap(),
            nonce: parse_b256(m["nonce"].as_str().unwrap()).unwrap(),
        };
        let digest = typed.eip712_signing_hash(&domain(42161));
        let sk = k256::ecdsa::SigningKey::from_slice(key.as_slice()).unwrap();
        let (sig, recid) = sk.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut out = sig.to_bytes().to_vec();
        out.push(27 + recid.to_byte());
        hex::encode_prefixed(out)
    }

    #[tokio::test]
    async fn test_accept_vector_signature() {
        let terms = vector_terms(None).await;
        let now = ISSUED_AT + 10;
        assert!(!terms.has_accepted(&OWNER.to_string(), DOC_SHA256));
        let res = terms
            .accept(
                vector_message(),
                VECTORS[0].acceptance_sig,
                Some("cli".into()),
                now,
            )
            .await;
        assert_eq!(res, Ok("2".into()));
        assert!(terms.has_accepted(
            &OWNER.to_string().to_uppercase().replace("0X", "0x"),
            DOC_SHA256
        ));
        assert_eq!(terms.accepted(&OWNER.to_string())[0].version, "2");

        // repeat of the same signature is fine
        let res = terms
            .accept(vector_message(), VECTORS[0].acceptance_sig, None, now)
            .await;
        assert_eq!(res, Ok("2".into()));
        // our own signer produces the same signature as ethers
        assert_eq!(
            sign_message(&vector_message(), OWNER_KEY),
            VECTORS[0].acceptance_sig
        );
    }

    #[tokio::test]
    async fn test_accept_rejections() {
        let terms = vector_terms(None).await;
        let now = ISSUED_AT;
        let sig = VECTORS[0].acceptance_sig;
        let try_with = |f: &dyn Fn(&mut Value)| {
            let mut m = vector_message();
            f(&mut m);
            m
        };
        async fn check(terms: &Terms, m: Value, sig: &str, now: u64, err: AcceptError) {
            assert_eq!(terms.accept(m, sig, None, now).await, Err(err));
        }

        check(
            &terms,
            try_with(&|m| {
                m["extra"] = 1.into();
            }),
            sig,
            now,
            AcceptError::BadRequest,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["issuedAt"] = "1".into();
            }),
            sig,
            now,
            AcceptError::BadRequest,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["signer"] = "0x1234".into();
            }),
            sig,
            now,
            AcceptError::BadRequest,
        )
        .await;
        check(
            &terms,
            vector_message(),
            "1234",
            now,
            AcceptError::BadRequest,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["statement"] = "I agree".into();
            }),
            sig,
            now,
            AcceptError::BadStatement,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["operator"] = OWNER.to_string().into();
            }),
            sig,
            now,
            AcceptError::WrongOperator,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["termsVersion"] = "3".into();
            }),
            sig,
            now,
            AcceptError::UnknownTerms,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["termsUrl"] = "https://example.com/other".into();
            }),
            sig,
            now,
            AcceptError::UnknownTerms,
        )
        .await;
        check(
            &terms,
            try_with(&|m| {
                m["effectiveAt"] = (EFFECTIVE_AT + 1).into();
            }),
            sig,
            now,
            AcceptError::UnknownTerms,
        )
        .await;
        // v1 is neither current nor next once v2 took effect
        let v1 = version("1", 1, EFFECTIVE_AT - 1000);
        let old = try_with(&|m| {
            m["termsVersion"] = "1".into();
            m["termsUrl"] = v1.url.clone().into();
            m["termsSha256"] = v1.sha256.clone().into();
            m["effectiveAt"] = v1.effective_at.into();
        });
        check(
            &terms,
            old.clone(),
            &sign_message(&old, OWNER_KEY),
            now,
            AcceptError::UnknownTerms,
        )
        .await;
        // freshness, v2 is still the next version before it takes effect
        check(
            &terms,
            vector_message(),
            sig,
            ISSUED_AT + 601,
            AcceptError::Stale,
        )
        .await;
        check(
            &terms,
            vector_message(),
            sig,
            ISSUED_AT - 601,
            AcceptError::Stale,
        )
        .await;
        assert!(terms
            .accept(vector_message(), sig, None, ISSUED_AT - 600)
            .await
            .is_ok());
        // signed by someone else
        check(
            &terms,
            vector_message(),
            &sign_message(&vector_message(), PROVIDER_KEY),
            now,
            AcceptError::BadSignature,
        )
        .await;
        // valid signature over different content
        let other = try_with(&|m| {
            m["nonce"] = format!("0x{}", "22".repeat(32)).into();
        });
        check(
            &terms,
            vector_message(),
            &sign_message(&other, OWNER_KEY),
            now,
            AcceptError::BadSignature,
        )
        .await;

        // nonce reuse with another signature
        assert!(terms.accept(vector_message(), sig, None, now).await.is_ok());
        let again = try_with(&|m| {
            m["issuedAt"] = (ISSUED_AT + 1).into();
        });
        let again_sig = sign_message(&again, OWNER_KEY);
        check(&terms, again, &again_sig, now, AcceptError::NonceUsed).await;
    }

    #[tokio::test]
    async fn test_accept_eip1271() {
        let url = stub_rpc::start(stub_rpc::Mode::Normal).await;
        let terms = vector_terms(Some(HttpRpc::new(url))).await;
        let mut m = vector_message();
        m["signer"] = stub_rpc::CONTRACT.to_string().into();
        let sig = alloy_primitives::hex::encode_prefixed(stub_rpc::MAGIC_SIG);
        assert_eq!(
            terms.accept(m.clone(), &sig, None, ISSUED_AT).await,
            Ok("2".into())
        );
        assert!(terms.has_accepted(&stub_rpc::CONTRACT.to_string(), DOC_SHA256));

        let broken = stub_rpc::start(stub_rpc::Mode::Broken).await;
        let terms = vector_terms(Some(HttpRpc::new(broken))).await;
        assert_eq!(
            terms.accept(m, &sig, None, ISSUED_AT).await,
            Err(AcceptError::RpcUnavailable)
        );
    }

    #[tokio::test]
    async fn test_acceptances_loaded_on_start() {
        let store = MemStore::default();
        *store.now.lock().unwrap() = 1234;
        let terms = Terms::new(
            None,
            vec![version("1", 1, 100)],
            Some(0),
            42161,
            PROVIDER,
            Box::new(store),
            None,
        )
        .await
        .unwrap();
        assert!(terms
            .accept(vector_message(), VECTORS[0].acceptance_sig, None, ISSUED_AT)
            .await
            .is_err());

        let store = MemStore::default();
        let record = AcceptanceRecord {
            signer: OWNER.to_string().to_lowercase(),
            operator: PROVIDER.to_string().to_lowercase(),
            terms_version: "1".into(),
            terms_sha256: version("1", 1, 100).sha256,
            terms_url: "https://example.com/terms-v1.txt".into(),
            issued_at: 100,
            nonce: "0x01".into(),
            signature: "0x01".into(),
            message: Value::Null,
            source: None,
            received_at: 0,
        };
        store.records.lock().unwrap().push(record.clone());
        // another operator's acceptance in the same table
        store.records.lock().unwrap().push(AcceptanceRecord {
            operator: "0xother".into(),
            nonce: "0x02".into(),
            terms_sha256: version("2", 2, 1).sha256,
            ..record
        });
        let terms = Terms::new(
            None,
            vec![version("1", 1, 100)],
            Some(0),
            42161,
            PROVIDER,
            Box::new(store),
            None,
        )
        .await
        .unwrap();
        assert!(terms.has_accepted(&OWNER.to_string(), &version("1", 1, 100).sha256));
        assert!(!terms.has_accepted(&OWNER.to_string(), &version("2", 2, 1).sha256));
    }
}
