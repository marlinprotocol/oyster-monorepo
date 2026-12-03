use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::info;

use crate::market::{GBRateCard, InfraProvider, JobId, RegionalRates};
use crate::terms::{parse_address, AcceptError, JobTermsState, Terms, TermsVersion};

// limit for POST /terms/acceptance
const TERMS_BODY_LIMIT: usize = 8 * 1024;

enum Error {
    GetIPFail,
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, "BAD_REQUEST").into_response()
    }
}

type HandlerResult<T> = core::result::Result<T, Error>;

#[derive(Debug, Deserialize)]
struct GetIPRequest {
    id: Option<String>,
    region: Option<String>,
}

#[derive(Debug, Serialize)]
struct GetIPResponse {
    ip: String,
}

#[derive(Debug, Serialize)]
struct SpecResponse {
    allowed_regions: &'static [String],
    min_rates: &'static [RegionalRates],
    // absent when the operator has no terms
    #[serde(skip_serializing_if = "Option::is_none")]
    terms: Option<SpecTerms>,
}

#[derive(Debug, Serialize)]
struct SpecTerms {
    current: Option<TermsVersion>,
    next: Option<TermsVersion>,
}

type ServerState<T> = (
    T,
    &'static [String],
    &'static [RegionalRates],
    &'static [GBRateCard],
    JobId,
    Option<Arc<Terms>>,
);

#[derive(Debug, Serialize)]
struct BandwidthResponse {
    rates: Vec<GBRateCard>,
}

async fn handle_ip_request(
    State(state): State<ServerState<impl InfraProvider + Send + Sync + Clone>>,
    Query(query): Query<GetIPRequest>,
) -> HandlerResult<Json<GetIPResponse>> {
    let (Some(id), Some(region)) = (query.id, query.region) else {
        return Err(Error::GetIPFail);
    };

    // only regions from the configured list can have instances
    if !state.1.contains(&region) {
        return Err(Error::GetIPFail);
    }

    let client = &state.0;

    let ip = client
        .get_job_ip(
            &JobId {
                id,
                operator: state.4.operator,
                contract: state.4.contract,
                chain: state.4.chain,
            },
            &region,
        )
        .await
        .map_err(|_| Error::GetIPFail)?;
    let ip = GetIPResponse { ip };

    Ok(Json(ip))
}

async fn handle_spec_request(
    State(state): State<ServerState<impl InfraProvider + Send + Sync + Clone>>,
) -> HandlerResult<Json<SpecResponse>> {
    let regions = state.1;
    let rates = state.2;

    let terms = state.5.as_ref().map(|terms| {
        let (current, next) = terms.current_and_next(Terms::now());
        SpecTerms { current, next }
    });

    let res = SpecResponse {
        allowed_regions: regions,
        min_rates: rates,
        terms,
    };

    Ok(Json(res))
}

async fn handle_bandwidth_request(
    State(state): State<ServerState<impl InfraProvider + Send + Sync + Clone>>,
) -> HandlerResult<Json<BandwidthResponse>> {
    let bandwidth = state.3;
    let res = BandwidthResponse {
        rates: bandwidth.to_owned(),
    };

    Ok(Json(res))
}

fn terms_error(err: AcceptError) -> Response {
    let status = match err {
        AcceptError::RpcUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        AcceptError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(json!({ "error": err.code() }))).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptanceRequest {
    message: Value,
    signature: String,
    // optional, which client posted it, stored as is
    source: Option<String>,
}

async fn handle_terms_acceptance_post(
    State(terms): State<Option<Arc<Terms>>>,
    body: Bytes,
) -> Response {
    let Some(terms) = terms else {
        return terms_error(AcceptError::TermsNotConfigured);
    };
    let Ok(req) = serde_json::from_slice::<AcceptanceRequest>(&body) else {
        return terms_error(AcceptError::BadRequest);
    };
    if !matches!(req.source.as_deref(), None | Some("hub") | Some("cli")) {
        return terms_error(AcceptError::BadRequest);
    }

    match terms
        .accept(req.message, &req.signature, req.source, Terms::now())
        .await
    {
        Ok(version) => (
            StatusCode::CREATED,
            Json(json!({ "accepted": true, "version": version })),
        )
            .into_response(),
        Err(err) => terms_error(err),
    }
}

async fn handle_terms_acceptance_get(
    State(terms): State<Option<Arc<Terms>>>,
    Path(address): Path<String>,
) -> Response {
    let Some(terms) = terms else {
        return terms_error(AcceptError::TermsNotConfigured);
    };
    if parse_address(&address).is_err() {
        return terms_error(AcceptError::BadRequest);
    }

    Json(json!({ "accepted": terms.accepted(&address) })).into_response()
}

async fn handle_terms_job_get(
    State(terms): State<Option<Arc<Terms>>>,
    Path(job): Path<String>,
) -> Response {
    let Some(terms) = terms else {
        return terms_error(AcceptError::TermsNotConfigured);
    };
    let valid =
        job.len() == 66 && job.starts_with("0x") && job[2..].bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return terms_error(AcceptError::BadRequest);
    }

    let Some(status) = terms.job_status(&job.to_lowercase()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown_job" })),
        )
            .into_response();
    };

    let state = match status.state {
        JobTermsState::Ok => "ok",
        JobTermsState::StoppedTerms => "stopped_terms",
        JobTermsState::RefusedTerms => "refused_terms",
    };
    Json(json!({
        "state": state,
        "requiredVersion": status.required.as_ref().map(|r| r.version.clone()),
        "requiredSha256": status.required.as_ref().map(|r| r.sha256.clone()),
        "stoppedAt": status.stopped_at,
    }))
    .into_response()
}

fn terms_routes(terms: Option<Arc<Terms>>) -> Router {
    Router::new()
        .route(
            "/terms/acceptance",
            post(handle_terms_acceptance_post).layer(DefaultBodyLimit::max(TERMS_BODY_LIMIT)),
        )
        .route(
            "/terms/acceptance/{address}",
            get(handle_terms_acceptance_get),
        )
        .route("/terms/job/{job}", get(handle_terms_job_get))
        .with_state(terms)
}

fn all_routes(state: ServerState<impl InfraProvider + Send + Sync + Clone + 'static>) -> Router {
    let terms = state.5.clone();
    Router::new()
        .route("/ip", get(handle_ip_request))
        .route("/spec", get(handle_spec_request))
        .route("/bandwidth", get(handle_bandwidth_request))
        .with_state(state)
        .merge(terms_routes(terms))
}

pub async fn serve(
    client: impl InfraProvider + Send + Sync + Clone + 'static,
    regions: &'static [String],
    rates: &'static [RegionalRates],
    bandwidth: &'static [GBRateCard],
    addr: SocketAddr,
    job_id: JobId,
    terms: Option<Arc<Terms>>,
) {
    let state = (client, regions, rates, bandwidth, job_id, terms);

    let router = all_routes(state);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    info!(addr = addr.to_string(), "Listening for connections");
    axum::serve(listener, router).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::serve;

    use std::net::SocketAddr;

    use alloy_primitives::hex::ToHexExt;
    use alloy_primitives::U256;
    use anyhow;
    use serde_json::json;

    use std::sync::Arc;

    use crate::market::{GBRateCard, JobId, RateCard, RegionalRates};
    use crate::terms::tests::{
        sign_message, vector_message, version, OWNER, OWNER_KEY, PROVIDER, PROVIDER_KEY,
    };
    use crate::terms::{JobTermsState, JobTermsStatus, MemStore, Terms, TermsGate, TermsVersion};
    use crate::test::{InstanceMetadata, TestAws};

    // ask the OS for a free port, fixed ports fail when something else is using them
    // has to be asked for on the address the server binds, a port can be free on
    // loopback and still be taken for the wildcard address
    fn free_port() -> u16 {
        std::net::TcpListener::bind(("0.0.0.0", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn test_get_ip_happy_case() -> anyhow::Result<()> {
        let mut aws = TestAws::new(&[String::from("ap-south-1")]);

        for id in 1..4 {
            let temp_job_id = U256::from(id).to_be_bytes::<32>().encode_hex_with_prefix();
            let instance_metadata = InstanceMetadata::new(0).await;

            aws.instances
                .insert(temp_job_id.clone(), instance_metadata.clone());
        }

        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(vec![].into_boxed_slice());
        let bandwidth_rates: &'static [GBRateCard] = Box::leak(vec![].into_boxed_slice());
        let port = free_port();

        let job_id = U256::from(1).to_be_bytes::<32>().encode_hex_with_prefix();

        tokio::spawn(serve(
            aws.clone(),
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: job_id.clone(),
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            None,
        ));

        let hc = httpc_test::new_client(format!("http://localhost:{}", port))?;

        let res = hc
            .do_get(&format!("/ip?id={}&region=ap-south-1", job_id))
            .await?;
        assert_eq!(res.status(), 200);

        let body = res.json_body();
        assert!(body.is_ok());

        let body = body.unwrap();
        let ip = body.get("ip");
        assert!(ip.is_some());

        let ip = ip.unwrap();

        let actual_ip = &aws.instances.get_key_value(&job_id).unwrap().1.ip_address;
        assert_eq!(ip, actual_ip);

        // same job, region outside the configured list
        let res = hc
            .do_get(&format!("/ip?id={}&region=nope", job_id))
            .await?;
        assert_eq!(res.status(), 400);
        assert_eq!(res.text_body().unwrap(), "BAD_REQUEST");

        // server is still up
        let res = hc
            .do_get(&format!("/ip?id={}&region=ap-south-1", job_id))
            .await?;
        assert_eq!(res.status(), 200);

        Ok(())
    }

    #[tokio::test]
    async fn test_get_ip_bad_case() -> anyhow::Result<()> {
        let mut aws = TestAws::new(&[String::from("ap-south-1")]);

        for id in 1..4 {
            let temp_job_id = U256::from(id).to_be_bytes::<32>().encode_hex_with_prefix();
            let instance_metadata = InstanceMetadata::new(0).await;

            aws.instances
                .insert(temp_job_id.clone(), instance_metadata.clone());
        }

        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(vec![].into_boxed_slice());
        let bandwidth_rates: &'static [GBRateCard] = Box::leak(vec![].into_boxed_slice());
        let port = free_port();

        let job_id = U256::from(5).to_be_bytes::<32>().encode_hex_with_prefix();

        tokio::spawn(serve(
            aws.clone(),
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: job_id.clone(),
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            None,
        ));

        let hc = httpc_test::new_client(format!("http://localhost:{}", port))?;

        let res = hc
            .do_get(&format!("/ip?id={}&region=ap-south-1", job_id))
            .await?;
        assert_eq!(res.status(), 400);

        let body = res.json_body();
        assert!(body.is_err());

        let body = res.text_body();
        assert!(body.is_ok());

        let err_message = body.unwrap();
        assert_eq!(err_message, "BAD_REQUEST");

        Ok(())
    }

    #[tokio::test]
    async fn test_get_ip_bad_case_no_instances() -> anyhow::Result<()> {
        let aws = TestAws::new(&[String::from("ap-south-1")]);
        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(vec![].into_boxed_slice());
        let bandwidth_rates: &'static [GBRateCard] = Box::leak(vec![].into_boxed_slice());
        let port = free_port();

        let job_id = U256::from(1).to_be_bytes::<32>().encode_hex_with_prefix();

        tokio::spawn(serve(
            aws.clone(),
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: job_id.clone(),
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            None,
        ));

        let hc = httpc_test::new_client(format!("http://localhost:{}", port))?;

        let res = hc.do_get("/spec").await?;
        assert_eq!(res.status(), 200);

        let body = res.json_body();
        assert!(body.is_ok());

        let res = hc
            .do_get(&format!("/ip?id={}&region=ap-south-1", job_id))
            .await?;
        assert_eq!(res.status(), 400);

        let body = res.json_body();
        assert!(body.is_err());

        let body = res.text_body();
        assert!(body.is_ok());

        let err_message = body.unwrap();
        assert_eq!(err_message, "BAD_REQUEST");

        Ok(())
    }

    #[tokio::test]
    async fn test_handle_spec_request() -> anyhow::Result<()> {
        let aws = TestAws::new(&[String::from("ap-south-1")]);
        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(
            vec![RegionalRates {
                region: String::from("ap-south-1"),
                rate_cards: vec![
                    RateCard {
                        instance: String::from("m5a.16xlarge"),
                        min_rate: U256::from(810833333333333_i64),
                        cpu: 64,
                        memory: 256,
                        arch: String::from("amd64"),
                    },
                    RateCard {
                        instance: String::from("c6g.16xlarge"),
                        min_rate: U256::from(640722222222222_i64),
                        cpu: 64,
                        memory: 128,
                        arch: String::from("arm64"),
                    },
                    RateCard {
                        instance: String::from("c6i.4xlarge"),
                        min_rate: U256::from(207777777777777_i64),
                        cpu: 16,
                        memory: 32,
                        arch: String::from("amd64"),
                    },
                ],
            }]
            .into_boxed_slice(),
        );

        let bandwidth_rates: &'static [GBRateCard] = Box::leak(vec![].into_boxed_slice());
        let port = free_port();

        let job_id = U256::from(1).to_be_bytes::<32>().encode_hex_with_prefix();

        tokio::spawn(serve(
            aws.clone(),
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: job_id,
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            None,
        ));

        let hc = httpc_test::new_client(format!("http://localhost:{}", port))?;

        let res = hc.do_get("/spec").await?;
        assert_eq!(res.status(), 200);

        let body = res.json_body();
        assert!(body.is_ok());

        let body = json!(body.unwrap());
        // no terms configured, no terms advertised
        assert!(body.get("terms").is_none());
        let body: Vec<RegionalRates> =
            serde_json::from_value(body.get("min_rates").unwrap().clone()).unwrap();

        assert_eq!(body, compute_rates);

        Ok(())
    }

    #[tokio::test]
    async fn test_handle_bandwidth_request() -> anyhow::Result<()> {
        let aws = TestAws::new(&[String::from("ap-south-1")]);
        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(vec![].into_boxed_slice());

        let bandwidth_rates: &'static [GBRateCard] = Box::leak(
            vec![
                GBRateCard {
                    region: String::from("US East (Ohio)"),
                    region_code: String::from("us-east-2"),
                    rate: U256::from(90000000000000000_i64),
                },
                GBRateCard {
                    region: String::from("US East (N. Virginia)"),
                    region_code: String::from("us-east-1"),
                    rate: U256::from(90000000000000000_i64),
                },
                GBRateCard {
                    region: String::from("US West (N. California)"),
                    region_code: String::from("us-west-1"),
                    rate: U256::from(90000000000000000_i64),
                },
            ]
            .into_boxed_slice(),
        );
        let port = free_port();

        let job_id = U256::from(1).to_be_bytes::<32>().encode_hex_with_prefix();

        tokio::spawn(serve(
            aws.clone(),
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: job_id,
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            None,
        ));

        let hc = httpc_test::new_client(format!("http://localhost:{}", port))?;

        let res = hc.do_get("/bandwidth").await?;
        assert_eq!(res.status(), 200);

        let body = res.json_body();
        assert!(body.is_ok());

        let body = json!(body.unwrap());
        let body: Vec<GBRateCard> =
            serde_json::from_value(body.get("rates").unwrap().clone()).unwrap_or_default();

        assert_eq!(body, bandwidth_rates);

        Ok(())
    }

    async fn serve_terms(terms: Option<Arc<Terms>>) -> httpc_test::Client {
        let aws = TestAws::new(&[String::from("ap-south-1")]);
        let regions: &'static [String] =
            Box::leak(vec![String::from("ap-south-1")].into_boxed_slice());
        let compute_rates: &'static [RegionalRates] = Box::leak(vec![].into_boxed_slice());
        let bandwidth_rates: &'static [GBRateCard] = Box::leak(vec![].into_boxed_slice());
        let port = free_port();

        tokio::spawn(serve(
            aws,
            regions,
            compute_rates,
            bandwidth_rates,
            SocketAddr::from(([0, 0, 0, 0], port)),
            JobId {
                id: U256::from(1).to_be_bytes::<32>().encode_hex_with_prefix(),
                operator: "abc".into(),
                contract: "xyz".into(),
                chain: "123".into(),
            },
            terms,
        ));
        // wait for the listener
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        httpc_test::new_client(format!("http://localhost:{}", port)).unwrap()
    }

    // v1 in effect, v2 next
    async fn live_terms() -> (Arc<Terms>, Vec<TermsVersion>, u64) {
        let now = Terms::now();
        let versions = vec![version("1", 1, now - 1000), version("2", 2, now + 1000)];
        let terms = Terms::new(
            None,
            versions.clone(),
            Some(0),
            42161,
            PROVIDER,
            Box::new(MemStore::default()),
            None,
        )
        .await
        .unwrap();
        (Arc::new(terms), versions, now)
    }

    fn message_for(v: &TermsVersion, issued_at: u64) -> serde_json::Value {
        let mut m = vector_message();
        m["termsVersion"] = v.version.clone().into();
        m["termsUrl"] = v.url.clone().into();
        m["termsSha256"] = v.sha256.clone().into();
        m["effectiveAt"] = v.effective_at.into();
        m["issuedAt"] = issued_at.into();
        m
    }

    #[tokio::test]
    async fn test_spec_with_terms() -> anyhow::Result<()> {
        let (terms, versions, _) = live_terms().await;
        let hc = serve_terms(Some(terms)).await;

        let res = hc.do_get("/spec").await?;
        assert_eq!(res.status(), 200);
        let body = res.json_body()?;
        assert_eq!(
            body["terms"],
            json!({
                "current": {
                    "version": "1",
                    "url": versions[0].url,
                    "sha256": versions[0].sha256,
                    "effectiveAt": versions[0].effective_at,
                    "signature": "0x01",
                },
                "next": {
                    "version": "2",
                    "url": versions[1].url,
                    "sha256": versions[1].sha256,
                    "effectiveAt": versions[1].effective_at,
                    "signature": "0x01",
                },
            })
        );
        assert!(body.get("min_rates").is_some());

        // nothing in effect yet
        let now = Terms::now();
        let terms = Terms::new(
            None,
            vec![version("1", 1, now + 1000)],
            None,
            42161,
            PROVIDER,
            Box::new(MemStore::default()),
            None,
        )
        .await?;
        let hc = serve_terms(Some(Arc::new(terms))).await;
        let body = hc.do_get("/spec").await?.json_body()?;
        assert_eq!(body["terms"]["current"], json!(null));
        assert_eq!(body["terms"]["next"]["version"], json!("1"));

        Ok(())
    }

    #[tokio::test]
    async fn test_terms_routes_not_configured() -> anyhow::Result<()> {
        let hc = serve_terms(None).await;

        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": {}, "signature": "0x01" }),
            )
            .await?;
        assert_eq!(res.status(), 400);
        assert_eq!(res.json_body()?, json!({ "error": "terms_not_configured" }));

        let res = hc.do_get(&format!("/terms/acceptance/{}", OWNER)).await?;
        assert_eq!(res.status(), 400);
        assert_eq!(res.json_body()?, json!({ "error": "terms_not_configured" }));

        let res = hc.do_get(&format!("/terms/job/0x{:064x}", 1)).await?;
        assert_eq!(res.status(), 400);

        Ok(())
    }

    #[tokio::test]
    async fn test_terms_acceptance_routes() -> anyhow::Result<()> {
        let (terms, versions, now) = live_terms().await;
        let hc = serve_terms(Some(terms.clone())).await;

        // nothing accepted yet
        let res = hc.do_get(&format!("/terms/acceptance/{}", OWNER)).await?;
        assert_eq!(res.status(), 200);
        assert_eq!(res.json_body()?, json!({ "accepted": [] }));

        // bad bodies
        let res = hc
            .do_post("/terms/acceptance", json!({ "message": 1 }))
            .await?;
        assert_eq!(res.status(), 400);
        assert_eq!(res.json_body()?, json!({ "error": "bad_request" }));
        let m = message_for(&versions[0], now);
        let sig = sign_message(&m, OWNER_KEY);
        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": m, "signature": sig, "source": "x" }),
            )
            .await?;
        assert_eq!(res.json_body()?, json!({ "error": "bad_request" }));
        let big = "a".repeat(9000);
        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": m, "signature": big }),
            )
            .await?;
        assert_eq!(res.status(), 413);

        // error codes come through
        let mut stale = message_for(&versions[0], now - 700);
        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": stale, "signature": sign_message(&stale, OWNER_KEY) }),
            )
            .await?;
        assert_eq!(res.json_body()?, json!({ "error": "stale" }));
        stale["issuedAt"] = now.into();
        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": stale, "signature": sign_message(&stale, PROVIDER_KEY) }),
            )
            .await?;
        assert_eq!(res.json_body()?, json!({ "error": "bad_signature" }));

        // accepted
        let res = hc
            .do_post(
                "/terms/acceptance",
                json!({ "message": m, "signature": sig, "source": "hub" }),
            )
            .await?;
        assert_eq!(res.status(), 201);
        assert_eq!(
            res.json_body()?,
            json!({ "accepted": true, "version": "1" })
        );

        // listed, address case does not matter
        let res = hc
            .do_get(&format!(
                "/terms/acceptance/{}",
                OWNER.to_string().to_lowercase()
            ))
            .await?;
        let body = res.json_body()?;
        assert_eq!(body["accepted"][0]["version"], json!("1"));
        assert_eq!(body["accepted"][0]["sha256"], json!(versions[0].sha256));
        assert!(body["accepted"][0]["acceptedAt"].is_i64());

        let res = hc.do_get("/terms/acceptance/nope").await?;
        assert_eq!(res.status(), 400);

        Ok(())
    }

    #[tokio::test]
    async fn test_terms_job_route() -> anyhow::Result<()> {
        let (terms, versions, _) = live_terms().await;
        let hc = serve_terms(Some(terms.clone())).await;
        let job = format!("0x{:064x}", 7);

        let res = hc.do_get(&format!("/terms/job/{job}")).await?;
        assert_eq!(res.status(), 404);
        let res = hc.do_get("/terms/job/7").await?;
        assert_eq!(res.status(), 400);

        terms.report(
            &job,
            Some(JobTermsStatus {
                state: JobTermsState::StoppedTerms,
                required: Some(versions[1].terms_ref()),
                stopped_at: Some(1798600005),
            }),
        );
        let res = hc
            .do_get(&format!(
                "/terms/job/{}",
                job.to_uppercase().replace("0X", "0x")
            ))
            .await?;
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.json_body()?,
            json!({
                "state": "stopped_terms",
                "requiredVersion": "2",
                "requiredSha256": versions[1].sha256,
                "stoppedAt": 1798600005,
            })
        );

        terms.report(
            &job,
            Some(JobTermsStatus {
                state: JobTermsState::Ok,
                required: Some(versions[0].terms_ref()),
                stopped_at: None,
            }),
        );
        let res = hc.do_get(&format!("/terms/job/{job}")).await?;
        assert_eq!(res.json_body()?["state"], json!("ok"));
        assert_eq!(res.json_body()?["stoppedAt"], json!(null));

        Ok(())
    }
}
