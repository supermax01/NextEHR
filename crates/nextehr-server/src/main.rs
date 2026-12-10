use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::redacted::DataClass;
use nextehr_server::api::{AppState, build_router};
use nextehr_server::fhir_http::{HttpFhirStore, VendorProfile};
use nextehr_server::fixtures::{ensure_v10_demo_fixtures, seed_synthetic_patients};
use nextehr_server::llm::{
    AnthropicProvider, DeterministicMockProvider, GeminiProvider, LlmProvider,
    OpenAiCompatibleProvider,
};
use nextehr_server::rails::{
    PhotonHealthAdapter, SandboxErxRail, SandboxHiePullRail, SandboxLabRail,
};
use nextehr_server::smart_backend::SmartBackendSigner;
use nextehr_server::vault::EhrStore;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

fn parse_data_class_env() -> Result<DataClass, String> {
    match std::env::var("NEXTEHR_DATA_CLASS") {
        Ok(v) if v == "live_phi" => Ok(DataClass::LivePhi),
        Ok(v) if v == "synthetic_only" => Ok(DataClass::SyntheticOnly),
        Err(std::env::VarError::NotPresent) => Ok(DataClass::SyntheticOnly),
        Err(e) => Err(format!("Invalid NEXTEHR_DATA_CLASS env var: {}", e)),
        Ok(other) => Err(format!(
            "Invalid NEXTEHR_DATA_CLASS='{}'. Expected 'synthetic_only' or 'live_phi'.",
            other
        )),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|a| a == "--healthcheck") {
        let url = std::env::var("NEXTEHR_HEALTHCHECK_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080/api/v1/health".to_string());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()?;
        let ok = client
            .get(&url)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        std::process::exit(if ok { 0 } else { 1 });
    }

    let data_class = parse_data_class_env()?;

    if std::env::args().any(|a| a == "--verify-audit") {
        let hmac_key = std::env::var("NEXTEHR_AUDIT_HMAC_KEY")
            .unwrap_or_else(|_| "nextehr-dev-hmac-key-rotate-in-prod".to_string());
        let master_kek = std::env::var("NEXTEHR_MASTER_KEK")
            .unwrap_or_else(|_| "nextehr-dev-master-kek-rotate-in-prod".to_string());
        let res = EhrStore::open_from_env(hmac_key.as_bytes(), master_kek.as_bytes(), data_class)
            .and_then(|s| {
                s.verify_audit_chain()
                    .map_err(nextehr_core::fhir::StoreError::Backend)
            });
        match res {
            Ok(len) => {
                println!(
                    "{}",
                    serde_json::json!({ "audit_chain_valid": true, "chain_length": len })
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    serde_json::json!({ "audit_chain_valid": false, "error": e.to_string() })
                );
                std::process::exit(1);
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let (hmac_key, master_kek, jwt_secret) = if data_class == DataClass::LivePhi {
        let h = std::env::var("NEXTEHR_AUDIT_HMAC_KEY")
            .map_err(|_| "NEXTEHR_AUDIT_HMAC_KEY required in live_phi mode")?;
        let k = std::env::var("NEXTEHR_MASTER_KEK")
            .map_err(|_| "NEXTEHR_MASTER_KEK required in live_phi mode")?;
        let j = std::env::var("NEXTEHR_JWT_SECRET")
            .map_err(|_| "NEXTEHR_JWT_SECRET required in live_phi mode")?;
        if h.len() < 32 || k.len() < 32 || j.len() < 32 {
            return Err("NEXTEHR_AUDIT_HMAC_KEY, NEXTEHR_MASTER_KEK, and NEXTEHR_JWT_SECRET must each be >= 32 bytes in live_phi mode".into());
        }
        if h == k || h == j || k == j {
            return Err("NEXTEHR_AUDIT_HMAC_KEY, NEXTEHR_MASTER_KEK, and NEXTEHR_JWT_SECRET must be distinct in live_phi mode".into());
        }
        if h == "nextehr-dev-hmac-key-rotate-in-prod"
            || k == "nextehr-dev-master-kek-rotate-in-prod"
            || j == "nextehr-dev-jwt-secret-rotate-in-prod"
        {
            return Err("Development default secrets are forbidden in live_phi mode".into());
        }
        (h, k, j.into_bytes())
    } else {
        let h = std::env::var("NEXTEHR_AUDIT_HMAC_KEY")
            .unwrap_or_else(|_| "nextehr-dev-hmac-key-rotate-in-prod".to_string());
        let k = std::env::var("NEXTEHR_MASTER_KEK")
            .unwrap_or_else(|_| "nextehr-dev-master-kek-rotate-in-prod".to_string());
        let j = std::env::var("NEXTEHR_JWT_SECRET")
            .unwrap_or_else(|_| "nextehr-dev-jwt-secret-rotate-in-prod".to_string())
            .into_bytes();
        (h, k, j)
    };

    // Opens PostgreSQL 16 (`NEXTEHR_DATABASE_URL`) or SQLite (`NEXTEHR_DB_PATH`),
    // builds `MultiVersionKeyRing`, runs checksummed migrations v001..v003, and
    // enforces the KEK boot canary + live_phi TLS policy (exiting non-zero on failure).
    let store = EhrStore::open_from_env(hmac_key.as_bytes(), master_kek.as_bytes(), data_class)?;

    if data_class == DataClass::SyntheticOnly && !store.has_any_vault_initialized()? {
        seed_synthetic_patients(&store, Utc::now())?;
        tracing::info!(
            "Seeded synthetic US patients into NextEHR encrypted {} store",
            store.db_engine_name()
        );
    } else if data_class == DataClass::SyntheticOnly {
        ensure_v10_demo_fixtures(&store, Utc::now())?;
    }

    let baa_eligible = std::env::var("NEXTEHR_LLM_BAA_ELIGIBLE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let llm: Arc<dyn LlmProvider> = if let Ok(api_key) = std::env::var("NEXTEHR_LLM_API_KEY") {
        let provider_kind = std::env::var("NEXTEHR_LLM_PROVIDER")
            .unwrap_or_else(|_| "openai".to_string())
            .to_lowercase();
        match provider_kind.as_str() {
            "anthropic" => Arc::new(AnthropicProvider {
                api_key,
                base_url: std::env::var("NEXTEHR_LLM_BASE_URL")
                    .unwrap_or_else(|_| "https://api.anthropic.com".to_string()),
                model: std::env::var("NEXTEHR_LLM_MODEL")
                    .unwrap_or_else(|_| "claude-sonnet-4-5".to_string()),
                baa_eligible,
                client: reqwest::Client::new(),
            }),
            "gemini" => Arc::new(GeminiProvider {
                api_key,
                base_url: std::env::var("NEXTEHR_LLM_BASE_URL")
                    .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string()),
                model: std::env::var("NEXTEHR_LLM_MODEL")
                    .unwrap_or_else(|_| "gemini-2.5-flash".to_string()),
                baa_eligible,
                client: reqwest::Client::new(),
            }),
            _ => Arc::new(OpenAiCompatibleProvider {
                api_key,
                base_url: std::env::var("NEXTEHR_LLM_BASE_URL")
                    .unwrap_or_else(|_| "https://api.openai.com/v1".to_string()),
                model: std::env::var("NEXTEHR_LLM_MODEL")
                    .unwrap_or_else(|_| "gpt-4o-mini".to_string()),
                baa_eligible,
                client: reqwest::Client::new(),
            }),
        }
    } else {
        Arc::new(DeterministicMockProvider)
    };

    let erx_rail: Arc<dyn nextehr_server::rails::ErxRail> = if let (Ok(url), Ok(tok)) = (
        std::env::var("NEXTEHR_PHOTON_URL"),
        std::env::var("NEXTEHR_PHOTON_TOKEN"),
    ) {
        Arc::new(PhotonHealthAdapter {
            api_url: url,
            api_token: tok,
            client: reqwest::Client::new(),
        })
    } else {
        Arc::new(SandboxErxRail)
    };

    let public_base_url = std::env::var("NEXTEHR_PUBLIC_BASE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let frontend_base_url =
        std::env::var("NEXTEHR_FRONTEND_BASE_URL").unwrap_or_else(|_| public_base_url.clone());
    let smart_issuer_allowlist = match std::env::var("NEXTEHR_SMART_ALLOWED_ISSUERS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => nextehr_server::api::default_smart_issuer_allowlist(),
    };

    let remote_fhir = std::env::var("NEXTEHR_FHIR_BASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|base_url| {
            let vendor = match std::env::var("NEXTEHR_FHIR_VENDOR")
                .unwrap_or_else(|_| "helios_hfs".to_string())
                .to_lowercase()
                .as_str()
            {
                "medplum" => VendorProfile::Medplum,
                "epic_smart" => VendorProfile::EpicSmart,
                "oracle_smart" => VendorProfile::OracleSmart,
                "generic_fhir_r4" => VendorProfile::GenericFhirR4,
                _ => VendorProfile::HeliosHfs,
            };
            tracing::info!(
                "Configured live external FHIR store ({}) at {}",
                vendor.as_str(),
                base_url
            );
            HttpFhirStore::new(
                base_url,
                std::env::var("NEXTEHR_FHIR_TOKEN").ok(),
                vendor,
                Some(store.clone()),
            )
        });

    let smart_signer = match std::env::var("NEXTEHR_SMART_BACKEND_PKCS8_B64") {
        Ok(b64) if !b64.trim().is_empty() => {
            let der = STANDARD
                .decode(b64.trim())
                .map_err(|e| format!("Invalid NEXTEHR_SMART_BACKEND_PKCS8_B64 base64: {}", e))?;
            Arc::new(SmartBackendSigner::from_pkcs8("nextehr-sig-v1", &der)?)
        }
        _ => Arc::new(SmartBackendSigner::generate_ephemeral("nextehr-sig-v1")?),
    };

    let state = AppState {
        store: store.clone(),
        lexicon: Arc::new(ClinicalLexicon::default()),
        llm,
        data_class,
        jwt_secret,
        public_base_url,
        frontend_base_url,
        allow_loopback_ssrf_for_tests: data_class == DataClass::SyntheticOnly,
        smart_issuer_allowlist,
        erx_rail,
        lab_rail: Arc::new(SandboxLabRail),
        hie_rail: Arc::new(SandboxHiePullRail),
        remote_fhir,
        smart_signer,
    };

    let addr = std::env::var("NEXTEHR_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(
        "NextEHR v{} backend ({}) listening on http://{}",
        env!("CARGO_PKG_VERSION"),
        store.db_engine_name(),
        addr
    );
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
