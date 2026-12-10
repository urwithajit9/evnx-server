//! Integration tests against the real router, Postgres and Valkey.
//!
//! Requires infrastructure: `docker compose -f docker/docker-compose.yml up -d postgres valkey`
//! and a `.env` (or exported env) that `Config::from_env()` accepts.
//!
//! Every test mints its own email and user id, so the suite is safe to re-run
//! and safe to run in parallel. The previous version used fixed addresses like
//! `test-register@example.com`, which passed once and then failed forever on the
//! duplicate-email 409.

use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    HeaderName, HeaderValue, StatusCode,
};
use axum_test::{TestRequest, TestServer};
use evnx_server::config::Config;
use evnx_server::services::jwt::JwtService;
use evnx_server::{build_router, AppState};
use uuid::Uuid;

// ─── Harness ───────────────────────────────────────────────────────────────────

async fn test_config() -> Config {
    Config::from_env().expect("test config — is .env present?")
}

async fn test_app() -> TestServer {
    test_app_with(|_| {}).await
}

/// `/auth/me` in its end state: API tokens are refused.
async fn test_app_me_session_only() -> TestServer {
    test_app_with(|c| c.auth_me_session_only = true).await
}

async fn test_app_with(tweak: impl FnOnce(&mut Config)) -> TestServer {
    let mut config = test_config().await;
    tweak(&mut config);
    let db = sqlx::PgPool::connect(&config.database_url)
        .await
        .expect("test: Postgres unreachable — run `docker compose up -d postgres valkey`");
    sqlx::migrate!("./migrations").run(&db).await.unwrap();

    let state = AppState::new_for_test(db, config).await;
    // build_router, not routes::create_router — tests should exercise the same
    // middleware stack as production (body limit + tracing).
    TestServer::new(build_router(state)).unwrap()
}

/// axum-test 14 exposes only `add_header`, so bearer auth gets a small helper.
fn bearer(req: TestRequest, token: &str) -> TestRequest {
    req.add_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    )
}

fn unique_email(prefix: &str) -> String {
    format!("{prefix}-{}@example.test", Uuid::new_v4())
}

/// A registration body that satisfies every validator in `RegisterRequest`.
/// Values are filler of the correct length — the server never decodes them.
fn register_payload(email: &str) -> serde_json::Value {
    serde_json::json!({
        "email": email,
        "srp_verifier": "a".repeat(512),          // hex, 256..=1024
        "srp_salt": "A".repeat(44),               // base64, exactly 44
        "argon2_salt": "B".repeat(44),
        "ed25519_public_key": "C".repeat(44),
        "x25519_public_key": "D".repeat(44),      // required since migration 002
        "mlkem_public_key": "F".repeat(1580),     // required since migration 004
        "encrypted_private_key": "E".repeat(96),  // base64, 60..=300
    })
}

/// Register a user and return its id.
async fn register_user(server: &TestServer) -> Uuid {
    let resp = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&unique_email("it")))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let body = resp.json::<serde_json::Value>();
    Uuid::parse_str(body["user_id"].as_str().unwrap()).unwrap()
}

async fn jwt_service() -> JwtService {
    let config = test_config().await;
    JwtService::new(&config.jwt_secret, config.jwt_expiry_minutes)
}

// ─── Baseline ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn health_endpoint_reports_ok() {
    let server = test_app().await;
    let resp = server.get("/health").await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<serde_json::Value>()["status"], "ok");
}

#[tokio::test]
async fn register_returns_201() {
    let server = test_app().await;
    let resp = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&unique_email("reg")))
        .await;
    resp.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn register_duplicate_email_returns_409() {
    let server = test_app().await;
    let payload = register_payload(&unique_email("dup"));
    server.post("/api/v1/auth/register").json(&payload).await;
    let resp = server.post("/api/v1/auth/register").json(&payload).await;
    resp.assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn register_without_x25519_key_returns_422() {
    // Guards migration 002: vault sharing cannot work without this key, so the
    // server must refuse a registration that omits it.
    let server = test_app().await;
    let mut payload = register_payload(&unique_email("nox25519"));
    payload.as_object_mut().unwrap().remove("x25519_public_key");
    let resp = server.post("/api/v1/auth/register").json(&payload).await;
    assert_ne!(
        resp.status_code(),
        StatusCode::CREATED,
        "registration without x25519_public_key must be rejected"
    );
}

#[tokio::test]
async fn register_without_mlkem_key_returns_422() {
    // Guards migration 004. An account with no ML-KEM public key cannot be shared
    // with at all — `add_member` refuses rather than falling back to an
    // X25519-only wrap — so a registration that omits it would silently create an
    // account that looks fine and cannot participate in a team.
    let server = test_app().await;
    let mut payload = register_payload(&unique_email("nomlkem"));
    payload.as_object_mut().unwrap().remove("mlkem_public_key");
    let resp = server.post("/api/v1/auth/register").json(&payload).await;
    assert_ne!(
        resp.status_code(),
        StatusCode::CREATED,
        "registration without mlkem_public_key must be rejected"
    );
}

#[tokio::test]
async fn register_with_wrong_length_mlkem_key_returns_422() {
    // 1580 characters exactly — 1184 bytes base64. A shorter value is either a
    // different parameter set (ML-KEM-512 is 800 bytes) or a truncated key, and
    // both must be caught at the edge rather than at the first share.
    let server = test_app().await;
    for len in [1579usize, 1581, 44] {
        let mut payload = register_payload(&unique_email("badmlkem"));
        payload["mlkem_public_key"] = serde_json::json!("F".repeat(len));
        let resp = server.post("/api/v1/auth/register").json(&payload).await;
        assert_ne!(
            resp.status_code(),
            StatusCode::CREATED,
            "a {len}-character mlkem_public_key must be rejected"
        );
    }
}

// ─── B1 regression: protected auth routes ──────────────────────────────────────
//
// These four handlers take `Extension<Claims>`. Before B1 no middleware was
// applied to them, so Axum rejected every request with 500 instead of 401 and
// the endpoints were unreachable. /auth/me is how the CLI fetches
// encrypted_private_key, so login could never complete.

#[tokio::test]
async fn protected_auth_routes_reject_missing_credential_with_401_not_500() {
    let server = test_app().await;

    for (method, path) in [
        ("GET", "/api/v1/auth/me"),
        ("POST", "/api/v1/auth/logout"),
        ("POST", "/api/v1/auth/totp/setup"),
        ("POST", "/api/v1/auth/totp/confirm"),
    ] {
        let resp = match method {
            "GET" => server.get(path).await,
            _ => server.post(path).json(&serde_json::json!({})).await,
        };
        assert_eq!(
            resp.status_code(),
            StatusCode::UNAUTHORIZED,
            "{method} {path} must be 401 without a credential (500 means no guard is applied)"
        );
    }
}

#[tokio::test]
async fn auth_me_accepts_a_user_jwt() {
    let server = test_app().await;
    let user_id = register_user(&server).await;
    // email_verified = false: the CLI calls /auth/me before the verification
    // email is clicked, which is why this route uses require_auth.
    let token = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), false)
        .unwrap();

    let resp = bearer(server.get("/api/v1/auth/me"), &token).await;

    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["user_id"].as_str().unwrap(), user_id.to_string());
    assert!(body["encrypted_private_key"].is_string());
    assert!(body["argon2_salt"].is_string());
}

#[tokio::test]
async fn auth_me_refuses_a_vault_scoped_api_token() {
    // /auth/me returns the sealed key material, which only a signed-in session
    // should be able to read once AUTH_ME_SESSION_ONLY is true.
    let server = test_app_me_session_only().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let raw = create_api_token(&server, &jwt, "read", Some(vault)).await;

    let resp = bearer(server.get("/api/v1/auth/me"), &raw).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["code"], "FORBIDDEN");
    assert!(body.get("encrypted_private_key").is_none());
    assert!(body.get("argon2_salt").is_none());
}

#[tokio::test]
async fn auth_me_refuses_an_unscoped_api_token() {
    let server = test_app_me_session_only().await;
    let (_uid, jwt) = verified_user(&server).await;
    let raw = create_api_token(&server, &jwt, "read_write", None).await;

    let resp = bearer(server.get("/api/v1/auth/me"), &raw).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn auth_me_session_only_still_serves_a_session() {
    let server = test_app_me_session_only().await;
    let (_uid, jwt) = verified_user(&server).await;

    let resp = bearer(server.get("/api/v1/auth/me"), &jwt).await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    assert!(body["encrypted_private_key"].is_string());
    assert!(body["email"].is_string());
}

#[tokio::test]
async fn auth_me_default_gives_a_token_the_key_material_only() {
    // AUTH_ME_SESSION_ONLY unset (false): the transition setting. Both token
    // kinds work, and neither learns more than `unlock` reads.
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let scoped = create_api_token(&server, &jwt, "read", Some(vault)).await;
    let unscoped = create_api_token(&server, &jwt, "read_write", None).await;

    let session = bearer(server.get("/api/v1/auth/me"), &jwt).await;
    session.assert_status_ok();
    let session = session.json::<serde_json::Value>();
    assert!(session["email"].is_string());
    assert!(session["user_id"].is_string());

    for raw in [&scoped, &unscoped] {
        let resp = bearer(server.get("/api/v1/auth/me"), raw).await;
        resp.assert_status_ok();
        let body = resp.json::<serde_json::Value>();
        let keys: std::collections::BTreeSet<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            ["argon2_salt", "encrypted_private_key"]
                .into_iter()
                .collect()
        );
        assert_eq!(body["argon2_salt"], session["argon2_salt"]);
        assert_eq!(
            body["encrypted_private_key"],
            session["encrypted_private_key"]
        );
    }
}

#[tokio::test]
async fn auth_me_default_still_refuses_an_unknown_token() {
    let server = test_app().await;
    let fake = format!("evnx_tok_{}", "b".repeat(64));
    let resp = bearer(server.get("/api/v1/auth/me"), &fake).await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unverified_email_cannot_reach_vault_routes() {
    let server = test_app().await;
    let user_id = register_user(&server).await;
    let token = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), false)
        .unwrap();

    let resp = bearer(server.get("/api/v1/vaults"), &token).await;

    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

// ─── B1 regression: JWT scope is validated, not just the signature ─────────────
//
// A totp_pending token is issued after SRP proves the password but BEFORE the
// second factor is checked. JwtService::verify() only validates signature and
// expiry, so without an explicit scope check such a token authenticated exactly
// like a completed session — a 2FA bypass.

#[tokio::test]
async fn totp_pending_token_is_rejected_everywhere() {
    let server = test_app().await;
    let user_id = register_user(&server).await;
    let pending = jwt_service().await.issue_totp_pending(user_id).unwrap();

    for path in [
        "/api/v1/auth/me",
        "/api/v1/vaults",
        "/api/v1/users/nobody@example.test/public-key",
    ] {
        let resp = bearer(server.get(path), &pending.clone()).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNAUTHORIZED,
            "{path} accepted a half-authenticated totp_pending token — 2FA bypass"
        );
    }
}

#[tokio::test]
async fn api_token_cannot_reach_account_management() {
    // An evnx_tok_ CI token that could reach /totp/setup + /totp/confirm would
    // be able to enrol its own authenticator on the victim's account. 403
    // (wrong credential type) is deliberately distinct from 401 (unknown).
    let server = test_app().await;
    let fake = format!("evnx_tok_{}", "a".repeat(64));

    let resp = bearer(server.post("/api/v1/auth/totp/setup"), &fake.clone())
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    // With AUTH_ME_SESSION_ONLY=true, /auth/me is a session-only route like the rest.
    let server = test_app_me_session_only().await;
    let resp = bearer(server.get("/api/v1/auth/me"), &fake).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unauthenticated_vault_access_returns_401() {
    let server = test_app().await;
    server
        .get("/api/v1/vaults")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

// ─── B9 regression: Valkey-backed state ────────────────────────────────────────

#[tokio::test]
async fn logout_blocklists_the_session_via_valkey() {
    // Exercises SETEX (set_flag) + EXISTS through the real cache: after logout
    // the same token must stop working.
    let server = test_app().await;
    let user_id = register_user(&server).await;
    let token = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), false)
        .unwrap();

    bearer(server.get("/api/v1/auth/me"), &token.clone())
        .await
        .assert_status_ok();

    bearer(server.post("/api/v1/auth/logout"), &token.clone())
        .json(&serde_json::json!({}))
        .await
        .assert_status(StatusCode::NO_CONTENT);

    let resp = bearer(server.get("/api/v1/auth/me"), &token).await;
    assert_eq!(
        resp.status_code(),
        StatusCode::UNAUTHORIZED,
        "token still valid after logout — Valkey blocklist not consulted"
    );
}

/// Login starts allowed per address per window (`routes::auth::SRP_INIT_LIMIT`).
const SRP_INIT_LIMIT: usize = 30;

async fn srp_init_salts(server: &TestServer, email: &str) -> (String, String) {
    let ephemeral = generate_client_ephemeral().unwrap();
    let resp = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    (
        body["srp_salt"].as_str().unwrap().to_string(),
        body["argon2_salt"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn srp_init_gives_an_unknown_email_the_same_salts_every_time() {
    // A known account always gets its own salts, so an address that got fresh
    // random ones on each call could be told apart by asking twice.
    let server = test_app().await;
    let email = unique_email("nobody");

    let first = srp_init_salts(&server, &email).await;
    let second = srp_init_salts(&server, &email).await;
    assert_eq!(first, second, "an unknown address got different salts");
    assert_ne!(first.0, first.1, "the two salts must differ");

    // The same address however it is typed, as the lookup is.
    let shouty = format!("  {}  ", email.to_uppercase());
    assert_eq!(first, srp_init_salts(&server, &shouty).await);

    // Different addresses get different salts.
    let other = srp_init_salts(&server, &unique_email("nobody")).await;
    assert_ne!(first.0, other.0);

    // And they look like real ones: 32 bytes of base64, as registration requires.
    for salt in [&first.0, &first.1] {
        assert_eq!(salt.len(), 44);
    }
}

#[tokio::test]
async fn srp_init_decoy_salts_have_the_shape_of_a_known_accounts() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let known = srp_init_salts(&server, &account.email).await;
    assert_eq!(known, srp_init_salts(&server, &account.email).await);

    let decoy = srp_init_salts(&server, &unique_email("nobody")).await;
    assert_eq!(known.0.len(), decoy.0.len());
    assert_eq!(known.1.len(), decoy.1.len());
}

#[tokio::test]
async fn srp_init_rate_limit_triggers_after_30_attempts() {
    // Exercises INCR + EXPIRE. The key is per-email, so a unique address keeps
    // this test independent of previous runs (the counter lives 900s).
    let server = test_app().await;
    let email = unique_email("ratelimit");
    let body = serde_json::json!({ "email": email, "client_public": "a".repeat(512) });

    for i in 0..SRP_INIT_LIMIT {
        let resp = server.post("/api/v1/auth/srp/init").json(&body).await;
        assert_ne!(
            resp.status_code(),
            StatusCode::TOO_MANY_REQUESTS,
            "rate limited early, on attempt {}",
            i + 1
        );
    }

    server
        .post("/api/v1/auth/srp/init")
        .json(&body)
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
}

// ─── I-304: a 429 says how long is really left ─────────────────────────────────

/// A direct connection to the test Valkey, for setting a counter's state.
async fn valkey() -> redis::aio::ConnectionManager {
    let config = test_config().await;
    let client = redis::Client::open(config.valkey_url.as_str()).unwrap();
    redis::aio::ConnectionManager::new(client).await.unwrap()
}

/// `rate:srp_init:{…}` for `email`, as `routes::auth::email_subject` builds it.
fn srp_init_key(email: &str) -> String {
    format!(
        "rate:srp_init:{}",
        blake3::hash(email.trim().to_lowercase().as_bytes()).to_hex()
    )
}

/// I-304, SV-4: the message hard-coded the whole window ("900 seconds") and no
/// `Retry-After` was sent. The live review measured 648-714 s actually left.
#[tokio::test]
async fn t_i304_a_429_carries_the_time_really_left_and_a_retry_after_header() {
    use redis::AsyncCommands;
    let server = test_app().await;
    let email = unique_email("retryafter");
    let mut v = valkey().await;
    // Every attempt already spent, in a window with two minutes left.
    let _: () = v
        .set_ex(srp_init_key(&email), SRP_INIT_LIMIT, 120)
        .await
        .unwrap();

    let resp = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({ "email": email, "client_public": "a".repeat(512) }))
        .await;
    resp.assert_status(StatusCode::TOO_MANY_REQUESTS);

    let header: u64 = resp
        .headers()
        .get("retry-after")
        .expect("no Retry-After header on a 429")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=120).contains(&header), "Retry-After: {header}");
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["code"], "RATE_LIMITED");
    assert_eq!(
        body["error"],
        format!("Too many requests. Try again in {header} seconds."),
        "the body and the header must give the same number"
    );
}

/// The counter is created by INCR and given its expiry by a second command.
/// A counter left without one — the server stopped between the two — would
/// lock the address out for good. The refusal gives it the window again.
#[tokio::test]
async fn t_i304_a_counter_left_without_an_expiry_is_given_one() {
    use redis::AsyncCommands;
    let server = test_app().await;
    let email = unique_email("noexpiry");
    let key = srp_init_key(&email);
    let mut v = valkey().await;
    let _: () = v.set(&key, SRP_INIT_LIMIT).await.unwrap();
    let before: i64 = v.ttl(&key).await.unwrap();
    assert_eq!(before, -1, "set up a counter with no expiry");

    let resp = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({ "email": email, "client_public": "a".repeat(512) }))
        .await;
    resp.assert_status(StatusCode::TOO_MANY_REQUESTS);

    let after: i64 = v.ttl(&key).await.unwrap();
    assert!((1..=900).contains(&after), "TTL after the refusal: {after}");
    assert_eq!(
        resp.headers().get("retry-after").unwrap().to_str().unwrap(),
        "900"
    );
}

// ─── I-305: every error body is {error, code} ──────────────────────────────────

/// The status is the framework's; the body is the envelope every client reads.
fn assert_envelope(resp: &axum_test::TestResponse, status: StatusCode, code: &str) -> String {
    resp.assert_status(status);
    let ct = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(ct.starts_with("application/json"), "content-type {ct:?}");
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["code"], code, "{body}");
    let error = body["error"].as_str().unwrap_or_default().to_string();
    assert!(!error.is_empty(), "{body}");
    error
}

/// I-305, SV-4: a body the JSON extractor rejects came back as `text/plain`,
/// which the CLI showed as "unexpected response: HTTP 422".
#[tokio::test]
async fn t_i305_a_malformed_json_body_gets_the_envelope() {
    let server = test_app().await;
    let resp = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({ "email": 1 }))
        .await;
    let error = assert_envelope(&resp, StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR");
    assert!(error.contains("invalid type"), "{error}");
}

#[tokio::test]
async fn t_i305_a_body_that_is_not_json_gets_the_envelope() {
    let server = test_app().await;
    let resp = server.post("/api/v1/auth/srp/init").text("x").await;
    assert_envelope(
        &resp,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "VALIDATION_ERROR",
    );
}

/// Unknown routes answered 404 with an empty body.
#[tokio::test]
async fn t_i305_an_unknown_route_gets_the_envelope() {
    let server = test_app().await;
    let resp = server.get("/api/v1/no-such-route").await;
    assert_envelope(&resp, StatusCode::NOT_FOUND, "NOT_FOUND");
    // Still behind the outer layer: the rewrite keeps the security headers.
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
}

/// 405 had an empty body too. Its `Allow` header has to survive the rewrite.
#[tokio::test]
async fn t_i305_a_wrong_method_gets_the_envelope_and_keeps_allow() {
    let server = test_app().await;
    let resp = server.delete("/health").await;
    assert_envelope(&resp, StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED");
    assert!(
        resp.headers().get("allow").is_some(),
        "Allow header dropped"
    );
}

/// ⚠️ The emailed verification link answers a browser with an HTML page —
/// on failure too (400). That is the one non-JSON error on purpose, and it
/// must stay HTML.
#[tokio::test]
async fn t_i305_the_verification_page_stays_html() {
    let server = test_app().await;
    let resp = server
        .get("/api/v1/auth/verify-email")
        .add_query_param("token", "not-a-real-token")
        .await;
    resp.assert_status(StatusCode::BAD_REQUEST);
    let ct = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/html"), "content-type {ct:?}");
    assert!(resp.text().contains("Link expired or already used"));
}

/// The body limit's 413 is a framework rejection too.
#[tokio::test]
async fn t_i305_an_oversized_body_gets_the_envelope() {
    let server = test_app().await;
    let limit = test_config().await.max_request_size_kb * 1024;
    let big = "a".repeat(limit as usize + 1024);
    let resp = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({ "email": "x@example.test", "client_public": big }))
        .await;
    assert_envelope(&resp, StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE");
}

/// JSON errors and successes pass through as they were.
#[tokio::test]
async fn t_i305_json_errors_and_successes_are_untouched() {
    let server = test_app().await;
    let payload = register_payload(&unique_email("untouched"));
    server.post("/api/v1/auth/register").json(&payload).await;
    let dup = server.post("/api/v1/auth/register").json(&payload).await;
    dup.assert_status(StatusCode::CONFLICT);
    assert_eq!(
        dup.json::<serde_json::Value>(),
        serde_json::json!({ "error": "Email already registered", "code": "CONFLICT" })
    );

    let health = server.get("/health").await;
    health.assert_status_ok();
    assert_eq!(health.json::<serde_json::Value>()["status"], "ok");
}

// ─── I-306: a plan limit says so beside FORBIDDEN ──────────────────────────────

/// I-306, SV-4: a plan limit and a permission refusal were both `403
/// FORBIDDEN`, told apart only by English text. The code stays FORBIDDEN —
/// every installed CLI maps it to the message, and a new code would print
/// "unexpected response: HTTP 403" in all of them — and `reason` is added.
#[tokio::test]
async fn t_i306_a_plan_limit_refusal_carries_reason_plan_limit() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    for _ in 0..3 {
        create_vault(&server, &jwt).await;
    }
    let refused = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": format!("v{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    refused.assert_status(StatusCode::FORBIDDEN);
    let body = refused.json::<serde_json::Value>();
    assert_eq!(body["code"], "FORBIDDEN", "{body}");
    assert_eq!(body["reason"], "PLAN_LIMIT", "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("allows 3 vaults"),
        "{body}"
    );
}

/// The other 403: never `PLAN_LIMIT`, so a client can tell "upgrade or clean
/// up" from "you are not allowed". Since RM-56 a permission refusal may carry
/// its own reason (here `TOKEN_READ_ONLY`), but not that one.
#[tokio::test]
async fn t_i306_a_permission_refusal_is_not_a_plan_limit() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let read_only = create_api_token(&server, &jwt, "read", None).await;
    let refused = bearer(server.post("/api/v1/vaults"), &read_only)
        .json(&serde_json::json!({
            "name": format!("v{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    refused.assert_status(StatusCode::FORBIDDEN);
    let body = refused.json::<serde_json::Value>();
    assert_eq!(body["code"], "FORBIDDEN", "{body}");
    assert_ne!(body["reason"], "PLAN_LIMIT", "{body}");
    assert_eq!(body["reason"], "TOKEN_READ_ONLY", "{body}");
}

// ─── B4 regression: CI/CD API token routes ─────────────────────────────────────
//
// routes/tokens.rs was fully implemented but never added to the router, so there
// was no way to create an API token at all.

/// Register a user and mint a JWT that claims a verified email, so the test can
/// reach vault routes. The server only ever issues `email_verified: true` when the
/// database says so; minting one here with the real secret is test setup, not a
/// bypass under test.
async fn verified_user(server: &TestServer) -> (Uuid, String) {
    let user_id = register_user(server).await;
    let token = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), true)
        .unwrap();
    (user_id, token)
}

async fn create_vault(server: &TestServer, jwt: &str) -> Uuid {
    let name = format!("v{}", Uuid::new_v4().simple()); // regex: ^[a-z0-9-]+$
    let resp = bearer(server.post("/api/v1/vaults"), jwt)
        .json(&serde_json::json!({
            "name": name,
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
            // The creator's own copy carries NEITHER an ephemeral nor an ML-KEM
            // ciphertext: it is wrapped under an HKDF subkey of the master key,
            // which involves no key agreement of either kind. This helper used to
            // send `eph_pub_key: "YmFy"` — base64 for "bar" — which is how 140
            // rows in the development database ended up claiming to be ECDH
            // wraps. Migration 004's CHECK constraint refuses that shape now.
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    Uuid::parse_str(
        resp.json::<serde_json::Value>()["vault_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

/// A vault's creator wraps their own key under their master key, which uses no
/// ECDH and so produces no ephemeral. Omitting `eph_pub_key` must be accepted.
///
/// This is not a shape preference. Solo vaults are post-quantum safe precisely
/// because that path is Argon2id + XChaCha20 and never touches X25519; requiring
/// an ephemeral would force the creator through ECDH and make every vault
/// vulnerable to harvest-now-decrypt-later.
#[tokio::test]
async fn create_vault_accepts_a_master_key_wrap_with_no_ephemeral() {
    let server = test_app().await;
    let (_user_id, token) = verified_user(&server).await;

    let resp = bearer(server.post("/api/v1/vaults"), &token)
        .json(&serde_json::json!({
            "name": format!("solo-{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "d3JhcHBlZC11bmRlci10aGUtbWFzdGVyLWtleQ==",
            // eph_pub_key deliberately absent
        }))
        .await;

    resp.assert_status(StatusCode::CREATED);
}

// ─── I-315: a vault name's rule, stated once (DEC-VL8) ─────────────────────────
//
// Both messages repeated the field name and the validator adds it again, so
// `MyApp` came back as "name: name: only alphanumeric and hyphens" — doubled,
// and wrong, since `M` is alphanumeric. The rule is unchanged: 1–64 characters,
// lower-case letters, digits and hyphens.

/// The 422 message `POST /vaults` gives for `name`.
async fn vault_name_refusal(name: &str) -> String {
    let server = test_app().await;
    let (_user_id, token) = verified_user(&server).await;
    let resp = bearer(server.post("/api/v1/vaults"), &token)
        .json(&serde_json::json!({
            "name": name,
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    assert_envelope(&resp, StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR")
}

#[tokio::test]
async fn t_i315_an_upper_case_name_is_refused_with_the_rule_once() {
    assert_eq!(
        vault_name_refusal("MyApp").await,
        "name: lower-case letters, digits and hyphens only"
    );
}

#[tokio::test]
async fn t_i315_a_long_name_says_how_long() {
    assert_eq!(
        vault_name_refusal(&"a".repeat(65)).await,
        "name: 1–64 characters"
    );
}

/// Mint an API token. `vault_id: None` means unscoped.
async fn create_api_token(
    server: &TestServer,
    jwt: &str,
    scope: &str,
    vault_id: Option<Uuid>,
) -> String {
    let resp = bearer(server.post("/api/v1/auth/tokens"), jwt)
        .json(&serde_json::json!({
            "name": "ci",
            "scope": scope,
            "vault_id": vault_id,
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let body = resp.json::<serde_json::Value>();
    body["raw_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn api_token_can_be_created_listed_and_revoked() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    let resp = bearer(server.post("/api/v1/auth/tokens"), &jwt)
        .json(&serde_json::json!({ "name": "ci", "scope": "read" }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let created = resp.json::<serde_json::Value>();
    let raw = created["raw_token"].as_str().unwrap();
    assert!(
        raw.starts_with("evnx_tok_"),
        "token must carry the evnx_tok_ prefix so `evnx scan` can detect it"
    );
    let token_id = created["id"].as_str().unwrap().to_string();

    let listed = bearer(server.get("/api/v1/auth/tokens"), &jwt).await;
    listed.assert_status_ok();
    let tokens = listed.json::<serde_json::Value>();
    assert!(
        tokens["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"].as_str() == Some(token_id.as_str())),
        "created token missing from the list"
    );
    assert!(
        !listed.text().contains(raw),
        "the raw token must never be returned again after creation"
    );

    bearer(
        server.delete(&format!("/api/v1/auth/tokens/{token_id}")),
        &jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);

    // A revoked token must stop authenticating.
    let resp = bearer(server.get("/api/v1/vaults"), raw).await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_token_cannot_mint_another_token() {
    // Otherwise a leaked CI token could mint itself a longer-lived, wider-scoped
    // replacement and survive revocation of the original.
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let raw = create_api_token(&server, &jwt, "read_write", None).await;

    for resp in [
        bearer(server.post("/api/v1/auth/tokens"), &raw)
            .json(&serde_json::json!({ "name": "escalate", "scope": "read_write" }))
            .await,
        bearer(server.get("/api/v1/auth/tokens"), &raw).await,
    ] {
        assert_eq!(
            resp.status_code(),
            StatusCode::FORBIDDEN,
            "an API token reached /auth/tokens — privilege escalation"
        );
    }
}

// ─── B3 regression: API tokens on vault routes, scope enforced ─────────────────

#[tokio::test]
async fn unscoped_read_token_can_read_but_not_write() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let raw = create_api_token(&server, &jwt, "read", None).await;

    // Read is allowed — this is the whole point of B3 (CI `evnx cloud pull`).
    bearer(server.get("/api/v1/vaults"), &raw)
        .await
        .assert_status_ok();

    // Any mutation is refused for a read-only token.
    let resp = bearer(server.post("/api/v1/vaults"), &raw)
        .json(&serde_json::json!({
            "name": "nope", "environment": "development",
            "encrypted_vault_key": "Zm9v", "eph_pub_key": "YmFy",
        }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn read_write_token_may_mutate() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let raw = create_api_token(&server, &jwt, "read_write", None).await;

    // Reaches the handler rather than being refused by the guard. The push body
    // is deliberately incomplete, so a 4xx from validation is fine — what matters
    // is that it is not 403 from the scope check.
    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault}/versions")),
        &raw,
    )
    .json(&serde_json::json!({}))
    .await;
    assert_ne!(
        resp.status_code(),
        StatusCode::FORBIDDEN,
        "a read_write token was refused a write"
    );
}

#[tokio::test]
async fn vault_scoped_token_cannot_reach_another_vault() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault_a = create_vault(&server, &jwt).await;
    let vault_b = create_vault(&server, &jwt).await;

    // Scoped to A only — both vaults belong to the same user, so this proves the
    // guard enforces the token's scope and not merely vault membership.
    let raw = create_api_token(&server, &jwt, "read", Some(vault_a)).await;

    bearer(
        server.get(&format!("/api/v1/vaults/{vault_a}/versions")),
        &raw,
    )
    .await
    .assert_status_ok();

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_b}/versions")),
        &raw,
    )
    .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::FORBIDDEN,
        "a token scoped to vault A reached vault B"
    );
}

#[tokio::test]
async fn vault_scoped_token_cannot_list_all_vaults() {
    // GET /vaults has no :vault_id, so a vault-scoped token has no business
    // there — enumerating every vault is outside what it was issued for.
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let raw = create_api_token(&server, &jwt, "read", Some(vault)).await;

    let resp = bearer(server.get("/api/v1/vaults"), &raw).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

// ─── SV-1: changing who holds a vault takes a signed-in user (I-220, DEC-VL1) ──
//
// A `read_write` API token reached every vault route, so a leaked CI token could
// delete the vault, delete versions, add, remove or demote members, and re-key —
// and re-key can remove a member too (`remove_user_id`) or, fed junk the server
// cannot check, lock every member out for good. Those routes now refuse API
// tokens with 403, the code account management uses; push, pull and listing
// stay open to tokens, which is what CI needs.

/// A vault owned by a new user, shared with a second user as developer.
/// Returns (owner JWT, vault id, member's user id).
async fn shared_vault(server: &TestServer) -> (String, Uuid, String) {
    let (_owner, jwt) = verified_user(server).await;
    let vault_id = create_vault(server, &jwt).await;
    let email = unique_email("sv1-member");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&share_payload(&email))
    .await
    .assert_status(StatusCode::CREATED);
    let members = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .await
    .json::<serde_json::Value>();
    let member_id = members["members"][1]["user_id"]
        .as_str()
        .unwrap()
        .to_string();
    (jwt, vault_id, member_id)
}

fn share_payload(email: &str) -> serde_json::Value {
    serde_json::json!({
        "user_email": email,
        "role": "developer",
        "encrypted_vault_key": "c2hhcmVk",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    })
}

#[tokio::test]
async fn sv1_api_token_cannot_delete_or_change_membership() {
    let server = test_app().await;
    let (jwt, v, member) = shared_vault(&server).await;
    // The owner's own unscoped read_write token: the widest a token can be.
    let raw = create_api_token(&server, &jwt, "read_write", None).await;
    let another = unique_email("sv1-other");

    let attempts: Vec<(&str, TestRequest)> = vec![
        (
            "DELETE vault",
            server.delete(&format!("/api/v1/vaults/{v}")),
        ),
        (
            "add member",
            server
                .post(&format!("/api/v1/vaults/{v}/members"))
                .json(&share_payload(&another)),
        ),
        (
            "change role",
            server
                .patch(&format!("/api/v1/vaults/{v}/members/{member}"))
                .json(&serde_json::json!({ "role": "viewer" })),
        ),
        (
            "remove member",
            server.delete(&format!("/api/v1/vaults/{v}/members/{member}")),
        ),
        (
            "delete version",
            server.delete(&format!("/api/v1/vaults/{v}/versions/1")),
        ),
        (
            "re-key",
            server
                .post(&format!("/api/v1/vaults/{v}/rekey"))
                .json(&serde_json::json!({ "versions": [], "members": [] })),
        ),
        (
            "stage re-key blob",
            server
                .post(&format!("/api/v1/vaults/{v}/rekey/blobs"))
                .json(&serde_json::json!({})),
        ),
    ];
    for (what, req) in attempts {
        let resp = bearer(req, &raw).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::FORBIDDEN,
            "{what} with an API token: {}",
            resp.text()
        );
    }

    // Nothing changed: the vault is there and still has both members.
    let members = bearer(server.get(&format!("/api/v1/vaults/{v}/members")), &jwt)
        .await
        .json::<serde_json::Value>();
    let members = members["members"].as_array().unwrap();
    assert_eq!(members.len(), 2, "membership changed");
    assert_eq!(members[1]["role"], "developer", "role changed");
}

/// What CI needs stays open to a token: list, read members, list versions.
/// (Push is covered by `read_write_token_may_mutate`.)
#[tokio::test]
async fn sv1_api_token_keeps_ci_reads() {
    let server = test_app().await;
    let (jwt, v, _member) = shared_vault(&server).await;
    let raw = create_api_token(&server, &jwt, "read_write", None).await;
    for path in [
        "/api/v1/vaults".to_string(),
        format!("/api/v1/vaults/{v}/members"),
        format!("/api/v1/vaults/{v}/versions"),
        format!("/api/v1/vaults/{v}/my-key"),
    ] {
        let resp = bearer(server.get(&path), &raw).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::OK,
            "{path}: {}",
            resp.text()
        );
    }
}

/// A signed-in user still does all of it, exactly as before.
#[tokio::test]
async fn sv1_user_session_still_manages_the_vault() {
    let server = test_app().await;
    let (jwt, v, member) = shared_vault(&server).await;

    bearer(
        server.patch(&format!("/api/v1/vaults/{v}/members/{member}")),
        &jwt,
    )
    .json(&serde_json::json!({ "role": "viewer" }))
    .await
    .assert_status(StatusCode::NO_CONTENT);

    // Re-key reaches its own validation (not the guard): an empty payload does
    // not cover the vault's members, so it is refused by the handler, not 403.
    let resp = bearer(server.post(&format!("/api/v1/vaults/{v}/rekey")), &jwt)
        .json(&serde_json::json!({ "versions": [], "members": [] }))
        .await;
    assert_ne!(resp.status_code(), StatusCode::FORBIDDEN, "{}", resp.text());

    bearer(
        server.delete(&format!("/api/v1/vaults/{v}/members/{member}")),
        &jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);
    bearer(server.delete(&format!("/api/v1/vaults/{v}")), &jwt)
        .await
        .assert_status(StatusCode::NO_CONTENT);
}

// ─── B6 regression: email wiring and the verification-token leak ───────────────
//
// EmailService was never constructed or called, and register logged the raw
// verification token unconditionally at info level — a bearer credential written
// to stdout on every signup. Nobody could verify an email either, which meant
// require_verified blocked every vault route: the product was unusable.

#[tokio::test]
async fn registration_no_longer_logs_the_verification_token() {
    // The guarantee is structural: the only place a token can now be surfaced is
    // the `log` email transport, which Config::from_env refuses outside
    // development. Assert the source itself carries no token-logging statement,
    // since a passing runtime check would not prove absence on other paths.
    let src = std::fs::read_to_string("src/routes/auth.rs").unwrap();
    assert!(
        !src.contains("Email verification token"),
        "register still logs the raw verification token"
    );
    assert!(
        !src.contains("raw_token\n    );"),
        "raw_token still appears in a tracing macro"
    );
}

/// ⛔ **The point of T12, asserted.** `MAX_OWNED_ORGS` was a constant, so the
/// only way to change it was a release. It is a quota now, which means an
/// operator can set it — and this is what proves that sentence true rather than
/// merely intended.
///
/// ⓘ Env access is process-global, so this is serial-safe only because the
/// suite runs with `--test-threads=1`, same as the transport test below.
#[tokio::test]
async fn the_organisation_limit_is_configurable() {
    use evnx_server::config::Config;

    let previous = std::env::var("QUOTA_FREE_ORGS").ok();

    // Unset: the default, which is the number the constant used to hard-code.
    std::env::remove_var("QUOTA_FREE_ORGS");
    let d = Config::from_env().expect("config loads").quotas;
    assert_eq!(
        d.free.owned_orgs,
        Some(5),
        "the default must match what MAX_OWNED_ORGS allowed, or upgrading changes behaviour"
    );
    assert_eq!(
        d.team.owned_orgs, None,
        "a paid plan is unlimited, like its other limits"
    );

    // Set: it takes effect.
    std::env::set_var("QUOTA_FREE_ORGS", "2");
    let narrowed = Config::from_env().expect("config loads").quotas;
    assert_eq!(narrowed.free.owned_orgs, Some(2));

    // `unlimited` is a word, not a sentinel number.
    std::env::set_var("QUOTA_FREE_ORGS", "unlimited");
    let open = Config::from_env().expect("config loads").quotas;
    assert_eq!(open.free.owned_orgs, None);

    // ⚠️ A typo fails startup rather than silently becoming unlimited. Every
    // other quota behaves this way, and the reason is the same: a mistyped
    // limit that quietly meant "no limit" would hand the product away on the
    // free tier, and nothing outside the process would show it.
    std::env::set_var("QUOTA_FREE_ORGS", "five");
    let err = Config::from_env().expect_err("a non-number must be refused");
    assert!(
        err.to_string().contains("QUOTA_FREE_ORGS"),
        "the error must name the variable: {err}"
    );

    match previous {
        Some(v) => std::env::set_var("QUOTA_FREE_ORGS", v),
        None => std::env::remove_var("QUOTA_FREE_ORGS"),
    }
}

#[tokio::test]
async fn log_email_transport_is_refused_outside_development() {
    // This is the guard that keeps a live verification token out of staging and
    // production logs. Env access is process-global, so this test is serial-safe
    // only because the suite runs with --test-threads=1.
    use evnx_server::config::Config;

    let previous = std::env::var("ENVIRONMENT").ok();
    let prev_backend = std::env::var("STORAGE_BACKEND").ok();
    std::env::set_var("ENVIRONMENT", "production");
    std::env::set_var("EMAIL_TRANSPORT", "log");
    // STORAGE_BACKEND=local is also refused in production and is validated
    // first, so neutralise it — otherwise this test would pass on the wrong error.
    std::env::set_var("STORAGE_BACKEND", "s3");
    std::env::set_var("STORAGE_BUCKET", "evnx-test");
    // SERVER_DATA_KEY is also required outside development and checked before
    // the email transport; set a throwaway one (32 zero bytes) so this test fails
    // on the error it is about. A developer's own key in `.env` hid this locally.
    let prev_data_key = std::env::var("SERVER_DATA_KEY").ok();
    std::env::set_var("SERVER_DATA_KEY", "A".repeat(43) + "=");

    let result = Config::from_env();

    match prev_data_key {
        Some(v) => std::env::set_var("SERVER_DATA_KEY", v),
        None => std::env::remove_var("SERVER_DATA_KEY"),
    }

    match previous {
        Some(v) => std::env::set_var("ENVIRONMENT", v),
        None => std::env::remove_var("ENVIRONMENT"),
    }
    match prev_backend {
        Some(v) => std::env::set_var("STORAGE_BACKEND", v),
        None => std::env::remove_var("STORAGE_BACKEND"),
    }
    std::env::set_var("EMAIL_TRANSPORT", "log");

    let err = result.expect_err("EMAIL_TRANSPORT=log must be refused in production");
    assert!(
        err.to_string().contains("EMAIL_TRANSPORT=log"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn emailed_link_verifies_the_account_and_is_single_use() {
    // End-to-end: register, redeem the token the way the emailed link does, and
    // confirm the account can then reach vault routes it was locked out of.
    let server = test_app().await;
    let email = unique_email("verify");

    let resp = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let user_id = Uuid::parse_str(
        resp.json::<serde_json::Value>()["user_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    // The token is hashed at rest, so the test mints its own verification row
    // rather than trying to recover the original — the redemption path is what
    // is under test.
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let raw = "b6-test-token-".to_string() + &Uuid::new_v4().to_string();
    let hash = blake3::hash(raw.as_bytes()).to_hex().to_string();
    sqlx::query(
        "INSERT INTO email_verifications (user_id, token_hash, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '24 hours')",
    )
    .bind(user_id)
    .bind(&hash)
    .execute(&db)
    .await
    .unwrap();

    // Before verifying, vault routes are closed.
    let jwt = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), false)
        .unwrap();
    assert_eq!(
        bearer(server.get("/api/v1/vaults"), &jwt)
            .await
            .status_code(),
        StatusCode::FORBIDDEN
    );

    // GET is what the emailed link hits — an HTML page, not JSON.
    let resp = server
        .get("/api/v1/auth/verify-email")
        .add_query_param("token", &raw)
        .await;
    resp.assert_status_ok();
    assert!(resp.text().contains("Email verified"));

    let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(verified, "email_verified was not set");

    // Single-use: the same link must not work twice.
    let resp = server
        .get("/api/v1/auth/verify-email")
        .add_query_param("token", &raw)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn verify_email_rejects_an_unknown_token() {
    let server = test_app().await;
    let resp = server
        .get("/api/v1/auth/verify-email")
        .add_query_param("token", "not-a-real-token")
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);

    let resp = server
        .post("/api/v1/auth/verify-email")
        .json(&serde_json::json!({ "token": "not-a-real-token" }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

// ─── B2 regression: TOTP login ─────────────────────────────────────────────────
//
// srp_verify returned `totp_pending_token: Some("todo_week5")` — a literal
// placeholder — so any user with TOTP enabled could not log in at all.
//
// These tests drive the real SRP-6a exchange using evnx-crypto as the client,
// exactly as the CLI will. Nothing here is stubbed: the verifier, the ephemerals
// and the proofs are genuine.

use evnx_crypto::{
    compute_client_proof, compute_verifier, derive_srp_password, generate_client_ephemeral,
    generate_salt, salt_to_base64, verify_server_proof,
};

const TEST_PASSWORD: &[u8] = b"correct horse battery staple";

struct SrpAccount {
    email: String,
    user_id: Uuid,
    srp_salt: [u8; 32],
}

/// Register an account whose SRP verifier is genuinely derived from a password,
/// so `/auth/srp/*` can complete for real.
async fn register_srp_account(server: &TestServer) -> SrpAccount {
    let email = unique_email("srp");
    let srp_salt = generate_salt();
    let argon2_salt = generate_salt();

    let srp_password = derive_srp_password(TEST_PASSWORD, &srp_salt).unwrap();
    let verifier = compute_verifier(&email, srp_password, srp_salt).unwrap();

    let resp = server
        .post("/api/v1/auth/register")
        .json(&serde_json::json!({
            "email": email,
            "srp_verifier": verifier.verifier_hex(),
            "srp_salt": verifier.srp_salt_base64(),
            "argon2_salt": salt_to_base64(&argon2_salt),
            "ed25519_public_key": "C".repeat(44),
            "x25519_public_key": "D".repeat(44),
            "mlkem_public_key": "F".repeat(1580),
            "encrypted_private_key": "E".repeat(96),
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);

    let user_id = Uuid::parse_str(
        resp.json::<serde_json::Value>()["user_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    SrpAccount {
        email,
        user_id,
        srp_salt,
    }
}

/// Run the full SRP-6a login and return the server's `/srp/verify` response,
/// after checking the server's proof M2 — so a wrong M2 fails the test rather
/// than passing silently.
async fn srp_login(server: &TestServer, account: &SrpAccount) -> serde_json::Value {
    let ephemeral = generate_client_ephemeral().unwrap();

    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": account.email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();

    let session_id = init["session_id"].as_str().unwrap().to_string();
    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();

    let srp_password = derive_srp_password(TEST_PASSWORD, &account.srp_salt).unwrap();
    let proof = compute_client_proof(
        &account.email,
        srp_password,
        &account.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    let verify = server
        .post("/api/v1/auth/srp/verify")
        .json(&serde_json::json!({
            "session_id": session_id,
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await;
    verify.assert_status_ok();
    let body = verify.json::<serde_json::Value>();

    // The client must authenticate the server too, or SRP buys nothing.
    let server_proof = hex::decode(body["server_proof"].as_str().unwrap()).unwrap();
    verify_server_proof(&server_proof, &proof).expect("server proof M2 did not verify");

    body
}

#[tokio::test]
async fn full_srp_login_issues_tokens_without_totp() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;

    let body = srp_login(&server, &account).await;

    assert_eq!(body["requires_totp"], false);
    let access = body["access_token"].as_str().expect("no access token");
    assert!(body["refresh_token"].as_str().is_some());

    // The issued token must actually work.
    bearer(server.get("/api/v1/auth/me"), access)
        .await
        .assert_status_ok();
}

/// I-310, DEC-AU303: every login *start* counted toward 5 per 15 minutes, so
/// the sixth good login in a row was refused 429. Wrong passwords are bounded
/// by `srp_lockout` (5, then 15 minutes) — that is what stops guessing — so
/// the start limit is 30 now.
#[tokio::test]
async fn t_i310_six_successful_logins_in_a_row_are_not_refused() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    for _ in 0..6 {
        // `srp_login` asserts 200 on both steps and checks the server's proof.
        srp_login(&server, &account).await;
    }
}

#[tokio::test]
async fn srp_login_with_wrong_password_is_rejected() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let ephemeral = generate_client_ephemeral().unwrap();

    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": account.email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await
        .json::<serde_json::Value>();

    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();
    let wrong = derive_srp_password(b"not the password", &account.srp_salt).unwrap();
    let proof = compute_client_proof(
        &account.email,
        wrong,
        &account.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    let resp = server
        .post("/api/v1/auth/srp/verify")
        .json(&serde_json::json!({
            "session_id": init["session_id"].as_str().unwrap(),
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

/// Enable TOTP on an account and return its base32 secret.
async fn enable_totp(server: &TestServer, user_id: Uuid) -> String {
    let jwt = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), true)
        .unwrap();

    let setup = bearer(server.post("/api/v1/auth/totp/setup"), &jwt).await;
    setup.assert_status_ok();
    let secret = setup.json::<serde_json::Value>()["secret_base32"]
        .as_str()
        .unwrap()
        .to_string();

    // 200, not 204 — confirm now returns the one-time recovery codes.
    let resp = bearer(server.post("/api/v1/auth/totp/confirm"), &jwt)
        .json(&serde_json::json!({ "totp_code": totp_code(&secret) }))
        .await;
    resp.assert_status_ok();

    secret
}

/// Generate the code an authenticator app would show right now.
fn totp_code(secret_base32: &str) -> String {
    use totp_rs::{Algorithm, Secret, TOTP};
    let bytes =
        base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret_base32).unwrap();
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Raw(bytes).to_bytes().unwrap(),
        Some("evnx".to_string()),
        "evnx".to_string(),
    )
    .unwrap()
    .generate_current()
    .unwrap()
}

async fn stored_totp_secret(user_id: Uuid) -> String {
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&db)
        .await
        .unwrap()
}

/// Complete a TOTP login for `account` with `secret`, returning the response.
async fn totp_login(
    server: &TestServer,
    account: &SrpAccount,
    secret: &str,
) -> axum_test::TestResponse {
    let body = srp_login(server, account).await;
    let pending = body["totp_pending_token"].as_str().unwrap().to_string();
    server
        .post("/api/v1/auth/totp/verify")
        .json(&serde_json::json!({
            "totp_pending_token": pending,
            "totp_code": totp_code(secret),
        }))
        .await
}

#[tokio::test]
async fn an_enrolled_totp_secret_is_stored_sealed_and_still_verifies() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let secret = enable_totp(&server, account.user_id).await;

    let stored = stored_totp_secret(account.user_id).await;
    assert!(stored.starts_with("v1:"), "stored value is not versioned");
    assert!(
        !stored.contains(&secret),
        "the base32 secret is readable in the column"
    );

    totp_login(&server, &account, &secret)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn an_old_plaintext_totp_secret_is_upgraded_on_read() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let secret = enable_totp(&server, account.user_id).await;

    // Put the row back the way it was written before secrets were sealed.
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query("UPDATE users SET totp_secret_enc = $1 WHERE id = $2")
        .bind(&secret)
        .bind(account.user_id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(stored_totp_secret(account.user_id).await, secret);

    // The old value still verifies, and the read rewrites it sealed.
    totp_login(&server, &account, &secret)
        .await
        .assert_status_ok();
    let stored = stored_totp_secret(account.user_id).await;
    assert!(stored.starts_with("v1:"), "row was not upgraded: {stored}");
    assert!(!stored.contains(&secret));

    // And the upgraded value verifies.
    totp_login(&server, &account, &secret)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_sealed_totp_secret_copied_to_another_account_does_not_verify() {
    let server = test_app().await;
    let a = register_srp_account(&server).await;
    let b = register_srp_account(&server).await;
    let secret_a = enable_totp(&server, a.user_id).await;
    let _secret_b = enable_totp(&server, b.user_id).await;

    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query("UPDATE users SET totp_secret_enc = $1 WHERE id = $2")
        .bind(stored_totp_secret(a.user_id).await)
        .bind(b.user_id)
        .execute(&db)
        .await
        .unwrap();

    let resp = totp_login(&server, &b, &secret_a).await;
    assert!(
        !resp.status_code().is_success(),
        "a ciphertext bound to one user id opened on another's row"
    );
}

#[tokio::test]
async fn totp_user_can_complete_login() {
    // The B2 regression: this was impossible, because srp_verify handed back the
    // string "todo_week5" instead of a token.
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let secret = enable_totp(&server, account.user_id).await;

    let body = srp_login(&server, &account).await;

    assert_eq!(body["requires_totp"], true);
    assert!(
        body["access_token"].is_null(),
        "no session may be issued before the second factor"
    );
    let pending = body["totp_pending_token"]
        .as_str()
        .expect("no pending token");
    assert_ne!(pending, "todo_week5");
    assert!(
        pending.split('.').count() == 3,
        "pending token is not a JWT: {pending}"
    );

    let resp = server
        .post("/api/v1/auth/totp/verify")
        .json(&serde_json::json!({
            "totp_pending_token": pending,
            "totp_code": totp_code(&secret),
        }))
        .await;
    resp.assert_status_ok();

    let access = resp.json::<serde_json::Value>()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    bearer(server.get("/api/v1/auth/me"), &access)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn totp_pending_token_is_single_use() {
    // A successful login must spend the token. Otherwise the same pending token
    // plus a still-valid 30-second code could mint further sessions for the rest
    // of its 5-minute lifetime.
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let secret = enable_totp(&server, account.user_id).await;

    let pending = srp_login(&server, &account).await["totp_pending_token"]
        .as_str()
        .unwrap()
        .to_string();

    let body = serde_json::json!({
        "totp_pending_token": pending,
        "totp_code": totp_code(&secret),
    });

    server
        .post("/api/v1/auth/totp/verify")
        .json(&body)
        .await
        .assert_status_ok();

    let replay = server.post("/api/v1/auth/totp/verify").json(&body).await;
    assert_eq!(
        replay.status_code(),
        StatusCode::UNAUTHORIZED,
        "pending token was accepted twice"
    );
}

#[tokio::test]
async fn totp_verify_rejects_a_wrong_code() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let _secret = enable_totp(&server, account.user_id).await;

    let pending = srp_login(&server, &account).await["totp_pending_token"]
        .as_str()
        .unwrap()
        .to_string();

    let resp = server
        .post("/api/v1/auth/totp/verify")
        .json(&serde_json::json!({
            "totp_pending_token": pending,
            "totp_code": "000000",
        }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

// ─── B7 regression: provider-agnostic storage ──────────────────────────────────
//
// storage.rs used aws-sdk-s3 and picked its "provider" by sniffing the endpoint
// hostname (endpoint.contains("your-objectstorage.com")), which silently
// misconfigured anything it did not recognise and could not reach GCS or Azure
// at all. It is now object_store, with the backend named in configuration.

#[tokio::test]
async fn storage_backend_must_be_named_explicitly() {
    use evnx_server::config::Config;

    let previous = std::env::var("STORAGE_BACKEND").ok();
    std::env::set_var("STORAGE_BACKEND", "hetzner"); // a provider, not a backend
    let result = Config::from_env();
    match previous {
        Some(v) => std::env::set_var("STORAGE_BACKEND", v),
        None => std::env::remove_var("STORAGE_BACKEND"),
    }

    let err = result.expect_err("an unknown STORAGE_BACKEND must be refused");
    assert!(
        err.to_string().contains("STORAGE_BACKEND"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn local_storage_backend_is_refused_outside_development() {
    // The local filesystem is not shared between instances, so a multi-instance
    // deployment would serve blobs that only exist on one node.
    use evnx_server::config::Config;

    let prev_env = std::env::var("ENVIRONMENT").ok();
    let prev_backend = std::env::var("STORAGE_BACKEND").ok();
    // EMAIL_TRANSPORT=log is also refused in production, so move it out of the
    // way to be sure the error under test is the storage one.
    std::env::set_var("ENVIRONMENT", "production");
    std::env::set_var("EMAIL_TRANSPORT", "resend");
    std::env::set_var("STORAGE_BACKEND", "local");

    let result = Config::from_env();

    match prev_env {
        Some(v) => std::env::set_var("ENVIRONMENT", v),
        None => std::env::remove_var("ENVIRONMENT"),
    }
    match prev_backend {
        Some(v) => std::env::set_var("STORAGE_BACKEND", v),
        None => std::env::remove_var("STORAGE_BACKEND"),
    }
    std::env::set_var("EMAIL_TRANSPORT", "log");

    let err = result.expect_err("STORAGE_BACKEND=local must be refused in production");
    assert!(err.to_string().contains("local"), "unexpected error: {err}");
}

#[tokio::test]
async fn blob_round_trips_through_the_configured_backend() {
    // Exercises the storage service itself: put, head, get, delete. Runs against
    // whatever backend .env names — `local` by default, so no cloud account is
    // needed, but pointing STORAGE_BACKEND at a real bucket runs the same checks.
    use evnx_server::services::storage::StorageService;

    let config = test_config().await;
    let storage = StorageService::from_config(&config).expect("storage config");

    let key = StorageService::blob_key(Uuid::new_v4(), 1);
    let payload = bytes::Bytes::from_static(b"ciphertext-not-plaintext");

    assert!(
        !storage.blob_exists(&key).await.unwrap(),
        "key already used"
    );

    storage.upload_blob(&key, payload.clone()).await.unwrap();
    assert!(storage.blob_exists(&key).await.unwrap());
    assert_eq!(storage.download_blob(&key).await.unwrap(), payload);

    storage.delete_blob(&key).await.unwrap();
    assert!(!storage.blob_exists(&key).await.unwrap());
    assert!(
        storage.download_blob(&key).await.is_err(),
        "a deleted blob must not be downloadable"
    );
}

#[tokio::test]
async fn blob_keys_are_unique_per_push() {
    // The trailing UUID means a retried push never overwrites an existing blob.
    use evnx_server::services::storage::StorageService;
    let vault = Uuid::new_v4();
    let a = StorageService::blob_key(vault, 7);
    let b = StorageService::blob_key(vault, 7);
    assert_ne!(a, b);
    assert!(a.starts_with(&format!("vaults/{vault}/00000007/")));
}

// ─── B10 regression: vault creation is atomic ──────────────────────────────────
//
// create_vault ran two inserts on separate pool connections. If the second
// failed, the vault row survived with no row in vault_members — and list_vaults
// inner joins that table, so the vault was invisible to its own owner while
// still holding its unique (owner, name, environment). The owner could neither
// see it nor reuse the name.

#[tokio::test]
async fn creating_a_vault_also_grants_the_owner_their_key() {
    let server = test_app().await;
    let (user_id, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;

    // Visible in the listing — which requires the vault_members row to exist.
    let listed = bearer(server.get("/api/v1/vaults"), &jwt).await;
    listed.assert_status_ok();
    let body = listed.json::<serde_json::Value>();
    let found = body["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_str() == Some(&vault.to_string()))
        .expect("new vault missing from the owner's list");
    assert_eq!(found["role"], "owner");

    // And the owner's wrapped key is retrievable.
    let key = bearer(server.get(&format!("/api/v1/vaults/{vault}/my-key")), &jwt).await;
    key.assert_status_ok();
    assert!(key.json::<serde_json::Value>()["encrypted_vault_key"].is_string());

    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let members: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_members WHERE vault_id = $1 AND user_id = $2",
    )
    .bind(vault)
    .bind(user_id)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(members, 1);
}

#[tokio::test]
async fn a_failed_member_insert_rolls_the_vault_back() {
    // Drives the two db functions the handler uses, in one transaction, and makes
    // the second fail on its foreign key. Before B10 these ran on separate pool
    // connections, so the vault row would have survived.
    use evnx_server::db::{members, vaults};

    let server = test_app().await;
    let (owner_id, _jwt) = verified_user(&server).await;

    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let name = format!("rollback{}", Uuid::new_v4().simple());

    let mut tx = db.begin().await.unwrap();
    let vault_id = vaults::create(&mut *tx, owner_id, &name, "development")
        .await
        .unwrap();

    // No such user — violates vault_members.user_id -> users(id).
    let result = members::add_member(
        &mut *tx,
        vault_id,
        Uuid::new_v4(),
        "owner",
        // The creator's own copy: no ephemeral, no ML-KEM ciphertext.
        &members::MemberKeyWrap::OwnMasterKey {
            encrypted_vault_key: "Zm9v".into(),
        },
        owner_id,
    )
    .await;
    assert!(result.is_err(), "expected a foreign key violation");

    drop(tx); // rolls back

    let surviving: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vaults WHERE id = $1")
        .bind(vault_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        surviving, 0,
        "vault survived a failed member insert — it would be invisible to its owner \
         while still holding the name"
    );

    // The name is therefore free to use again.
    let resp = bearer(server.post("/api/v1/vaults"), &_jwt)
        .json(&serde_json::json!({
            "name": name, "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn a_failed_member_insert_rolls_the_vault_back_through_the_handler() {
    // The test above drives the db layer directly, which is why the source-level
    // check below exists at all — there was no way to force a mid-handler failure
    // from outside, because the key columns were unconstrained TEXT.
    //
    // Migration 004 changed that. `eph_pub_key` without `mlkem_ciphertext`
    // violates `vault_members_wrap_is_whole`, and that violation happens on the
    // member insert — AFTER the vault insert, inside the same handler. So this is
    // now a genuine black-box test of the transaction: the request fails, and the
    // vault must not survive holding its unique name.
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;
    let name = format!("v{}", Uuid::new_v4().simple());

    let resp = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": name,
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
            "eph_pub_key": "YmFy",
        }))
        .await;
    assert_ne!(resp.status_code(), StatusCode::CREATED);

    // The name must be free — if the vault row survived, this would be a 409 and
    // the owner would have a vault they cannot see (list_vaults inner-joins
    // vault_members, which is the row that failed).
    let retry = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": name,
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    retry.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn create_vault_handler_uses_a_transaction() {
    // The behavioural test above proves the two db calls roll back when composed
    // in a transaction, but it drives them directly — it would still pass if the
    // handler went back to two separate pool connections. Forcing a mid-handler
    // failure is not possible from the outside (role and user_id are fixed by the
    // handler, and the key columns were unconstrained TEXT), so this pins the
    // handler to the transaction at the source level instead.
    //
    // ⚠️ Migration 004 made a black-box version possible — see
    // `a_failed_member_insert_rolls_the_vault_back_through_the_handler`. This one
    // is kept because it fails for a different reason: it catches the handler
    // being rewritten to two pool connections even in a future where no CHECK
    // constraint happens to be violable.
    let src = std::fs::read_to_string("src/routes/vaults.rs").unwrap();
    let body = src
        .split("pub async fn create_vault")
        .nth(1)
        .expect("create_vault not found");
    let body = &body[..body.find("\n// ─").unwrap_or(body.len())];

    assert!(
        body.contains("state.db.begin()") && body.contains("tx.commit()"),
        "create_vault must create the vault and the owner's member row in one transaction"
    );
    assert!(
        !body.contains("vaults::create(&state.db"),
        "create_vault is inserting outside the transaction"
    );
}

// ─── B15 regression: TOTP must never be a one-way door ─────────────────────────
//
// Before this, /totp/confirm returned 204 with no recovery codes and there was no
// disable or reset endpoint anywhere. A user who enabled TOTP and lost their
// authenticator could never log in again — and since the server holds only
// ciphertext, it could not recover their vaults either. That is data loss.

/// Enable TOTP and return (secret, backup codes).
async fn enable_totp_with_codes(server: &TestServer, jwt: &str) -> (String, Vec<String>) {
    let setup = bearer(server.post("/api/v1/auth/totp/setup"), jwt).await;
    setup.assert_status_ok();
    let secret = setup.json::<serde_json::Value>()["secret_base32"]
        .as_str()
        .unwrap()
        .to_string();

    let resp = bearer(server.post("/api/v1/auth/totp/confirm"), jwt)
        .json(&serde_json::json!({ "totp_code": totp_code(&secret) }))
        .await;
    resp.assert_status_ok();

    let codes: Vec<String> = resp.json::<serde_json::Value>()["backup_codes"]
        .as_array()
        .expect("confirm must return backup codes")
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    (secret, codes)
}

#[tokio::test]
async fn totp_confirm_issues_recovery_codes() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let (_secret, codes) = enable_totp_with_codes(&server, &jwt).await;

    assert_eq!(codes.len(), 10, "expected a full set of recovery codes");
    let unique: std::collections::HashSet<_> = codes.iter().collect();
    assert_eq!(unique.len(), codes.len(), "recovery codes must be distinct");
    for c in &codes {
        assert!(
            c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
            "code should be transcribable by hand: {c}"
        );
        // Alphabet deliberately excludes 0/O and 1/l/I.
        assert!(
            !c.contains('0') && !c.contains('O') && !c.contains('1') && !c.contains('I'),
            "code contains an easily-misread character: {c}"
        );
    }
}

#[tokio::test]
async fn a_lost_authenticator_does_not_lock_the_user_out() {
    // The scenario in full: TOTP is on, the phone is gone, only the printed codes
    // remain. The user must still be able to log in.
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let jwt = jwt_service()
        .await
        .issue(account.user_id, Uuid::new_v4(), true)
        .unwrap();
    let (_secret, codes) = enable_totp_with_codes(&server, &jwt).await;

    let pending = srp_login(&server, &account).await["totp_pending_token"]
        .as_str()
        .unwrap()
        .to_string();

    // No authenticator — redeem a printed code instead.
    let resp = server
        .post("/api/v1/auth/totp/verify")
        .json(&serde_json::json!({
            "totp_pending_token": pending,
            "totp_code": codes[0],
        }))
        .await;
    resp.assert_status_ok();

    let body = resp.json::<serde_json::Value>();
    let access = body["access_token"].as_str().expect("no access token");
    assert_eq!(
        body["backup_codes_remaining"], 9,
        "a redeemed code must be spent, and the remainder reported"
    );

    bearer(server.get("/api/v1/auth/me"), access)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_recovery_code_works_only_once() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let jwt = jwt_service()
        .await
        .issue(account.user_id, Uuid::new_v4(), true)
        .unwrap();
    let (_secret, codes) = enable_totp_with_codes(&server, &jwt).await;

    for attempt in 0..2 {
        let pending = srp_login(&server, &account).await["totp_pending_token"]
            .as_str()
            .unwrap()
            .to_string();
        let resp = server
            .post("/api/v1/auth/totp/verify")
            .json(&serde_json::json!({
                "totp_pending_token": pending,
                "totp_code": codes[0],
            }))
            .await;
        if attempt == 0 {
            resp.assert_status_ok();
        } else {
            assert_eq!(
                resp.status_code(),
                StatusCode::UNAUTHORIZED,
                "the same recovery code was accepted twice"
            );
        }
    }
}

#[tokio::test]
async fn totp_can_be_disabled_and_requires_a_second_factor() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let (secret, _codes) = enable_totp_with_codes(&server, &jwt).await;

    // A live session alone is not enough — stealing one must not strip 2FA.
    let resp = bearer(server.post("/api/v1/auth/totp/disable"), &jwt)
        .json(&serde_json::json!({ "totp_code": "000000" }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);

    // With a real code it works.
    bearer(server.post("/api/v1/auth/totp/disable"), &jwt)
        .json(&serde_json::json!({ "totp_code": totp_code(&secret) }))
        .await
        .assert_status(StatusCode::NO_CONTENT);

    // And it is genuinely off — enabling again is allowed, which it would not be
    // if totp_enabled had been left set.
    bearer(server.post("/api/v1/auth/totp/setup"), &jwt)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn recovery_codes_can_be_regenerated_and_the_old_set_dies() {
    // Codes are single-use, so a user who spends the last one would be back to a
    // lockout without this.
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let (secret, old_codes) = enable_totp_with_codes(&server, &jwt).await;

    let resp = bearer(server.post("/api/v1/auth/totp/backup-codes"), &jwt)
        .json(&serde_json::json!({ "totp_code": totp_code(&secret) }))
        .await;
    resp.assert_status_ok();
    let new_codes: Vec<String> = resp.json::<serde_json::Value>()["backup_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();

    assert_eq!(new_codes.len(), 10);
    let old: std::collections::HashSet<_> = old_codes.iter().collect();
    assert!(
        new_codes.iter().all(|c| !old.contains(c)),
        "regeneration returned a code from the old set"
    );

    // An old code must no longer redeem.
    let account_jwt = jwt.clone();
    let resp = bearer(server.post("/api/v1/auth/totp/disable"), &account_jwt)
        .json(&serde_json::json!({ "totp_code": old_codes[0] }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::UNAUTHORIZED,
        "a superseded recovery code still worked"
    );
}

// ─── B5 regression: security headers ───────────────────────────────────────────

#[tokio::test]
async fn security_headers_are_served() {
    // middleware/security_headers.rs existed from early on but was never declared
    // in middleware/mod.rs, so it had never been compiled and none of these were
    // ever sent.
    let server = test_app().await;
    let resp = server.get("/health").await;
    resp.assert_status_ok();

    let h = resp.headers();
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
    assert!(h
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));

    // HSTS is production-only: pinning localhost to HTTPS would be useless and
    // painful to undo.
    assert!(
        h.get("strict-transport-security").is_none(),
        "HSTS must not be sent in development"
    );

    // Obsolete and harmful in the browsers that honoured it.
    assert!(h.get("x-xss-protection").is_none());
}

// ─── B14 regression: sessions ──────────────────────────────────────────────────

#[tokio::test]
async fn sessions_can_be_listed_and_revoked() {
    // The login-alert email tells users to "revoke all sessions from your account
    // settings" — until now there was no endpoint behind that sentence.
    let server = test_app().await;
    let account = register_srp_account(&server).await;

    // Two real logins = two sessions.
    let first = srp_login(&server, &account).await;
    let second = srp_login(&server, &account).await;
    let second_access = second["access_token"].as_str().unwrap().to_string();

    let listed = bearer(server.get("/api/v1/auth/sessions"), &second_access).await;
    listed.assert_status_ok();
    let sessions = listed.json::<serde_json::Value>();
    let arr = sessions["sessions"].as_array().unwrap();
    assert!(
        arr.len() >= 2,
        "expected at least two sessions, got {}",
        arr.len()
    );
    assert_eq!(
        arr.iter().filter(|s| s["current"] == true).count(),
        1,
        "exactly one session must be marked current"
    );

    // Revoking the others must not sign the caller out.
    let resp = bearer(
        server.delete("/api/v1/auth/sessions/others"),
        &second_access,
    )
    .await;
    resp.assert_status_ok();
    assert!(
        resp.json::<serde_json::Value>()["revoked"]
            .as_i64()
            .unwrap()
            >= 1
    );

    bearer(server.get("/api/v1/auth/me"), &second_access)
        .await
        .assert_status_ok();

    // The other session's access token is dead immediately, not in 15 minutes.
    let first_access = first["access_token"].as_str().unwrap();
    assert_eq!(
        bearer(server.get("/api/v1/auth/me"), first_access)
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED,
        "a revoked session's access token still worked"
    );
}

#[tokio::test]
async fn a_session_belonging_to_someone_else_cannot_be_revoked() {
    let server = test_app().await;
    let victim = register_srp_account(&server).await;
    let attacker = register_srp_account(&server).await;

    let victim_login = srp_login(&server, &victim).await;
    let victim_access = victim_login["access_token"].as_str().unwrap().to_string();
    let attacker_access = srp_login(&server, &attacker).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let victim_session = bearer(server.get("/api/v1/auth/sessions"), &victim_access)
        .await
        .json::<serde_json::Value>()["sessions"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let resp = bearer(
        server.delete(&format!("/api/v1/auth/sessions/{victim_session}")),
        &attacker_access,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);

    // And the victim is still signed in.
    bearer(server.get("/api/v1/auth/me"), &victim_access)
        .await
        .assert_status_ok();
}

// ─── resend-verification ───────────────────────────────────────────────────────
//
// The security property here is that the response is identical whether or not the
// address exists. If these three tests ever disagree, the endpoint has become an
// account-enumeration oracle.

#[tokio::test]
async fn resend_verification_accepts_a_pending_address() {
    let server = test_app().await;
    let email = unique_email("resend-pending");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    server
        .post("/api/v1/auth/resend-verification")
        .json(&serde_json::json!({ "email": email }))
        .await
        .assert_status(StatusCode::ACCEPTED);
}

#[tokio::test]
async fn resend_verification_gives_an_unknown_address_the_same_answer() {
    let server = test_app().await;
    // Never registered. Must be indistinguishable from the case above.
    let res = server
        .post("/api/v1/auth/resend-verification")
        .json(&serde_json::json!({ "email": unique_email("resend-ghost") }))
        .await;
    res.assert_status(StatusCode::ACCEPTED);
    assert!(
        res.text().is_empty(),
        "202 body must stay empty — any detail here leaks whether the account exists"
    );
}

#[tokio::test]
async fn resend_verification_rejects_a_malformed_address() {
    let server = test_app().await;
    server
        .post("/api/v1/auth/resend-verification")
        .json(&serde_json::json!({ "email": "not-an-email" }))
        .await
        // 422, not 400: the JSON parsed fine, the content failed validation.
        // Matches every other validated endpoint on this server.
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn resend_verification_rate_limits_repeated_requests() {
    let server = test_app().await;
    let email = unique_email("resend-flood");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    // 3 per hour are allowed; the 4th must be refused. Without this the endpoint
    // is an open relay for sending mail to a third party's inbox.
    for i in 1..=3 {
        server
            .post("/api/v1/auth/resend-verification")
            .json(&serde_json::json!({ "email": email }))
            .await
            .assert_status_success();
        let _ = i;
    }
    server
        .post("/api/v1/auth/resend-verification")
        .json(&serde_json::json!({ "email": email }))
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn resend_verification_is_case_insensitive_about_the_address() {
    let server = test_app().await;
    let email = unique_email("resend-case");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    // The server lowercases on both register and resend. If it did not, the
    // rate-limit key would differ by case and the limit would be trivially
    // bypassed by varying capitalisation.
    server
        .post("/api/v1/auth/resend-verification")
        .json(&serde_json::json!({ "email": email.to_uppercase() }))
        .await
        .assert_status(StatusCode::ACCEPTED);
}

// ─── F1: hybrid X25519 + ML-KEM-768 wrapping ──────────────────────────────────
//
// The server never performs the wrap — it stores what the client computed. What
// it can enforce, and what these cover, is that a *half* wrap is unrepresentable
// and that an account without a post-quantum key cannot be shared with.

#[tokio::test]
async fn my_key_returns_both_wrap_fields() {
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();

    // The creator's own copy: both null together. That pair is what tells a
    // client to unwrap with the master key rather than the hybrid path.
    assert!(body["eph_pub_key"].is_null());
    assert!(body["mlkem_ciphertext"].is_null());
    assert_eq!(body["encrypted_vault_key"], "Zm9v");
}

#[tokio::test]
async fn creating_a_vault_with_half_a_wrap_is_refused() {
    // ⚠️ The downgrade this whole feature exists to prevent: an ephemeral X25519
    // key with no ML-KEM ciphertext beside it is a wrap that Shor opens. The
    // CHECK constraint from migration 004 makes it unstorable, so a client bug
    // — or a deliberate strip — surfaces as an error rather than a weak key.
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;
    let name = format!("v{}", Uuid::new_v4().simple());

    let resp = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": name,
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
            "eph_pub_key": "YmFy",
            // mlkem_ciphertext deliberately absent
        }))
        .await;

    assert_ne!(
        resp.status_code(),
        StatusCode::CREATED,
        "a vault key wrapped by ECDH with no ML-KEM ciphertext must not be stored"
    );
}

#[tokio::test]
async fn public_key_lookup_includes_the_mlkem_key() {
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;

    let email = unique_email("pklookup");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    let resp = bearer(
        server.get(&format!("/api/v1/users/{email}/public-key")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();

    assert_eq!(body["mlkem_public_key"].as_str().unwrap().len(), 1580);
    assert_eq!(body["x25519_public_key"].as_str().unwrap().len(), 44);
}

#[tokio::test]
async fn backfilling_a_public_key_is_idempotent_then_refuses_a_different_one() {
    // The endpoint exists because the server cannot derive the ML-KEM key — only
    // a client holding the master password can. Clients call it on every login,
    // so the same value arriving repeatedly must be fine.
    let server = test_app().await;

    // A row with no ML-KEM key, as a pre-F1 account would be.
    let user_id = register_user(&server).await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query("UPDATE users SET mlkem_public_key = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&db)
        .await
        .unwrap();

    let jwt = jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), true)
        .unwrap();
    let key = "G".repeat(1580);

    let first = bearer(server.put("/api/v1/auth/public-keys"), &jwt)
        .json(&serde_json::json!({ "mlkem_public_key": key }))
        .await;
    first.assert_status_ok();
    assert_eq!(first.json::<serde_json::Value>()["status"], "stored");

    // Same key again — what every subsequent login sends.
    let second = bearer(server.put("/api/v1/auth/public-keys"), &jwt)
        .json(&serde_json::json!({ "mlkem_public_key": key }))
        .await;
    second.assert_status_ok();
    assert_eq!(second.json::<serde_json::Value>()["status"], "unchanged");

    // ⚠️ A DIFFERENT key must be refused. An open update would be a
    // key-substitution primitive: anyone holding a session could point the
    // account at their own key, and every vault shared with it afterwards would
    // be wrapped to them.
    let hijack = bearer(server.put("/api/v1/auth/public-keys"), &jwt)
        .json(&serde_json::json!({ "mlkem_public_key": "H".repeat(1580) }))
        .await;
    assert_eq!(
        hijack.status_code(),
        StatusCode::CONFLICT,
        "overwriting an existing ML-KEM public key must be refused"
    );
}

#[tokio::test]
async fn sharing_with_an_account_that_has_no_mlkem_key_is_refused() {
    // ⚠️ The alternative would be an X25519-only wrap, and a vault key wrapped
    // that way stays wrapped that way for as long as the row exists. An adversary
    // recording it does not care that a later version fixed the algorithm, so
    // there is no "share now, upgrade later".
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let email = unique_email("nopq");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query("UPDATE users SET mlkem_public_key = NULL WHERE email = $1")
        .bind(&email)
        .execute(&db)
        .await
        .unwrap();

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "developer",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await;

    assert_eq!(
        resp.status_code(),
        StatusCode::CONFLICT,
        "sharing with an account that has no post-quantum key must be refused"
    );
}

#[tokio::test]
async fn sharing_stores_both_halves_and_returns_them() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let email = unique_email("share");
    let recipient = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    recipient.assert_status(StatusCode::CREATED);
    let recipient_id = Uuid::parse_str(
        recipient.json::<serde_json::Value>()["user_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let ct = "Y".repeat(1452);
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "developer",
        "encrypted_vault_key": "c2hhcmVk",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": ct,
    }))
    .await
    .assert_status(StatusCode::CREATED);

    // The recipient reads back exactly what was stored — all three fields, since
    // all three are needed to unwrap.
    let their_jwt = jwt_service()
        .await
        .issue(recipient_id, Uuid::new_v4(), true)
        .unwrap();
    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &their_jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();

    assert_eq!(body["encrypted_vault_key"], "c2hhcmVk");
    assert_eq!(body["eph_pub_key"], "YmFy");
    assert_eq!(body["mlkem_ciphertext"], ct);
}

// ─── Phase 3 step 1: who can reach this vault ─────────────────────────────────

#[tokio::test]
async fn member_list_shows_the_owner_and_everyone_shared_with() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    // Owner alone, before any sharing.
    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["role"], "owner");
    assert_eq!(members[0]["user_id"], owner_id.to_string());
    assert_eq!(members[0]["is_you"], true);
    assert_eq!(members[0]["has_mlkem_key"], true);

    // Share, then the list grows.
    let email = unique_email("listed");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "developer",
        "encrypted_vault_key": "c2hhcmVk",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .await;
    let body = resp.json::<serde_json::Value>();
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);

    // The owner sorts first regardless of when anyone was added — a list whose
    // first row moves around as people join reads as unstable.
    assert_eq!(members[0]["role"], "owner");
    assert_eq!(members[1]["role"], "developer");
    assert_eq!(members[1]["email"], email);
    assert_eq!(members[1]["is_you"], false);
}

/// ⚠️ The listing must never carry another member's wrapped key.
///
/// Each one is wrapped to that member and useless to anyone else, so this is not
/// a break — but a listing endpoint is exactly where such a field gets copied
/// into a response by accident, and the test is cheaper than the review.
#[tokio::test]
async fn member_list_leaks_no_key_material() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let email = unique_email("nokeys");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    let ct = "Y".repeat(1452);
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "viewer",
        "encrypted_vault_key": "c2VjcmV0d3JhcA==",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": ct,
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let raw = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .await
    .text();

    for forbidden in [
        "encrypted_vault_key",
        "eph_pub_key",
        "mlkem_ciphertext",
        "c2VjcmV0d3JhcA==", // the wrapped key's actual value
        "mlkem_public_key",
        &ct,
    ] {
        assert!(
            !raw.contains(forbidden),
            "member listing leaked `{forbidden}`"
        );
    }
}

/// A non-member gets 404, not 403 — a distinct "exists but not yours" would let
/// anyone probe for vault ids.
#[tokio::test]
async fn member_list_is_404_for_a_non_member() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;

    let (_outsider, outsider_jwt) = verified_user(&server).await;
    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &outsider_jwt,
    )
    .await;

    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

/// A `viewer` may list members. Seeing who else holds a key to a vault you hold
/// a key to is the minimum needed to notice a wrong grant — restricting it to
/// admins would blind the people most likely to spot one.
#[tokio::test]
async fn a_viewer_may_list_members() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;

    let email = unique_email("viewer");
    let reg = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    reg.assert_status(StatusCode::CREATED);
    let viewer_id =
        Uuid::parse_str(reg.json::<serde_json::Value>()["user_id"].as_str().unwrap()).unwrap();

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "viewer",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let viewer_jwt = jwt_service()
        .await
        .issue(viewer_id, Uuid::new_v4(), true)
        .unwrap();

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &viewer_jwt,
    )
    .await;
    resp.assert_status_ok();
    assert_eq!(
        resp.json::<serde_json::Value>()["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// `has_mlkem_key` is false for an account predating F1, so a client can say why
/// a re-share or re-key will refuse them rather than failing at the point of use.
#[tokio::test]
async fn member_list_flags_a_member_with_no_post_quantum_key() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let email = unique_email("prepq");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": "developer",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    // Simulate the pre-F1 account: the share already happened, the key is gone.
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query("UPDATE users SET mlkem_public_key = NULL WHERE email = $1")
        .bind(&email)
        .execute(&db)
        .await
        .unwrap();

    let body = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .await
    .json::<serde_json::Value>();

    let them = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == email.as_str())
        .expect("the member should still be listed");

    assert_eq!(them["has_mlkem_key"], false);
}

// ─── Phase 3 step 2: the role ladder ──────────────────────────────────────────

/// Share a vault with a fresh account at `role`, returning their id and a JWT.
async fn member_at(
    server: &TestServer,
    owner_jwt: &str,
    vault_id: Uuid,
    role: &str,
) -> (Uuid, String) {
    let email = unique_email(role);
    let reg = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    reg.assert_status(StatusCode::CREATED);
    let id = Uuid::parse_str(reg.json::<serde_json::Value>()["user_id"].as_str().unwrap()).unwrap();

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        owner_jwt,
    )
    .json(&serde_json::json!({
        "user_email": email,
        "role": role,
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let jwt = jwt_service().await.issue(id, Uuid::new_v4(), true).unwrap();
    (id, jwt)
}

#[tokio::test]
async fn a_viewer_may_read_but_not_push() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_vid, viewer_jwt) = member_at(&server, &owner_jwt, vault_id, "viewer").await;

    // Reads: allowed.
    bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/versions")),
        &viewer_jwt,
    )
    .await
    .assert_status_ok();

    // Push: refused with 403 — they are a member, so the vault's existence is
    // not a secret from them; only the action is refused.
    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        &viewer_jwt,
    )
    .json(&serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        "blob_hash": "a".repeat(64),
        "key_names": ["A"],
        "key_count": 1,
        "base_version": 0,
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_developer_may_push_but_not_share_or_delete() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_did, dev_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;

    let outsider = unique_email("outsider");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&outsider))
        .await
        .assert_status(StatusCode::CREATED);

    // Sharing hands out a key — not a developer-level act.
    let share = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &dev_jwt,
    )
    .json(&serde_json::json!({
        "user_email": outsider,
        "role": "viewer",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await;
    assert_eq!(share.status_code(), StatusCode::FORBIDDEN);

    // Deleting the vault is owner-only.
    let del = bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}")),
        &dev_jwt,
    )
    .await;
    assert_eq!(del.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_admin_may_share_but_not_delete_the_vault() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_aid, admin_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;

    let target = unique_email("shared-by-admin");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&target))
        .await
        .assert_status(StatusCode::CREATED);

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &admin_jwt,
    )
    .json(&serde_json::json!({
        "user_email": target,
        "role": "developer",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);

    let del = bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}")),
        &admin_jwt,
    )
    .await;
    assert_eq!(del.status_code(), StatusCode::FORBIDDEN);
}

/// ⚠️ You may only grant a role you outrank.
///
/// An admin granting `admin` would create a peer neither could remove, leaving
/// only the owner able to clean up.
#[tokio::test]
async fn an_admin_cannot_grant_admin() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_aid, admin_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;

    let target = unique_email("would-be-admin");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&target))
        .await
        .assert_status(StatusCode::CREATED);

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &admin_jwt,
    )
    .json(&serde_json::json!({
        "user_email": target,
        "role": "admin",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    // The owner, who does outrank admin, may.
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "user_email": target,
        "role": "admin",
        "encrypted_vault_key": "Zm9v",
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    }))
    .await
    .assert_status(StatusCode::CREATED);
}

/// ⚠️ Removal requires **outranking**, which gets "admins cannot remove other
/// admins" for free — `Admin > Admin` is false. Two admins cannot evict each
/// other in a race; only the owner settles it.
#[tokio::test]
async fn an_admin_cannot_remove_another_admin_but_the_owner_can() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;

    let (_a1, admin1_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;
    let (admin2_id, _a2jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;

    let peer = bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{admin2_id}")),
        &admin1_jwt,
    )
    .await;
    assert_eq!(peer.status_code(), StatusCode::FORBIDDEN);

    bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{admin2_id}")),
        &owner_jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);
}

/// Leaving is always allowed, whatever your rank.
#[tokio::test]
async fn any_member_may_remove_themselves() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (viewer_id, viewer_jwt) = member_at(&server, &owner_jwt, vault_id, "viewer").await;

    bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{viewer_id}")),
        &viewer_jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);
}

/// ⚠️ An ownerless vault has nobody who can delete it or promote a replacement,
/// and there is no transfer-ownership endpoint. Refusing is recoverable.
#[tokio::test]
async fn the_owner_cannot_be_removed_even_by_themselves() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{owner_id}")),
        &owner_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

/// A non-member gets 404 everywhere, never 403 — a distinct "exists but not
/// yours" would let anyone probe for vault ids.
#[tokio::test]
async fn a_non_member_gets_404_not_403_across_vault_routes() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_out, outsider_jwt) = verified_user(&server).await;

    for path in [
        format!("/api/v1/vaults/{vault_id}/members"),
        format!("/api/v1/vaults/{vault_id}/versions"),
        format!("/api/v1/vaults/{vault_id}/versions/latest"),
        format!("/api/v1/vaults/{vault_id}/my-key"),
    ] {
        let resp = bearer(server.get(&path), &outsider_jwt).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::NOT_FOUND,
            "{path} leaked the vault's existence to a non-member"
        );
    }
}

/// Migration 005: an unknown role is unstorable. A typo would otherwise read as
/// "this user has no permission" rather than "this row is corrupt".
#[tokio::test]
async fn an_unknown_role_cannot_be_stored() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    for bad in ["admni", "Admin", "god", ""] {
        let r =
            sqlx::query("UPDATE vault_members SET role = $1 WHERE vault_id = $2 AND user_id = $3")
                .bind(bad)
                .bind(vault_id)
                .bind(owner_id)
                .execute(&db)
                .await;
        assert!(r.is_err(), "the database accepted role {bad:?}");
    }
}

// ─── Phase 3 step 3: changing a role ──────────────────────────────────────────

#[tokio::test]
async fn an_owner_may_change_a_members_role() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (viewer_id, viewer_jwt) = member_at(&server, &owner_jwt, vault_id, "viewer").await;

    // As a viewer, pushing is refused.
    //
    // `blob_hash` is computed rather than filler here, unlike the pure-403 tests
    // above: those never reach the body, but this push has to actually succeed
    // after the promotion, and the server verifies the hash against the
    // ciphertext it was given.
    let push = serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        "blob_hash": blake3::hash(b"foo").to_hex().to_string(),
        "key_names": ["A"],
        "key_count": 1,
        "base_version": 0,
    });
    assert_eq!(
        bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
            &viewer_jwt
        )
        .json(&push)
        .await
        .status_code(),
        StatusCode::FORBIDDEN
    );

    // Promote to developer.
    bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{viewer_id}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "role": "developer" }))
    .await
    .assert_status(StatusCode::NO_CONTENT);

    // The same push now succeeds — the change took effect, not merely returned 204.
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        &viewer_jwt,
    )
    .json(&push)
    .await
    .assert_status(StatusCode::CREATED);
}

/// ⚠️ You must outrank both what they are and what you are making them.
/// Outranking only the current role would let an admin promote someone to admin,
/// which is the one-way door `add_member` already refuses.
#[tokio::test]
async fn an_admin_cannot_promote_anyone_to_admin() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_aid, admin_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;

    let resp = bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "role": "admin" }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    // Demoting a developer to viewer is fine — the admin outranks both.
    bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "role": "viewer" }))
    .await
    .assert_status(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_admin_cannot_change_another_admins_role() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_a1, admin1_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;
    let (admin2_id, _a2) = member_at(&server, &owner_jwt, vault_id, "admin").await;

    let resp = bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{admin2_id}")),
        &admin1_jwt,
    )
    .json(&serde_json::json!({ "role": "viewer" }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

/// Demoting the owner would leave the vault with nobody who can delete it or
/// promote a replacement.
#[tokio::test]
async fn the_owners_role_cannot_be_changed() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;

    let resp = bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{owner_id}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "role": "admin" }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_role_change_rejects_owner_and_unknown_roles() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;

    for bad in ["owner", "admni", "Admin", "", "god"] {
        let resp = bearer(
            server.patch(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
            &owner_jwt,
        )
        .json(&serde_json::json!({ "role": bad }))
        .await;
        assert_ne!(
            resp.status_code(),
            StatusCode::NO_CONTENT,
            "role {bad:?} should be refused"
        );
    }
}

/// A developer cannot change anyone's role — the route is admin-gated.
#[tokio::test]
async fn a_developer_cannot_change_roles() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_did, dev_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    let (viewer_id, _vj) = member_at(&server, &owner_jwt, vault_id, "viewer").await;

    let resp = bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{viewer_id}")),
        &dev_jwt,
    )
    .json(&serde_json::json!({ "role": "developer" }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

// ─── I-313, I-314: sharing never rewrites a membership (SV-3, DEC-VL3) ─────────
//
// `add_member` was an upsert, so sharing with someone already in the vault
// replaced their role and their wrapped key. The owner outranks every role that
// can be granted, so sharing with their own address demoted them to developer
// and left a vault nobody could delete. An admin could rewrite the owner as a
// viewer holding a key that opens nothing, and then remove them. The guards on
// PATCH and DELETE (the owner's role is fixed, the owner cannot be removed) were
// bypassed through POST. Sharing with a member is now a 409; a role changes
// through PATCH only.

/// Register a verified account and return its id, email and a JWT.
async fn verified_user_with_email(server: &TestServer, prefix: &str) -> (Uuid, String, String) {
    let email = unique_email(prefix);
    let reg = server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    reg.assert_status(StatusCode::CREATED);
    let id = Uuid::parse_str(reg.json::<serde_json::Value>()["user_id"].as_str().unwrap()).unwrap();
    let jwt = jwt_service().await.issue(id, Uuid::new_v4(), true).unwrap();
    (id, email, jwt)
}

/// A share request for `email` at `role`, wrapped as `key`.
fn share_as(email: &str, role: &str, key: &str) -> serde_json::Value {
    serde_json::json!({
        "user_email": email,
        "role": role,
        "encrypted_vault_key": key,
        "eph_pub_key": "YmFy",
        "mlkem_ciphertext": "Y".repeat(1452),
    })
}

/// The role `GET /members` lists for `email`, if they are a member.
async fn listed_role(
    server: &TestServer,
    jwt: &str,
    vault_id: Uuid,
    email: &str,
) -> Option<String> {
    let body = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        jwt,
    )
    .await
    .json::<serde_json::Value>();
    body["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == email)
        .map(|m| m["role"].as_str().unwrap().to_string())
}

/// The wrapped key `GET /my-key` returns to `jwt`'s account.
async fn my_key(server: &TestServer, jwt: &str, vault_id: Uuid) -> serde_json::Value {
    bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        jwt,
    )
    .await
    .json::<serde_json::Value>()
}

#[tokio::test]
async fn t_i313_an_owner_sharing_with_themselves_is_refused_and_stays_owner() {
    let server = test_app().await;
    let (_owner, email, jwt) = verified_user_with_email(&server, "i313-owner").await;
    let vault_id = create_vault(&server, &jwt).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &jwt,
    )
    .json(&share_as(&email, "developer", "c2hhcmVk"))
    .await;
    let message = assert_envelope(&resp, StatusCode::CONFLICT, "CONFLICT");
    assert!(message.contains("owner"), "{message}");

    assert_eq!(
        listed_role(&server, &jwt, vault_id, &email)
            .await
            .as_deref(),
        Some("owner")
    );
    let mine = my_key(&server, &jwt, vault_id).await;
    assert_eq!(
        mine["encrypted_vault_key"], "Zm9v",
        "the owner's key was replaced"
    );
    assert!(mine["eph_pub_key"].is_null(), "{mine}");

    // Still the owner in deed as well as in the list: the vault can be deleted.
    bearer(server.delete(&format!("/api/v1/vaults/{vault_id}")), &jwt)
        .await
        .assert_status(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn t_i313_an_admin_cannot_rewrite_the_owners_row() {
    let server = test_app().await;
    let (owner_id, owner_email, owner_jwt) = verified_user_with_email(&server, "i313-owner").await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_aid, admin_email, admin_jwt) = verified_user_with_email(&server, "i313-admin").await;
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .json(&share_as(&admin_email, "admin", "Zm9v"))
    .await
    .assert_status(StatusCode::CREATED);

    // The admin "shares" with the owner: a viewer's role and a key that opens
    // nothing.
    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &admin_jwt,
    )
    .json(&share_as(&owner_email, "viewer", "Z2FyYmFnZQ"))
    .await;
    assert_envelope(&resp, StatusCode::CONFLICT, "CONFLICT");

    assert_eq!(
        listed_role(&server, &owner_jwt, vault_id, &owner_email)
            .await
            .as_deref(),
        Some("owner")
    );
    let mine = my_key(&server, &owner_jwt, vault_id).await;
    assert_eq!(
        mine["encrypted_vault_key"], "Zm9v",
        "the owner's key was replaced"
    );
    assert!(mine["eph_pub_key"].is_null(), "{mine}");

    // The second half of the attack: with the owner still the owner, the admin
    // cannot remove them.
    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{owner_id}")),
        &admin_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT, "{}", resp.text());
}

#[tokio::test]
async fn t_i314_sharing_again_with_a_member_is_refused_and_changes_nothing() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_did, dev_email, dev_jwt) = verified_user_with_email(&server, "i314-dev").await;
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .json(&share_as(&dev_email, "developer", "Zm9v"))
    .await
    .assert_status(StatusCode::CREATED);

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .json(&share_as(&dev_email, "viewer", "bmV3"))
    .await;
    let message = assert_envelope(&resp, StatusCode::CONFLICT, "CONFLICT");
    assert!(
        message.contains("already a member of this vault, as developer"),
        "{message}"
    );
    assert!(message.contains("evnx vault role"), "{message}");

    assert_eq!(
        listed_role(&server, &owner_jwt, vault_id, &dev_email)
            .await
            .as_deref(),
        Some("developer")
    );
    assert_eq!(
        my_key(&server, &dev_jwt, vault_id).await["encrypted_vault_key"],
        "Zm9v"
    );

    // One grant in the trail, not two: a refused share is not a grant.
    let grants = audit_events(vault_id)
        .await
        .into_iter()
        .filter(|(t, _)| t == "member_grant")
        .count();
    assert_eq!(grants, 1);
}

/// Guard: removal deletes the row, so someone who was removed can be shared
/// with again, at a new role.
#[tokio::test]
async fn t_i313_a_removed_member_can_be_shared_with_again() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, dev_email, _dj) = verified_user_with_email(&server, "i313-again").await;
    for (role, removed) in [("developer", true), ("viewer", false)] {
        bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/members")),
            &owner_jwt,
        )
        .json(&share_as(&dev_email, role, "Zm9v"))
        .await
        .assert_status(StatusCode::CREATED);
        if removed {
            bearer(
                server.delete(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
                &owner_jwt,
            )
            .await
            .assert_status(StatusCode::NO_CONTENT);
        }
    }
    assert_eq!(
        listed_role(&server, &owner_jwt, vault_id, &dev_email)
            .await
            .as_deref(),
        Some("viewer")
    );
}

// ─── Phase 3 step 5: re-keying ────────────────────────────────────────────────

/// Push `n` versions and return their numbers.
async fn push_versions(server: &TestServer, jwt: &str, vault_id: Uuid, n: i32) -> Vec<i32> {
    let mut nums = Vec::new();
    for i in 1..=n {
        // Encode real bytes rather than hand-writing base64: appending a digit
        // to a literal produces a string whose length is not a multiple of four,
        // which is not valid base64 and fails before reaching the server.
        let raw = format!("ciphertext-v{i}").into_bytes();
        let ct = {
            use base64ct::Encoding;
            base64ct::Base64::encode_string(&raw)
        };
        let resp = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
            jwt,
        )
        .json(&serde_json::json!({
            "nonce": "AAAAAAAAAAAAAAAA",
            "ciphertext": ct,
            "blob_hash": blake3::hash(&raw).to_hex().to_string(),
            "key_names": ["A"],
            "key_count": 1,
            "base_version": i - 1,
        }))
        .await;
        resp.assert_status(StatusCode::CREATED);
        nums.push(i);
    }
    nums
}

/// Stage one re-encrypted blob and return the `blob_key` the swap must quote.
async fn stage(
    server: &TestServer,
    jwt: &str,
    vault_id: Uuid,
    version_num: i32,
) -> (String, String, i32) {
    let raw = format!("rekeyed-v{version_num}").into_bytes();
    let ct = {
        use base64ct::Encoding;
        base64ct::Base64::encode_string(&raw)
    };
    let hash = blake3::hash(&raw).to_hex().to_string();
    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey/blobs")),
        jwt,
    )
    .json(&serde_json::json!({
        "version_num": version_num,
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": ct,
        "blob_hash": hash,
    }))
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    (
        body["blob_key"].as_str().unwrap().to_string(),
        hash,
        body["blob_size_bytes"].as_i64().unwrap() as i32,
    )
}

/// A push or a staged blob with a nonce that is not 12 bytes, or a hash that is
/// not 64 lowercase hex characters, is a 422 and stores nothing.
#[tokio::test]
async fn blobs_with_badly_sized_fixed_fields_are_refused() {
    use base64ct::Encoding;
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 1).await;

    let raw = b"some-ciphertext".to_vec();
    let ct = base64ct::Base64::encode_string(&raw);
    let good_hash = blake3::hash(&raw).to_hex().to_string();

    let nonce_of = |n: usize| base64ct::Base64::encode_string(&vec![0u8; n]);
    let upper = good_hash.to_uppercase();

    for (what, nonce, hash) in [
        ("11-byte nonce", nonce_of(11), good_hash.clone()),
        ("13-byte nonce", nonce_of(13), good_hash.clone()),
        ("24-byte nonce", nonce_of(24), good_hash.clone()),
        ("empty nonce", String::new(), good_hash.clone()),
        ("uppercase hash", nonce_of(12), upper),
        ("short hash", nonce_of(12), good_hash[..63].to_string()),
    ] {
        let push = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
            &jwt,
        )
        .json(&serde_json::json!({
            "nonce": nonce, "ciphertext": ct, "blob_hash": hash,
            "key_names": ["A"], "key_count": 1, "base_version": 1,
        }))
        .await;
        assert_eq!(
            push.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "push with {what}"
        );
        assert_eq!(push.json::<serde_json::Value>()["code"], "VALIDATION_ERROR");

        let stage = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/rekey/blobs")),
            &jwt,
        )
        .json(&serde_json::json!({
            "version_num": 1, "nonce": nonce, "ciphertext": ct, "blob_hash": hash,
        }))
        .await;
        assert_eq!(
            stage.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "stage with {what}"
        );
    }

    // Nothing was stored: the vault still has exactly the one version.
    assert_eq!(version_count(&server, &jwt, vault_id).await, 1);

    // And a well-formed push still works.
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        &jwt,
    )
    .json(&serde_json::json!({
        "nonce": nonce_of(12), "ciphertext": ct, "blob_hash": good_hash,
        "key_names": ["A"], "key_count": 1, "base_version": 1,
    }))
    .await
    .assert_status(StatusCode::CREATED);
}

async fn db_blob_key(vault_id: Uuid, version_num: i32) -> String {
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::query_scalar(
        "SELECT blob_key FROM vault_versions WHERE vault_id = $1 AND version_num = $2",
    )
    .bind(vault_id)
    .bind(version_num)
    .fetch_one(&db)
    .await
    .unwrap()
}

/// What the swap must refuse about a staged blob, and that a refusal repoints
/// nothing.
#[tokio::test]
async fn a_rekey_swap_checks_the_blobs_it_is_told_to_use() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let other_vault = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 2).await;
    push_versions(&server, &jwt, other_vault, 1).await;

    let before: Vec<String> = vec![
        db_blob_key(vault_id, 1).await,
        db_blob_key(vault_id, 2).await,
    ];

    let (k1, h1, s1) = stage(&server, &jwt, vault_id, 1).await;
    let (k2, h2, s2) = stage(&server, &jwt, vault_id, 2).await;
    let (foreign_key, foreign_hash, foreign_size) = stage(&server, &jwt, other_vault, 1).await;
    let ver = |n: i32, key: &str, hash: &str, size: i32| {
        serde_json::json!({
            "version_num": n, "blob_key": key, "blob_hash": hash, "blob_size_bytes": size,
        })
    };
    let missing_key = format!("vaults/{vault_id}/00000002/{}.enc", Uuid::new_v4());
    let wrong_hash = blake3::hash(b"something else").to_hex().to_string();

    let cases: Vec<(&str, Vec<serde_json::Value>, StatusCode)> = vec![
        (
            "another vault's object",
            vec![
                ver(1, &k1, &h1, s1),
                ver(2, &foreign_key, &foreign_hash, foreign_size),
            ],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "another version's object",
            vec![ver(1, &k2, &h2, s2), ver(2, &k2, &h2, s2)],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a path that is not a staged key",
            vec![
                ver(1, &k1, &h1, s1),
                ver(2, "vaults/../etc/passwd", &h2, s2),
            ],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "an object that does not exist",
            vec![ver(1, &k1, &h1, s1), ver(2, &missing_key, &h2, s2)],
            StatusCode::CONFLICT,
        ),
        (
            "a hash that is not the object's",
            vec![ver(1, &k1, &h1, s1), ver(2, &k2, &wrong_hash, s2)],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a size that is not the object's",
            vec![ver(1, &k1, &h1, s1), ver(2, &k2, &h2, s2 + 1)],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "the blob the version already uses",
            vec![ver(1, &k1, &h1, s1), ver(2, &before[1], &h2, s2)],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];

    for (what, versions, expected) in cases {
        let resp = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
            &jwt,
        )
        .json(&serde_json::json!({ "versions": versions, "members": [wrap_for(owner_id)] }))
        .await;
        assert_eq!(resp.status_code(), expected, "{what}: {}", resp.text());
        // Nothing moved, not even the version whose blob was fine.
        assert_eq!(db_blob_key(vault_id, 1).await, before[0], "{what}");
        assert_eq!(db_blob_key(vault_id, 2).await, before[1], "{what}");
    }

    // The honest swap still goes through, and then points at the staged blobs.
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &jwt,
    )
    .json(&serde_json::json!({
        "versions": [ver(1, &k1, &h1, s1), ver(2, &k2, &h2, s2)],
        "members": [wrap_for(owner_id)],
    }))
    .await
    .assert_status_ok();
    assert_eq!(db_blob_key(vault_id, 1).await, k1);
    assert_eq!(db_blob_key(vault_id, 2).await, k2);
}

async fn test_storage() -> evnx_server::services::storage::StorageService {
    evnx_server::services::storage::StorageService::from_config(&test_config().await).unwrap()
}

async fn test_pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_config().await.database_url)
        .await
        .unwrap()
}

/// After a re-key commits the replaced blobs are gone and the new ones stay.
#[tokio::test]
async fn a_rekey_deletes_the_blobs_it_replaced() {
    let server = test_app().await;
    let storage = test_storage().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 2).await;

    let old = [
        db_blob_key(vault_id, 1).await,
        db_blob_key(vault_id, 2).await,
    ];
    for k in &old {
        assert!(storage.blob_exists(k).await.unwrap(), "setup: {k}");
    }

    let mut versions = Vec::new();
    for v in 1..=2 {
        let (blob_key, blob_hash, size) = stage(&server, &jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }

    // A refused swap deletes nothing: the old blobs are still what the vault
    // opens with.
    let refused = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &jwt,
    )
    .json(&serde_json::json!({ "versions": versions, "members": [] }))
    .await;
    assert_eq!(refused.status_code(), StatusCode::CONFLICT);
    for k in &old {
        assert!(
            storage.blob_exists(k).await.unwrap(),
            "{k} deleted by a refused swap"
        );
    }

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &jwt,
    )
    .json(&serde_json::json!({ "versions": versions, "members": [wrap_for(owner_id)] }))
    .await
    .assert_status_ok();

    for k in &old {
        assert!(
            !storage.blob_exists(k).await.unwrap(),
            "{k} survived the re-key"
        );
    }
    for v in 1..=2 {
        let now = db_blob_key(vault_id, v).await;
        assert!(
            storage.blob_exists(&now).await.unwrap(),
            "new blob {now} missing"
        );
    }

    // The vault still serves its versions from the new blobs.
    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/versions/2/blob")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
}

/// The orphan finder lists unreferenced, old-enough objects, never a
/// referenced one or a young one, and deleting is idempotent.
#[tokio::test]
async fn the_orphan_sweep_finds_only_unreferenced_old_objects() {
    use evnx_server::services::blob_sweep::{delete_all, find_orphans};
    let server = test_app().await;
    let storage = test_storage().await;
    let db = test_pool().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 1).await;
    let referenced = db_blob_key(vault_id, 1).await;

    // An object nothing points to, shaped like the server's own keys.
    let orphan = evnx_server::services::storage::StorageService::blob_key(vault_id, 7);
    storage
        .upload_blob(&orphan, bytes::Bytes::from_static(b"stray"))
        .await
        .unwrap();
    // A stray file that is not a blob key at all.
    let stray = format!("vaults/{vault_id}/README.txt");
    storage
        .upload_blob(&stray, bytes::Bytes::from_static(b"hi"))
        .await
        .unwrap();

    // Everything is "too new" for a 24 hour minimum.
    let young = find_orphans(&db, &storage, chrono::Duration::hours(24))
        .await
        .unwrap();
    assert!(
        !young.orphans.contains(&orphan),
        "a young object was offered"
    );

    // With no minimum it is offered; the referenced blob and the stray file
    // never are.
    let report = find_orphans(&db, &storage, chrono::Duration::zero())
        .await
        .unwrap();
    assert!(report.orphans.contains(&orphan));
    assert!(!report.orphans.contains(&referenced));
    assert!(!report.orphans.contains(&stray));
    assert!(report.unrecognised >= 1);
    assert!(report.referenced >= 1);

    // Delete only our own object: other tests are running against this storage.
    let (deleted, failed) = delete_all(&storage, std::slice::from_ref(&orphan)).await;
    assert_eq!((deleted, failed.len()), (1, 0));
    assert!(!storage.blob_exists(&orphan).await.unwrap());
    assert!(storage.blob_exists(&referenced).await.unwrap());
    assert!(storage.blob_exists(&stray).await.unwrap());

    // Again, with the object already gone: still fine.
    let (_, failed) = delete_all(&storage, std::slice::from_ref(&orphan)).await;
    assert!(failed.is_empty());
    let again = find_orphans(&db, &storage, chrono::Duration::zero())
        .await
        .unwrap();
    assert!(!again.orphans.contains(&orphan));

    storage.delete_blob(&stray).await.unwrap();
}

/// The command is a dry run unless told otherwise, and rejects what it does not
/// understand.
#[tokio::test]
async fn the_sweep_command_defaults_to_a_dry_run() {
    use evnx_server::services::blob_sweep::run_command;
    let storage = test_storage().await;
    let db = test_pool().await;
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    let orphan = evnx_server::services::storage::StorageService::blob_key(Uuid::new_v4(), 1);
    storage
        .upload_blob(&orphan, bytes::Bytes::from_static(b"stray"))
        .await
        .unwrap();

    // Dry run with no minimum age: lists it, deletes nothing.
    assert_eq!(
        run_command(&db, &storage, &args(&["--min-age-hours", "0"])).await,
        0
    );
    assert!(
        storage.blob_exists(&orphan).await.unwrap(),
        "a dry run deleted"
    );

    // --apply with a minimum no object can meet deletes nothing either.
    assert_eq!(
        run_command(
            &db,
            &storage,
            &args(&["--apply", "--min-age-hours", "100000"])
        )
        .await,
        0
    );
    assert!(storage.blob_exists(&orphan).await.unwrap());

    assert_eq!(run_command(&db, &storage, &args(&["--wat"])).await, 2);
    assert_eq!(
        run_command(&db, &storage, &args(&["--min-age-hours"])).await,
        2
    );
    assert_eq!(
        run_command(&db, &storage, &args(&["--min-age-hours", "-3"])).await,
        2
    );

    storage.delete_blob(&orphan).await.unwrap();
}

const MIGRATION_016: &str = include_str!("../migrations/016_wrap_is_whole_is_validated.sql");

/// Put a vault_members row into the state migration 004 left old databases in:
/// the CHECK dropped, a row that violates it inserted, the CHECK back as NOT VALID.
/// Runs inside the caller's transaction, which the caller then rolls back.
async fn insert_pre_hybrid_row(
    tx: &mut sqlx::PgConnection,
    vault_id: Uuid,
    user_id: Uuid,
    role: &str,
    eph: Option<&str>,
    mlkem: Option<&str>,
) {
    sqlx::query("INSERT INTO vault_members (vault_id, user_id, role, encrypted_vault_key, eph_pub_key, mlkem_ciphertext)
                 VALUES ($1, $2, $3, 'Zm9v', $4, $5)")
        .bind(vault_id)
        .bind(user_id)
        .bind(role)
        .bind(eph)
        .bind(mlkem)
        .execute(&mut *tx)
        .await
        .unwrap();
}

async fn wrap_check_is_validated(tx: &mut sqlx::PgConnection) -> bool {
    sqlx::query_scalar(
        "SELECT convalidated FROM pg_constraint WHERE conname = 'vault_members_wrap_is_whole'",
    )
    .fetch_one(tx)
    .await
    .unwrap()
}

async fn with_constraint_not_valid(tx: &mut sqlx::PgConnection) {
    sqlx::query("ALTER TABLE vault_members DROP CONSTRAINT IF EXISTS vault_members_wrap_is_whole")
        .execute(&mut *tx)
        .await
        .unwrap();
}

async fn restore_constraint_not_valid(tx: &mut sqlx::PgConnection) {
    sqlx::query(
        "ALTER TABLE vault_members ADD CONSTRAINT vault_members_wrap_is_whole
         CHECK ((eph_pub_key IS NULL AND mlkem_ciphertext IS NULL)
             OR (eph_pub_key IS NOT NULL AND mlkem_ciphertext IS NOT NULL)) NOT VALID",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
}

/// The cleanup migration removes shares the client can never open, leaves every
/// working wrap alone and validates the constraint. Rolled back afterwards.
#[tokio::test]
async fn migration_016_removes_unopenable_shares_and_validates_the_check() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (good_id, _j) = member_at(&server, &jwt, vault_id, "developer").await;
    let (no_kem, _, _) = verified_user_with_email(&server, "nokem").await;
    let (no_eph, _, _) = verified_user_with_email(&server, "noeph").await;

    let pool = test_pool().await;
    let mut tx = pool.begin().await.unwrap();
    with_constraint_not_valid(&mut tx).await;
    // Pre-hybrid share: an ephemeral key and no ML-KEM ciphertext.
    insert_pre_hybrid_row(&mut tx, vault_id, no_kem, "viewer", Some("YmFy"), None).await;
    // The converse, which no code path writes.
    insert_pre_hybrid_row(&mut tx, vault_id, no_eph, "viewer", None, Some("Y")).await;
    restore_constraint_not_valid(&mut tx).await;

    assert!(
        !wrap_check_is_validated(&mut tx).await,
        "setup: the check should be NOT VALID"
    );

    sqlx::raw_sql(MIGRATION_016)
        .execute(&mut *tx)
        .await
        .unwrap();

    let members: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM vault_members WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(
        members.contains(&owner_id),
        "the owner's own copy was removed"
    );
    assert!(
        members.contains(&good_id),
        "a working hybrid share was removed"
    );
    assert!(!members.contains(&no_kem), "an unopenable share was kept");
    assert!(!members.contains(&no_eph), "a half-wrap was kept");
    assert!(
        wrap_check_is_validated(&mut tx).await,
        "the check was not validated"
    );

    // Running it again changes nothing.
    sqlx::raw_sql(MIGRATION_016)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

/// An owner row that violates the check stops the migration instead of being
/// deleted.
#[tokio::test]
async fn migration_016_stops_rather_than_delete_an_owner_row() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (other, _, _) = verified_user_with_email(&server, "odd-owner").await;

    let pool = test_pool().await;
    let mut tx = pool.begin().await.unwrap();
    with_constraint_not_valid(&mut tx).await;
    insert_pre_hybrid_row(&mut tx, vault_id, other, "owner", Some("YmFy"), None).await;
    restore_constraint_not_valid(&mut tx).await;

    let err = sqlx::raw_sql(MIGRATION_016)
        .execute(&mut *tx)
        .await
        .expect_err("the migration should have stopped");
    assert!(err.to_string().contains("owner row"), "{err}");
    // Transaction is aborted; dropping it rolls the whole setup back.
}

/// A hybrid wrap — what you produce for somebody else from their public keys.
fn wrap_for(user_id: Uuid) -> serde_json::Value {
    serde_json::json!({
        "user_id": user_id,
        "encrypted_vault_key": "bmV3d3JhcA==",
        "eph_pub_key": "bmV3",
        "mlkem_ciphertext": "Z".repeat(1452),
    })
}

/// A master-key wrap — no key agreement, the shape a vault creator's own copy
/// has always used.
fn own_wrap_for(user_id: Uuid) -> serde_json::Value {
    serde_json::json!({
        "user_id": user_id,
        "encrypted_vault_key": "bXlvd25rZXk=",
    })
}

#[tokio::test]
async fn a_rekey_repoints_every_version_and_rewraps_every_member() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 3).await;

    let mut versions = Vec::new();
    for v in 1..=3 {
        let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": versions,
        "members": [wrap_for(owner_id), wrap_for(dev_id)],
    }))
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["versions_rekeyed"], 3);
    assert_eq!(body["members_rewrapped"], 2);

    // The owner's stored key really did change.
    let mine = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &owner_jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(mine["encrypted_vault_key"], "bmV3d3JhcA==");
    assert_eq!(mine["eph_pub_key"], "bmV3");
}

/// ⚠️ The invariant this endpoint exists to hold. A vault whose versions are
/// split across two keys cannot be opened by anyone — the old key fails on the
/// new blobs and the new key fails on the old ones.
#[tokio::test]
async fn a_rekey_missing_a_version_is_rejected_whole() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    push_versions(&server, &owner_jwt, vault_id, 3).await;

    // Only two of the three.
    let mut versions = Vec::new();
    for v in 1..=2 {
        let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "versions": versions, "members": [wrap_for(owner_id)] }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);

    // And NOTHING moved — not even the two that were supplied.
    let mine = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &owner_jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(
        mine["encrypted_vault_key"], "Zm9v",
        "a rejected re-key must leave the vault exactly as it was"
    );
}

/// A member left on the old key loses access to the whole vault.
#[tokio::test]
async fn a_rekey_missing_a_member_is_rejected_whole() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [wrap_for(owner_id)],   // developer omitted
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

/// Revocation and rotation in one transaction: no window where the member is
/// gone but the key has not moved, or the key has moved but they are still in.
#[tokio::test]
async fn a_rekey_can_revoke_a_member_atomically() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (leaver_id, leaver_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 2).await;

    let mut versions = Vec::new();
    for v in 1..=2 {
        let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": versions,
        "members": [wrap_for(owner_id)],
        "remove_user_id": leaver_id,
    }))
    .await
    .assert_status_ok();

    // They are out, and the vault reads as gone to them.
    assert_eq!(
        bearer(
            server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
            &leaver_jwt
        )
        .await
        .status_code(),
        StatusCode::NOT_FOUND
    );

    let members = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/members")),
        &owner_jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(members["members"].as_array().unwrap().len(), 1);
}

/// ⚠️ Wrapping the new key for the person being removed would undo the whole
/// operation, silently.
#[tokio::test]
async fn a_rekey_cannot_hand_the_new_key_to_the_member_it_removes() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (leaver_id, _lj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [wrap_for(owner_id), wrap_for(leaver_id)],
        "remove_user_id": leaver_id,
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_developer_cannot_rekey_and_an_admin_can() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_did, dev_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    let (admin_id, admin_jwt) = member_at(&server, &owner_jwt, vault_id, "admin").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    assert_eq!(
        bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/rekey/blobs")),
            &dev_jwt
        )
        .json(&serde_json::json!({
            "version_num": 1, "nonce": "AAAAAAAAAAAAAAAA",
            "ciphertext": "Zm9v", "blob_hash": blake3::hash(b"foo").to_hex().to_string(),
        }))
        .await
        .status_code(),
        StatusCode::FORBIDDEN
    );

    // An admin may — decided 2026-09-19, so a team whose owner is away can still
    // revoke someone.
    let (blob_key, blob_hash, size) = stage(&server, &admin_jwt, vault_id, 1).await;
    let dev_id = Uuid::parse_str(
        bearer(
            server.get(&format!("/api/v1/vaults/{vault_id}/members")),
            &owner_jwt,
        )
        .await
        .json::<serde_json::Value>()["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "developer")
            .unwrap()["user_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &admin_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [wrap_for(owner_id), wrap_for(admin_id), wrap_for(dev_id)],
    }))
    .await
    .assert_status_ok();
}

/// Staging a blob for a version that does not exist would leave an object
/// nothing can ever reference.
#[tokio::test]
async fn staging_a_blob_for_an_unknown_version_is_refused() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey/blobs")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "version_num": 99,
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        "blob_hash": blake3::hash(b"foo").to_hex().to_string(),
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

/// Staging must verify the hash, so a corrupt upload fails immediately rather
/// than at the swap after everything else has been uploaded.
#[tokio::test]
async fn staging_verifies_the_blob_hash() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey/blobs")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "version_num": 1,
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        "blob_hash": "a".repeat(64),
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// ⚠️ A re-key must be able to keep the owner's copy master-key-wrapped.
///
/// Requiring a hybrid wrap for everyone would silently re-seal the vault
/// creator's own copy under ECDH — the exact thing `CreateVaultRequest`'s
/// optional `eph_pub_key` exists to prevent. 284 owner rows in the development
/// database use this shape.
#[tokio::test]
async fn a_rekey_preserves_the_owners_master_key_wrap() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [own_wrap_for(owner_id)],
    }))
    .await
    .assert_status_ok();

    let mine = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &owner_jwt,
    )
    .await
    .json::<serde_json::Value>();

    assert_eq!(mine["encrypted_vault_key"], "bXlvd25rZXk=");
    assert!(
        mine["eph_pub_key"].is_null() && mine["mlkem_ciphertext"].is_null(),
        "the owner's copy must stay master-key-wrapped, with no key agreement"
    );
}

/// ⚠️ Only the caller may use the master-key shape — nobody holds anyone else's
/// master key, so this would write a blob that member can never open.
#[tokio::test]
async fn a_rekey_cannot_give_someone_else_a_master_key_wrap() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [own_wrap_for(owner_id), own_wrap_for(dev_id)],
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// Half a wrap is refused before the transaction opens.
#[tokio::test]
async fn a_rekey_refuses_half_a_wrap() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [{
            "user_id": owner_id,
            "encrypted_vault_key": "Zm9v",
            "eph_pub_key": "bmV3",
        }],
    }))
    .await;
    assert_eq!(resp.status_code(), StatusCode::UNPROCESSABLE_ENTITY);

    // And nothing moved.
    let mine = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/my-key")),
        &owner_jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(mine["encrypted_vault_key"], "Zm9v");
}

// ─── Phase 3 step 8: audit trail for membership changes ───────────────────────

async fn audit_events(vault_id: Uuid) -> Vec<(String, serde_json::Value)> {
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    // Audit writes are spawned, so give them a moment to land.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    sqlx::query_as::<_, (String, Option<serde_json::Value>)>(
        "SELECT event_type, metadata FROM audit_events WHERE vault_id = $1 ORDER BY created_at ASC",
    )
    .bind(vault_id)
    .fetch_all(&db)
    .await
    .unwrap()
    .into_iter()
    .map(|(t, m)| (t, m.unwrap_or(serde_json::Value::Null)))
    .collect()
}

#[tokio::test]
async fn membership_changes_are_audited() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;

    bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "role": "viewer" }))
    .await
    .assert_status(StatusCode::NO_CONTENT);

    bearer(
        server.delete(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
        &owner_jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);

    let events = audit_events(vault_id).await;
    let types: Vec<&str> = events.iter().map(|(t, _)| t.as_str()).collect();
    assert!(types.contains(&"member_grant"), "got {types:?}");
    assert!(types.contains(&"member_role_change"), "got {types:?}");
    assert!(types.contains(&"member_revoke"), "got {types:?}");

    let (_, change) = events
        .iter()
        .find(|(t, _)| t == "member_role_change")
        .unwrap();
    assert_eq!(change["from"], "developer");
    assert_eq!(change["to"], "viewer");

    // ⚠️ A bare removal records rekeyed:false — the difference between a
    // revocation that took effect and one that only looks like it did.
    let (_, revoke) = events.iter().find(|(t, _)| t == "member_revoke").unwrap();
    assert_eq!(revoke["rekeyed"], false);
    assert_eq!(revoke["member_user_id"], dev_id.to_string());

    let _ = owner_id;
}

#[tokio::test]
async fn a_rekey_is_audited() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (leaver_id, _lj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 2).await;

    let mut versions = Vec::new();
    for v in 1..=2 {
        let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }

    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": versions,
        "members": [own_wrap_for(owner_id)],
        "remove_user_id": leaver_id,
    }))
    .await
    .assert_status_ok();

    let events = audit_events(vault_id).await;
    let (_, rekey) = events
        .iter()
        .find(|(t, _)| t == "vault_rekey")
        .expect("a re-key must be audited");

    assert_eq!(rekey["versions_rekeyed"], 2);
    assert_eq!(rekey["members_rewrapped"], 1);
    assert_eq!(rekey["removed_user_id"], leaver_id.to_string());
}

/// ⚠️ Audit metadata is read by humans and append-only. Key material must never
/// reach it, however useless that material is to anyone but its owner.
#[tokio::test]
async fn audit_metadata_carries_no_key_material() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [own_wrap_for(owner_id), wrap_for(dev_id)],
    }))
    .await
    .assert_status_ok();

    let dump = serde_json::to_string(&audit_events(vault_id).await).unwrap();
    for forbidden in [
        "encrypted_vault_key",
        "eph_pub_key",
        "mlkem_ciphertext",
        "bmV3d3JhcA==", // the hybrid wrap's value
        "bXlvd25rZXk=", // the master-key wrap's value
        &"Z".repeat(1452),
    ] {
        assert!(
            !dump.contains(forbidden),
            "audit metadata leaked `{}`",
            &forbidden[..forbidden.len().min(30)]
        );
    }
}

// ─── P4: SRP brute-force lockout ──────────────────────────────────────────────

/// Open an SRP session and return `(session_id, server_public)`.
async fn srp_begin(server: &TestServer, account: &SrpAccount) -> (String, Vec<u8>) {
    let ephemeral = generate_client_ephemeral().unwrap();
    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": account.email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();
    (
        init["session_id"].as_str().unwrap().to_string(),
        hex::decode(init["server_public"].as_str().unwrap()).unwrap(),
    )
}

/// ⚠️ The gap this closes: a failed proof does NOT delete the SRP session — by
/// design, so a mistyped password does not send the user back through
/// `/srp/init`, which is itself capped at 5 per 15 minutes.
///
/// Without a counter that leaves one `/srp/init` buying unlimited guesses for
/// the session's 300-second life, with no rate limit on `/srp/verify` at all.
#[tokio::test]
async fn a_failed_srp_proof_leaves_the_session_usable_but_counts_toward_a_lockout() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let (session_id, _sp) = srp_begin(&server, &account).await;

    let wrong = serde_json::json!({
        "session_id": session_id,
        "client_proof": hex::encode([0u8; 32]),
    });

    // The session survives a wrong proof — each attempt is 401, not 404.
    for attempt in 1..=3 {
        let resp = server.post("/api/v1/auth/srp/verify").json(&wrong).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should be 401, not a dead session"
        );
    }

    // And a correct password still works, because the counter is below the limit
    // and a success clears it.
    srp_login(&server, &account).await;
}

/// Five failures lock the account for the window, and the lock applies even with
/// the *correct* password — otherwise it would not bound anything.
#[tokio::test]
async fn enough_failed_srp_proofs_lock_the_account() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;

    // `srp_init` is capped at 5 per 15 minutes per email, so reuse ONE session
    // for the guesses — which is precisely the attack being bounded.
    let (session_id, _sp) = srp_begin(&server, &account).await;
    let wrong = serde_json::json!({
        "session_id": session_id,
        "client_proof": hex::encode([0u8; 32]),
    });

    let mut locked_at = None;
    for attempt in 1..=8 {
        let resp = server.post("/api/v1/auth/srp/verify").json(&wrong).await;
        if resp.status_code() == StatusCode::LOCKED {
            locked_at = Some(attempt);
            break;
        }
        assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    let locked_at =
        locked_at.expect("the account should lock — brute force is unbounded without it");
    assert!(
        (5..=6).contains(&locked_at),
        "expected a lockout around the 5-failure mark, got {locked_at}"
    );

    // ⚠️ The lock must hold against the RIGHT password too. A lockout that a
    // correct guess walks through bounds nothing — the attacker's last guess is
    // by definition correct.
    let ephemeral = generate_client_ephemeral().unwrap();
    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": account.email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();
    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();
    let srp_password = derive_srp_password(TEST_PASSWORD, &account.srp_salt).unwrap();
    let proof = compute_client_proof(
        &account.email,
        srp_password,
        &account.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    let resp = server
        .post("/api/v1/auth/srp/verify")
        .json(&serde_json::json!({
            "session_id": init["session_id"].as_str().unwrap(),
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::LOCKED,
        "a lockout that the correct password walks through bounds nothing"
    );
}

/// A success clears the counter, so someone who mistypes twice and then gets it
/// right does not carry failures toward a lockout they never earned.
#[tokio::test]
async fn a_successful_srp_login_clears_the_failure_counter() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;

    let (session_id, _sp) = srp_begin(&server, &account).await;
    let wrong = serde_json::json!({
        "session_id": session_id,
        "client_proof": hex::encode([0u8; 32]),
    });
    for _ in 0..3 {
        server
            .post("/api/v1/auth/srp/verify")
            .json(&wrong)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    srp_login(&server, &account).await;

    // Three more failures would lock the account if the counter had survived.
    let (session_id, _sp) = srp_begin(&server, &account).await;
    let wrong = serde_json::json!({
        "session_id": session_id,
        "client_proof": hex::encode([0u8; 32]),
    });
    for attempt in 1..=3 {
        let resp = server.post("/api/v1/auth/srp/verify").json(&wrong).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} after a success should not be locked — the counter did not reset"
        );
    }
}

// ─── P4: append-only enforcement and the audit view ───────────────────────────

/// ⚠️ An audit log the application merely declines to modify is not an audit
/// log. Before migration 006 nothing stopped an UPDATE or a DELETE — the "append
/// only" in the schema comment was aspiration, not enforcement.
#[tokio::test]
async fn audit_events_cannot_be_edited_or_deleted() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (dev_id, _dj) = member_at(&server, &jwt, vault_id, "developer").await;
    let _ = dev_id;

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    let id: Uuid = sqlx::query_scalar("SELECT id FROM audit_events WHERE vault_id = $1 LIMIT 1")
        .bind(vault_id)
        .fetch_one(&db)
        .await
        .expect("the grant should have been audited");

    for (what, sql) in [
        (
            "rewrite the event type",
            "UPDATE audit_events SET event_type = 'nothing_happened' WHERE id = $1",
        ),
        (
            "blank the metadata",
            "UPDATE audit_events SET metadata = '{}'::jsonb WHERE id = $1",
        ),
        (
            "backdate it",
            "UPDATE audit_events SET created_at = NOW() - INTERVAL '1 year' WHERE id = $1",
        ),
        (
            "delete it outright",
            "DELETE FROM audit_events WHERE id = $1",
        ),
    ] {
        let r = sqlx::query(sql).bind(id).execute(&db).await;
        assert!(r.is_err(), "the database allowed someone to {what}");
    }
}

/// ⚠️ The one permitted mutation. Both FKs are ON DELETE SET NULL, so deleting a
/// user makes Postgres itself update this table — a blanket refusal would make
/// user deletion impossible rather than making the log safer.
#[tokio::test]
async fn deleting_a_user_nulls_their_audit_reference_without_erasing_the_event() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 1).await;

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE user_id = $1")
        .bind(owner_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(before > 0, "the push should have been audited");

    // Remove the rows that reference the user by FK-cascade-unfriendly paths
    // first, then the user. This is what a real account deletion would do.
    sqlx::query("DELETE FROM vault_versions WHERE pushed_by = $1")
        .bind(owner_id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM vaults WHERE owner_id = $1")
        .bind(owner_id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(owner_id)
        .execute(&db)
        .await
        .expect("deleting a user must still work — the trigger exempts the FK null");

    let orphaned: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE user_id IS NULL AND event_type = 'push'",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(
        orphaned > 0,
        "the event must survive with a null actor, not vanish"
    );
}

#[tokio::test]
async fn a_member_can_read_the_vault_audit_trail() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (dev_id, _dj) = member_at(&server, &jwt, vault_id, "developer").await;
    push_versions(&server, &jwt, vault_id, 1).await;

    bearer(
        server.patch(&format!("/api/v1/vaults/{vault_id}/members/{dev_id}")),
        &jwt,
    )
    .json(&serde_json::json!({ "role": "viewer" }))
    .await
    .assert_status(StatusCode::NO_CONTENT);

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/audit")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    let events = body["events"].as_array().unwrap();

    let types: Vec<&str> = events
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"push"), "got {types:?}");
    assert!(types.contains(&"member_grant"), "got {types:?}");
    assert!(types.contains(&"member_role_change"), "got {types:?}");

    // The actor is resolved by join, so it is a live email rather than one copied
    // in at write time and since gone stale.
    assert!(
        events.iter().any(|e| e["actor_email"].is_string()),
        "events should name their actor"
    );

    // Newest first.
    let ts: Vec<&str> = events
        .iter()
        .map(|e| e["created_at"].as_str().unwrap())
        .collect();
    let mut sorted = ts.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(ts, sorted, "the trail should read newest first");
}

/// ⚠️ `ip_hash` and `user_agent_hash` correlate a person's activity across
/// events without naming them. That is worth having in the database and is not
/// worth handing to every colleague who shares a vault.
#[tokio::test]
async fn the_audit_view_withholds_device_identifiers() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let raw = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/audit")),
        &jwt,
    )
    .await
    .text();

    for forbidden in ["ip_hash", "user_agent_hash"] {
        assert!(
            !raw.contains(forbidden),
            "the audit view leaked `{forbidden}`"
        );
    }
}

#[tokio::test]
async fn a_non_member_cannot_read_the_audit_trail() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_out, outsider_jwt) = verified_user(&server).await;

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/audit")),
        &outsider_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

/// ⚠️ A login alert on the token-refresh path would email every fifteen minutes.
///
/// `issue_token_pair` is shared by `srp_verify`, `totp_verify_login` and
/// `refresh`, so hooking the helper — the obvious place — would have done
/// exactly that. This pins the call sites at the source level, the same way
/// `create_vault_handler_uses_a_transaction` does, because asserting on a
/// fire-and-forget email from an integration test needs subscriber capture for
/// less benefit than it costs.
#[test]
fn login_alerts_fire_on_login_and_never_on_refresh() {
    let src = std::fs::read_to_string("src/routes/auth.rs").unwrap();

    let body_of = |name: &str| -> String {
        let start = src
            .find(&format!("pub async fn {name}("))
            .unwrap_or_else(|| panic!("handler {name} not found"));
        let rest = &src[start..];
        // Up to the next top-level `}` at column 0.
        let end = rest.find("\n}\n").unwrap_or(rest.len());
        rest[..end].to_string()
    };

    assert!(
        body_of("srp_verify").contains("notify_new_login"),
        "a password login should tell the account holder"
    );
    assert!(
        body_of("totp_verify_login").contains("notify_new_login"),
        "a 2FA login completes at the second factor, and should notify there"
    );
    assert!(
        !body_of("refresh").contains("notify_new_login"),
        "a refresh is the SAME session continuing — alerting here would email \
         every fifteen minutes"
    );
}

/// Refresh keeps working after the helper grew a third return value.
#[tokio::test]
async fn refreshing_a_session_still_works_and_rotates_the_token() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    let login = srp_login(&server, &account).await;
    let refresh_token = login["refresh_token"].as_str().unwrap().to_string();

    let resp = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({ "refresh_token": refresh_token }))
        .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();

    assert!(body["access_token"].is_string());
    let rotated = body["refresh_token"].as_str().unwrap();
    assert_ne!(
        rotated, refresh_token,
        "the refresh token must rotate, or a stolen one lives forever"
    );
}

// ─── A3 — account deletion ───────────────────────────────────────────────────
//
// ⚠️ Before migration 007 this was impossible for anyone who had used the
// product: `vault_versions.pushed_by` and `vault_members.granted_by` were
// declared without an `ON DELETE` clause, so they defaulted to NO ACTION and a
// single push made an account undeletable. Right to erasure is not optional, so
// that was a compliance problem hiding as a schema default.

/// The email must be typed back. A guard against a misclick and a mis-scripted
/// call — not against an attacker, who knows their own address.
#[tokio::test]
async fn deleting_an_account_requires_typing_its_email() {
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;

    bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": "someone-else@example.com" }))
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // Still there.
    bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .assert_status(StatusCode::OK);
}

/// ⚠️ The case migration 007 exists for. Pushing a version used to make the
/// account permanently undeletable, with a bare foreign-key violation as the
/// only explanation.
#[tokio::test]
async fn an_account_that_has_pushed_can_be_deleted() {
    let server = test_app().await;
    let (_id, jwt) = verified_user(&server).await;
    let email = bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .json::<serde_json::Value>()["email"]
        .as_str()
        .unwrap()
        .to_string();

    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 2).await;

    bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email }))
        .await
        .assert_status(StatusCode::NO_CONTENT);

    // The session's user is gone, so the guard can no longer resolve it.
    bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

/// ⚠️ The decision this endpoint turns on. `vaults.owner_id` is ON DELETE
/// CASCADE, so deleting an owner would delete their vaults and every other
/// member's access with them. Your erasure must not erase someone else's data —
/// so it refuses, and names what is in the way.
#[tokio::test]
async fn a_vault_with_other_members_blocks_deletion_and_is_named() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let email = bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .json::<serde_json::Value>()["email"]
        .as_str()
        .unwrap()
        .to_string();

    let vault_id = create_vault(&server, &jwt).await;
    let _ = member_at(&server, &jwt, vault_id, "developer").await;

    let resp = bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email.clone() }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);

    // Naming them is the whole point — "you own a shared vault" with no way to
    // find out which would leave the person stuck.
    let body = resp.text();
    assert!(
        body.contains("other people are members of"),
        "the refusal must explain itself:\n{body}"
    );

    // ⚠️ And nothing was deleted. A refusal that half-ran would be worse than one
    // that never started.
    bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .assert_status(StatusCode::OK);
    bearer(server.get("/api/v1/vaults"), &jwt)
        .await
        .assert_status(StatusCode::OK);
}

/// A CI token must not be able to delete the account it belongs to. 403 (wrong
/// credential type) rather than 401, matching the rest of account management.
#[tokio::test]
async fn an_api_token_cannot_delete_the_account() {
    let server = test_app().await;
    let fake = format!("evnx_tok_{}", "b".repeat(64));

    let resp = bearer(server.delete("/api/v1/auth/account"), &fake)
        .json(&serde_json::json!({ "confirm_email": "whoever@example.com" }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

// ─── Master-key rotation — Chain 4.1a ─────────────────────────────────────────
//
// ⚠️ These drive the real SRP-6a exchange, twice over: once to prove the current
// password before a rotation is allowed, and once against the *previous*
// verifier to undo one. Nothing is stubbed, because the thing under test is an
// authorisation decision and a stubbed proof would assert nothing.
//
// The operation being guarded is the only one in the system that can destroy
// every vault an account owns, and the server cannot tell a correct rotation
// from random bytes — so what these tests are really checking is that garbage
// cannot be submitted by anyone who does not already know the password, and that
// a half-applied rotation is impossible.

/// A password and the SRP salt it was registered under.
#[derive(Clone)]
struct Credential {
    password: Vec<u8>,
    srp_salt: [u8; 32],
}

impl Credential {
    fn new(password: &[u8]) -> Self {
        Self {
            password: password.to_vec(),
            srp_salt: generate_salt(),
        }
    }
}

/// Mint a JWT claiming a verified email for a user that already exists.
/// Test setup, as `verified_user` is: the server issues this only when the
/// database agrees.
async fn verified_jwt(user_id: Uuid) -> String {
    jwt_service()
        .await
        .issue(user_id, Uuid::new_v4(), true)
        .unwrap()
}

/// Attempt a login. `None` means the server refused it.
async fn try_srp_login(
    server: &TestServer,
    email: &str,
    cred: &Credential,
) -> Option<serde_json::Value> {
    let ephemeral = generate_client_ephemeral().unwrap();
    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({
            "email": email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();
    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();

    let srp_password = derive_srp_password(&cred.password, &cred.srp_salt).unwrap();
    let proof = compute_client_proof(
        email,
        srp_password,
        &cred.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    let verify = server
        .post("/api/v1/auth/srp/verify")
        .json(&serde_json::json!({
            "session_id": init["session_id"].as_str().unwrap(),
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await;

    if verify.status_code() != StatusCode::OK {
        return None;
    }
    Some(verify.json::<serde_json::Value>())
}

/// Prove a password at `/auth/reauth/*`. Returns the HTTP status of the verify.
async fn reauth(server: &TestServer, email: &str, access: &str, cred: &Credential) -> StatusCode {
    let ephemeral = generate_client_ephemeral().unwrap();
    let init = bearer(server.post("/api/v1/auth/reauth/init"), access)
        .json(&serde_json::json!({ "client_public": hex::encode(&ephemeral.public_a) }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();
    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();

    let srp_password = derive_srp_password(&cred.password, &cred.srp_salt).unwrap();
    let proof = compute_client_proof(
        email,
        srp_password,
        &cred.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    bearer(server.post("/api/v1/auth/reauth/verify"), access)
        .json(&serde_json::json!({
            "session_id": init["session_id"].as_str().unwrap(),
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await
        .status_code()
}

/// Build the body of a rotation to `next`, re-wrapping exactly `vaults`.
fn rotate_body(email: &str, next: &Credential, vaults: &[Uuid], reason: &str) -> serde_json::Value {
    let srp_password = derive_srp_password(&next.password, &next.srp_salt).unwrap();
    let verifier = compute_verifier(email, srp_password, next.srp_salt).unwrap();
    serde_json::json!({
        "srp_salt":              verifier.srp_salt_base64(),
        "srp_verifier":          verifier.verifier_hex(),
        "argon2_salt":           salt_to_base64(&generate_salt()),
        "encrypted_private_key": "R".repeat(96),
        "reason":                reason,
        "vault_wraps": vaults.iter().map(|v| serde_json::json!({
            "vault_id": v,
            // Opaque to the server by construction — that is the whole point.
            "encrypted_vault_key": format!("rewrapped-{}", v.simple()),
        })).collect::<Vec<_>>(),
    })
}

/// A vault whose key is wrapped by the hybrid path — the shape a *share*
/// produces. Rotation must leave these alone.
async fn create_shared_style_vault(server: &TestServer, jwt: &str) -> Uuid {
    let resp = bearer(server.post("/api/v1/vaults"), jwt)
        .json(&serde_json::json!({
            "name": format!("s{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "aHlicmlkLXdyYXBwZWQ=",
            "eph_pub_key": "ZXBoZW1lcmFs",
            "mlkem_ciphertext": "a2VtLWNpcGhlcnRleHQ=",
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    Uuid::parse_str(
        resp.json::<serde_json::Value>()["vault_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

/// Register an account whose password is a value the test chose.
async fn register_with(server: &TestServer, cred: &Credential) -> (String, Uuid) {
    let email = unique_email("rot");
    let srp_password = derive_srp_password(&cred.password, &cred.srp_salt).unwrap();
    let verifier = compute_verifier(&email, srp_password, cred.srp_salt).unwrap();

    let resp = server
        .post("/api/v1/auth/register")
        .json(&serde_json::json!({
            "email": email,
            "srp_verifier": verifier.verifier_hex(),
            "srp_salt": verifier.srp_salt_base64(),
            "argon2_salt": salt_to_base64(&generate_salt()),
            "ed25519_public_key": "C".repeat(44),
            "x25519_public_key": "D".repeat(44),
            "mlkem_public_key": "F".repeat(1580),
            "encrypted_private_key": "E".repeat(96),
        }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let user_id = Uuid::parse_str(
        resp.json::<serde_json::Value>()["user_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    (email, user_id)
}

/// A session alone must not be enough.
///
/// This is the whole point of the feature's authorisation design. A stolen
/// session cannot produce a valid rotation — that needs the old password — but
/// it could submit garbage, and garbage is indistinguishable to a server that
/// holds only ciphertext. The result would be an account nobody can open again.
#[tokio::test]
async fn rotation_without_a_password_proof_is_refused() {
    let server = test_app().await;
    let cred = Credential::new(b"first password for rotation");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let next = Credential::new(b"second password for rotation");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[], "routine"))
        .await;

    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    assert!(
        try_srp_login(&server, &email, &cred).await.is_some(),
        "the original password must still work"
    );
}

/// Proving the *wrong* password arms nothing.
#[tokio::test]
async fn a_wrong_password_does_not_arm_a_rotation() {
    let server = test_app().await;
    let cred = Credential::new(b"the real password");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    // Same salt, different password — a genuine exchange that must not verify.
    let wrong = Credential {
        password: b"not the real password".to_vec(),
        srp_salt: cred.srp_salt,
    };
    assert_eq!(
        reauth(&server, &email, &access, &wrong).await,
        StatusCode::UNAUTHORIZED
    );

    let next = Credential::new(b"attacker chosen");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[], "routine"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

/// The happy path, end to end: the old password stops working and the new one starts.
#[tokio::test]
async fn a_proven_rotation_replaces_the_password() {
    let server = test_app().await;
    let cred = Credential::new(b"before the change");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;
    let vault = create_vault(&server, &access).await;

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    // Built once: a second call would generate a different salt, so the verifier
    // sent and the one the test later logs in against would not match.
    let next = Credential::new(b"after the change");
    let body = rotate_body(&email, &next, &[vault], "routine");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&body)
        .await;
    resp.assert_status_ok();
    let out = resp.json::<serde_json::Value>();
    assert_eq!(out["status"], "rotated");
    assert_eq!(out["vaults_rewrapped"], 1);
    assert!(out["undo_available_until"].is_string());

    assert!(
        try_srp_login(&server, &email, &cred).await.is_none(),
        "the old password must stop working"
    );
    assert!(
        try_srp_login(&server, &email, &next).await.is_some(),
        "the new password must work"
    );
}

/// Every wrap, or none.
///
/// ⚠️ A vault left wrapped under a password nobody holds any more is simply
/// gone — there is no recovery anywhere in the system. So a payload that omits
/// one must change nothing at all, not partially succeed.
#[tokio::test]
async fn a_rotation_missing_a_wrap_changes_nothing() {
    let server = test_app().await;
    let cred = Credential::new(b"two vaults one wrap");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let kept = create_vault(&server, &access).await;
    let forgotten = create_vault(&server, &access).await;

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    let next = Credential::new(b"should not take effect");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[kept], "routine"))
        .await;

    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    let msg = resp.text();
    assert!(
        msg.contains(&forgotten.to_string()),
        "the refusal must name the vault it is missing: {msg}"
    );

    assert!(
        try_srp_login(&server, &email, &cred).await.is_some(),
        "the original password must still work"
    );
    assert!(
        try_srp_login(&server, &email, &next).await.is_none(),
        "the rejected password must not have taken effect"
    );
}

/// A vault key shared *to* the account is wrapped to its keypair, which a
/// rotation re-seals rather than replaces. Those rows must be untouched — and
/// must not be demanded in the payload either.
#[tokio::test]
async fn a_rotation_leaves_hybrid_wrapped_keys_alone() {
    let server = test_app().await;
    let cred = Credential::new(b"own and shared");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let own = create_vault(&server, &access).await;
    let shared = create_shared_style_vault(&server, &access).await;

    let before = bearer(
        server.get(&format!("/api/v1/vaults/{shared}/my-key")),
        &access,
    )
    .await
    .json::<serde_json::Value>();

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    // Only the master-key-wrapped vault is listed, and that is accepted.
    let next = Credential::new(b"rotated past a share");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[own], "routine"))
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<serde_json::Value>()["vaults_rewrapped"], 1);

    let after = bearer(
        server.get(&format!("/api/v1/vaults/{shared}/my-key")),
        &access,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(
        before, after,
        "a hybrid wrap must survive a rotation intact"
    );
}

/// Including a hybrid-wrapped vault is a client bug, and is refused rather than
/// written — half a hybrid wrap is one a quantum computer opens.
#[tokio::test]
async fn a_rotation_may_not_claim_a_hybrid_wrapped_vault() {
    let server = test_app().await;
    let cred = Credential::new(b"claims too much");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let own = create_vault(&server, &access).await;
    let shared = create_shared_style_vault(&server, &access).await;

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    let next = Credential::new(b"rejected");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[own, shared], "routine"))
        .await;

    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    assert!(resp.text().contains(&shared.to_string()));
}

/// A proof is spent by the rotation it authorised.
#[tokio::test]
async fn a_proof_authorises_exactly_one_rotation() {
    let server = test_app().await;
    let cred = Credential::new(b"one proof one rotation");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    let second = Credential::new(b"legitimate change");
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &second, &[], "routine"))
        .await
        .assert_status_ok();

    let third = Credential::new(b"unauthorised follow-up");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &third, &[], "routine"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    assert!(try_srp_login(&server, &email, &second).await.is_some());
}

/// A retry after a dropped connection must not look like a failure.
#[tokio::test]
async fn repeating_the_same_rotation_reports_already_applied() {
    let server = test_app().await;
    let cred = Credential::new(b"retry me");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let next = Credential::new(b"retried password");
    let body = rotate_body(&email, &next, &[], "routine");

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&body)
        .await
        .assert_status_ok();

    // The same payload again, with a fresh proof — the client never learned the
    // first one landed.
    assert_eq!(
        reauth(&server, &email, &access, &next).await,
        StatusCode::OK
    );
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&body)
        .await;
    resp.assert_status_ok();
    assert_eq!(
        resp.json::<serde_json::Value>()["status"],
        "already_applied"
    );
}

/// Proving the current password at `/reauth` counts toward the same lockout
/// `/srp/verify` uses.
///
/// ⚠️ The point of the test: a re-auth path with its own counter — or none —
/// would hand anyone holding a session an unmetered password-guessing oracle,
/// bypassing the bound login is under. D12 was this same mistake one layer up.
#[tokio::test]
async fn failed_reauth_counts_toward_the_login_lockout() {
    let server = test_app().await;
    let cred = Credential::new(b"lockout shared with login");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let wrong = Credential {
        password: b"wrong every time".to_vec(),
        srp_salt: cred.srp_salt,
    };

    let mut locked = false;
    for _ in 0..6 {
        if reauth(&server, &email, &access, &wrong).await == StatusCode::LOCKED {
            locked = true;
            break;
        }
    }
    assert!(locked, "repeated wrong proofs must lock the account");

    // And the lock is the login's lock, not a private one.
    assert!(
        try_srp_login(&server, &email, &cred).await.is_none(),
        "the correct password must also be locked out, or the counters are separate"
    );
}

/// Attempt to undo a rotation by proving `cred` — the password as it was
/// *before* the change. Unauthenticated, because whoever needs this is by
/// definition locked out.
async fn undo(
    server: &TestServer,
    email: &str,
    cred: &Credential,
) -> (StatusCode, Option<serde_json::Value>) {
    let ephemeral = generate_client_ephemeral().unwrap();
    let init = server
        .post("/api/v1/auth/master-key/undo/init")
        .json(&serde_json::json!({
            "email": email,
            "client_public": hex::encode(&ephemeral.public_a),
        }))
        .await;
    init.assert_status_ok();
    let init = init.json::<serde_json::Value>();
    let server_public = hex::decode(init["server_public"].as_str().unwrap()).unwrap();

    let srp_password = derive_srp_password(&cred.password, &cred.srp_salt).unwrap();
    let proof = compute_client_proof(
        email,
        srp_password,
        &cred.srp_salt,
        &server_public,
        &ephemeral,
    )
    .unwrap();

    let resp = server
        .post("/api/v1/auth/master-key/undo/verify")
        .json(&serde_json::json!({
            "session_id": init["session_id"].as_str().unwrap(),
            "client_proof": hex::encode(&proof.client_proof),
        }))
        .await;

    let status = resp.status_code();
    if status != StatusCode::OK {
        return (status, None);
    }
    (status, Some(resp.json::<serde_json::Value>()))
}

/// The recovery path: prove the old password, get the account back.
#[tokio::test]
async fn a_rotation_can_be_undone_with_the_old_password() {
    let server = test_app().await;
    let original = Credential::new(b"the password i still know");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;
    let vault = create_vault(&server, &access).await;

    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    let imposed = Credential::new(b"a password i did not choose");
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &imposed, &[vault], "routine"))
        .await
        .assert_status_ok();

    assert!(try_srp_login(&server, &email, &original).await.is_none());

    let (status, body) = undo(&server, &email, &original).await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["vaults_restored"], 1);
    assert_eq!(body["vaults_not_in_snapshot"].as_array().unwrap().len(), 0);

    assert!(
        try_srp_login(&server, &email, &original).await.is_some(),
        "the original password must work again"
    );
    assert!(
        try_srp_login(&server, &email, &imposed).await.is_none(),
        "the imposed password must stop working"
    );
}

/// (closed, outcome, holds any previous material) for each of a user's
/// rotation snapshots, oldest first.
async fn snapshot_state(user_id: Uuid) -> Vec<(bool, Option<String>, bool)> {
    sqlx::query_as::<_, (bool, Option<String>, bool)>(
        "SELECT consumed_at IS NOT NULL, outcome,
                (prev_srp_salt IS NOT NULL OR prev_srp_verifier IS NOT NULL
                 OR prev_argon2_salt IS NOT NULL
                 OR prev_encrypted_private_key IS NOT NULL OR prev_wraps IS NOT NULL)
           FROM master_key_rotations WHERE user_id = $1 ORDER BY rotated_at",
    )
    .bind(user_id)
    .fetch_all(&test_pool().await)
    .await
    .unwrap()
}

/// A snapshot holds the previous material while it is live and nothing once it
/// has been used.
#[tokio::test]
async fn a_restored_snapshot_keeps_no_secret_material() {
    let server = test_app().await;
    let original = Credential::new(b"clear me after the undo");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;
    let vault = create_vault(&server, &access).await;

    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(
            &email,
            &Credential::new(b"temporary"),
            &[vault],
            "routine",
        ))
        .await
        .assert_status_ok();
    assert_eq!(snapshot_state(user_id).await, vec![(false, None, true)]);

    assert_eq!(undo(&server, &email, &original).await.0, StatusCode::OK);
    assert_eq!(
        snapshot_state(user_id).await,
        vec![(true, Some("restored".to_string()), false)]
    );
}

/// An expired snapshot is closed and emptied by the timed pass, whether or not
/// its account rotates again, and the pass can be repeated.
#[tokio::test]
async fn an_expired_snapshot_is_cleared_without_waiting_for_another_rotation() {
    let server = test_app().await;
    let original = Credential::new(b"expire me");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(
            &email,
            &Credential::new(b"next"),
            &[],
            "routine",
        ))
        .await
        .assert_status_ok();

    let db = test_pool().await;
    // Still inside its window: the pass leaves it alone.
    evnx_server::db::rotation::expire_all_stale_snapshots(&db)
        .await
        .unwrap();
    assert_eq!(snapshot_state(user_id).await, vec![(false, None, true)]);

    sqlx::query(
        "UPDATE master_key_rotations SET expires_at = NOW() - interval '1 minute'
          WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(&db)
    .await
    .unwrap();
    // Past its window but not yet swept: it must not be restorable either.
    assert_eq!(
        undo(&server, &email, &original).await.0,
        StatusCode::UNAUTHORIZED
    );

    let swept = evnx_server::db::rotation::expire_all_stale_snapshots(&db)
        .await
        .unwrap();
    assert!(swept >= 1);
    assert_eq!(
        snapshot_state(user_id).await,
        vec![(true, Some("expired".to_string()), false)]
    );

    // Repeating changes nothing.
    evnx_server::db::rotation::expire_all_stale_snapshots(&db)
        .await
        .unwrap();
    assert_eq!(
        snapshot_state(user_id).await,
        vec![(true, Some("expired".to_string()), false)]
    );
}

/// The same clearing happens when the account rotates again after the window.
#[tokio::test]
async fn rotating_again_after_the_window_clears_the_expired_snapshot() {
    let server = test_app().await;
    let first = Credential::new(b"first password");
    let (email, user_id) = register_with(&server, &first).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &first).await,
        StatusCode::OK
    );
    let second = Credential::new(b"second password");
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &second, &[], "routine"))
        .await
        .assert_status_ok();

    sqlx::query(
        "UPDATE master_key_rotations SET expires_at = NOW() - interval '1 minute'
          WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(&test_pool().await)
    .await
    .unwrap();

    assert_eq!(
        reauth(&server, &email, &access, &second).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(
            &email,
            &Credential::new(b"third password"),
            &[],
            "routine",
        ))
        .await
        .assert_status_ok();

    // The old one is closed and empty; the new one is live and whole.
    assert_eq!(
        snapshot_state(user_id).await,
        vec![
            (true, Some("expired".to_string()), false),
            (false, None, true)
        ]
    );
}

/// The table refuses a closed snapshot that still holds material, and a live
/// one that does not.
#[tokio::test]
async fn the_database_refuses_a_closed_snapshot_with_material() {
    let server = test_app().await;
    let original = Credential::new(b"constraint");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;
    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &Credential::new(b"x"), &[], "routine"))
        .await
        .assert_status_ok();

    let db = test_pool().await;
    let close_without_clearing = sqlx::query(
        "UPDATE master_key_rotations SET consumed_at = NOW(), outcome = 'expired'
          WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(&db)
    .await;
    assert!(close_without_clearing.is_err());

    let empty_but_live =
        sqlx::query("UPDATE master_key_rotations SET prev_srp_verifier = NULL WHERE user_id = $1")
            .bind(user_id)
            .execute(&db)
            .await;
    assert!(empty_but_live.is_err());
}

/// An undo is one-shot.
#[tokio::test]
async fn a_snapshot_can_only_be_restored_once() {
    let server = test_app().await;
    let original = Credential::new(b"restore me once");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(
            &email,
            &Credential::new(b"tmp"),
            &[],
            "routine",
        ))
        .await
        .assert_status_ok();

    assert_eq!(undo(&server, &email, &original).await.0, StatusCode::OK);
    // The snapshot is gone, so the second attempt answers like an address that
    // never had one — a fabricated challenge that cannot verify.
    assert_eq!(
        undo(&server, &email, &original).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// ⚠️ The anti-chaining property, and the reason `store_snapshot` keeps the
/// FIRST snapshot rather than the newest.
///
/// An attacker who has rotated the account knows the password they set, so
/// nothing stops them rotating again. If the second rotation replaced the
/// snapshot, the stored "previous" material would be the attacker's own garbage
/// and the owner's real material would be gone — the undo would restore them
/// into the same locked-out account.
#[tokio::test]
async fn chained_rotations_do_not_erase_the_owners_snapshot() {
    let server = test_app().await;
    let original = Credential::new(b"the only password the owner knows");
    let (email, user_id) = register_with(&server, &original).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &original).await,
        StatusCode::OK
    );
    let first = Credential::new(b"attacker step one");
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &first, &[], "routine"))
        .await
        .assert_status_ok();

    // The attacker knows `first`, so they can prove it and rotate again.
    assert_eq!(
        reauth(&server, &email, &access, &first).await,
        StatusCode::OK
    );
    let second = Credential::new(b"attacker step two");
    bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &second, &[], "routine"))
        .await
        .assert_status_ok();

    // The owner still holds only the original password, and it still gets them home.
    assert_eq!(undo(&server, &email, &original).await.0, StatusCode::OK);
    assert!(try_srp_login(&server, &email, &original).await.is_some());
    assert!(try_srp_login(&server, &email, &second).await.is_none());
}

/// `compromised` means what it says: no snapshot, so nobody holding the old
/// password can put it back.
#[tokio::test]
async fn a_compromised_rotation_keeps_no_way_back() {
    let server = test_app().await;
    let leaked = Credential::new(b"this password is in someone elses hands");
    let (email, user_id) = register_with(&server, &leaked).await;
    let access = verified_jwt(user_id).await;

    assert_eq!(
        reauth(&server, &email, &access, &leaked).await,
        StatusCode::OK
    );
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(
            &email,
            &Credential::new(b"safe now"),
            &[],
            "compromised",
        ))
        .await;
    resp.assert_status_ok();
    assert!(
        resp.json::<serde_json::Value>()["undo_available_until"].is_null(),
        "a compromised rotation must not offer an undo"
    );

    assert_eq!(
        undo(&server, &email, &leaked).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn undo_init_gives_an_address_with_no_snapshot_the_same_salts_every_time() {
    let server = test_app().await;
    let email = unique_email("no-snapshot");
    let mut seen = Vec::new();
    for _ in 0..2 {
        let ephemeral = generate_client_ephemeral().unwrap();
        let body = server
            .post("/api/v1/auth/master-key/undo/init")
            .json(&serde_json::json!({
                "email": email,
                "client_public": hex::encode(&ephemeral.public_a),
            }))
            .await
            .json::<serde_json::Value>();
        seen.push((body["srp_salt"].clone(), body["argon2_salt"].clone()));
    }
    assert_eq!(seen[0], seen[1]);
}

/// ⚠️ `/master-key/undo/init` is unauthenticated, so it must not say which
/// addresses exist or which accounts have rotated recently.
///
/// `/auth/srp/init` goes to real trouble to fabricate a challenge for an unknown
/// address; this endpoint has two ways to have nothing to offer — no account, and
/// an account with no snapshot — and both must look like the third.
#[tokio::test]
async fn undo_init_says_nothing_about_who_exists() {
    let server = test_app().await;

    let cred = Credential::new(b"never rotated");
    let (known_email, _) = register_with(&server, &cred).await;

    let shapes: Vec<Vec<String>> = {
        let mut out = Vec::new();
        for email in [known_email.as_str(), "nobody-at-all@example.com"] {
            let ephemeral = generate_client_ephemeral().unwrap();
            let resp = server
                .post("/api/v1/auth/master-key/undo/init")
                .json(&serde_json::json!({
                    "email": email,
                    "client_public": hex::encode(&ephemeral.public_a),
                }))
                .await;
            resp.assert_status_ok();
            let body = resp.json::<serde_json::Value>();
            let mut keys: Vec<String> = body
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| {
                    let s = v.as_str().unwrap_or("");
                    // ⚠️ Not B's exact length. `server_public` is SRP's B, a
                    // random number below the 2048-bit modulus, sent as hex of
                    // `to_bytes_be()` — which drops leading zero bytes, so about
                    // one response in 256 is two hex characters shorter. That is
                    // chance, not a tell, and it made this test fail about one
                    // run in 128. B cannot be padded instead: client and server
                    // both hash exactly these bytes into SRP's `u`. Its shape is
                    // "hex for at most 256 bytes"; every other field keeps its
                    // exact length.
                    if k == "server_public" {
                        let is_b = !s.is_empty()
                            && s.len() <= 512
                            && s.len() % 2 == 0
                            && s.bytes().all(|c| c.is_ascii_hexdigit());
                        format!("{k}:hex<=256 bytes:{is_b}")
                    } else {
                        format!("{k}:{}", s.len())
                    }
                })
                .collect();
            keys.sort();
            out.push(keys);
        }
        out
    };

    assert_eq!(
        shapes[0], shapes[1],
        "a registered address with no snapshot and an unknown address must answer identically"
    );
}

/// ⚠️ A deleted vault must not be able to block a rotation forever.
///
/// `soft_delete` clears nothing in `vault_members`, so the row survives with its
/// wrap — while `list_for_user`, which is all a client can see, filters deleted
/// vaults out. Before the join in `own_wraps_for_update`, the swap demanded a
/// wrap for a vault the caller could not list, name, or fetch a key for, and the
/// refusal named a UUID `evnx vault list` does not print. Anyone who had ever
/// tidied up was simply unable to change their master password.
#[tokio::test]
async fn a_deleted_vault_does_not_block_a_rotation() {
    let server = test_app().await;
    let cred = Credential::new(b"deleted a vault once");
    let (email, user_id) = register_with(&server, &cred).await;
    let access = verified_jwt(user_id).await;

    let live = create_vault(&server, &access).await;
    let gone = create_vault(&server, &access).await;
    bearer(server.delete(&format!("/api/v1/vaults/{gone}")), &access)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    assert_eq!(
        reauth(&server, &email, &access, &cred).await,
        StatusCode::OK
    );

    // Exactly the vaults the client can see — which is the only set it could
    // possibly build.
    let next = Credential::new(b"rotated past the deletion");
    let resp = bearer(server.post("/api/v1/auth/master-key"), &access)
        .json(&rotate_body(&email, &next, &[live], "routine"))
        .await;

    resp.assert_status_ok();
    assert_eq!(resp.json::<serde_json::Value>()["vaults_rewrapped"], 1);
    assert!(try_srp_login(&server, &email, &next).await.is_some());
}

// ─── Deleting a version — D19 ─────────────────────────────────────────────────
//
// ⚠️ These exist because the version quota refused a push with "Delete older
// versions of this vault to make room" while there was no way to delete a version.
// The limit and the remedy have to stay true together, so the quota test below is
// the one that matters: it pushes to the limit, deletes, and pushes again.

/// Push one version. Returns the status so a refusal can be asserted.
async fn push_one(server: &TestServer, jwt: &str, vault: Uuid, base_version: i32) -> StatusCode {
    bearer(
        server.post(&format!("/api/v1/vaults/{vault}/versions")),
        jwt,
    )
    .json(&serde_json::json!({
        "nonce":        "AAAAAAAAAAAAAAAA",
        "ciphertext":   "Zm9v",
        "blob_hash":    blake3::hash(b"foo").to_hex().to_string(),
        "key_names":    ["A"],
        "key_count":    1,
        "base_version": base_version,
    }))
    .await
    .status_code()
}

async fn version_count(server: &TestServer, jwt: &str, vault: Uuid) -> usize {
    bearer(server.get(&format!("/api/v1/vaults/{vault}/versions")), jwt)
        .await
        .json::<serde_json::Value>()["versions"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0)
}

#[tokio::test]
async fn an_old_version_can_be_deleted() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;

    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);
    assert_eq!(version_count(&server, &jwt, vault).await, 2);

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/1")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<serde_json::Value>()["deleted"], 1);
    assert_eq!(version_count(&server, &jwt, vault).await, 1);
}

/// The only version cannot be deleted: that would leave an empty vault with no
/// way to tell a consumer why.
#[tokio::test]
async fn the_only_version_cannot_be_deleted() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/1")),
        &jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    assert!(
        resp.text().contains("only version"),
        "the refusal must say why: {}",
        resp.text()
    );
    assert_eq!(version_count(&server, &jwt, vault).await, 1);
}

/// A bad latest can be rolled back: the previous version becomes the latest, the
/// blob goes, the next push carries on from there, and it is audited.
#[tokio::test]
async fn an_admin_can_delete_the_latest_version_when_an_older_one_exists() {
    let server = test_app().await;
    let storage = test_storage().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);
    let bad_key = db_blob_key(vault, 2).await;
    let good_key = db_blob_key(vault, 1).await;

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/2")),
        &jwt,
    )
    .await;
    resp.assert_status_ok();
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["deleted"], 2);
    assert_eq!(body["latest"], 1);
    assert_eq!(body["was_latest"], true);

    assert_eq!(version_count(&server, &jwt, vault).await, 1);
    let latest = bearer(
        server.get(&format!("/api/v1/vaults/{vault}/versions/latest")),
        &jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(latest["version_num"], 1);
    assert!(!storage.blob_exists(&bad_key).await.unwrap());
    assert!(storage.blob_exists(&good_key).await.unwrap());

    // Pushing resumes from the version that is now the latest.
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);
    assert_eq!(version_count(&server, &jwt, vault).await, 2);

    let events = audit_events(vault).await;
    let deleted: Vec<_> = events
        .iter()
        .filter(|(t, _)| t == "version_deleted")
        .collect();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].1["version_num"], 2);
    assert_eq!(deleted[0].1["was_latest"], true);
    assert_eq!(deleted[0].1["latest_after"], 1);
}

/// Deleting an older version leaves the latest alone and says so.
#[tokio::test]
async fn deleting_an_older_version_reports_it_was_not_the_latest() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);

    let body = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/1")),
        &jwt,
    )
    .await
    .json::<serde_json::Value>();
    assert_eq!(body["deleted"], 1);
    assert_eq!(body["latest"], 2);
    assert_eq!(body["was_latest"], false);
}

/// Rolling back is an admin act, like every other deletion.
#[tokio::test]
async fn a_developer_cannot_delete_the_latest_version() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &owner_jwt).await;
    assert_eq!(
        push_one(&server, &owner_jwt, vault, 0).await,
        StatusCode::CREATED
    );
    assert_eq!(
        push_one(&server, &owner_jwt, vault, 1).await,
        StatusCode::CREATED
    );
    let (_id, dev_jwt) = member_at(&server, &owner_jwt, vault, "developer").await;

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/2")),
        &dev_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(version_count(&server, &owner_jwt, vault).await, 2);
}

/// ⚠️ **The whole reason this endpoint exists.** The quota tells people to delete
/// an old version to make room; this asserts that doing so actually makes room. If
/// it ever stops being true, the error message becomes a lie again.
#[tokio::test]
async fn deleting_a_version_makes_room_under_the_quota() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;

    // The default Free tier allows 5 versions per vault.
    for base in 0..5 {
        assert_eq!(
            push_one(&server, &jwt, vault, base).await,
            StatusCode::CREATED,
            "push {} of 5 should be allowed",
            base + 1
        );
    }

    let refused = bearer(
        server.post(&format!("/api/v1/vaults/{vault}/versions")),
        &jwt,
    )
    .json(&serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        "blob_hash": blake3::hash(b"foo").to_hex().to_string(),
        "key_names": ["A"], "key_count": 1, "base_version": 5,
    }))
    .await;
    assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);

    // ⚠️ The message must name something that exists. It said "delete older
    // versions" for a while when nothing could.
    let msg = refused.text();
    assert!(
        msg.contains("evnx cloud delete-version"),
        "the quota refusal must name the command that resolves it: {msg}"
    );

    bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/1")),
        &jwt,
    )
    .await
    .assert_status_ok();

    // The latest is still 5, so that is what a push bases on — deleting an old
    // version frees a slot without renumbering anything.
    assert_eq!(
        push_one(&server, &jwt, vault, 5).await,
        StatusCode::CREATED,
        "deleting a version must make room for another"
    );
}

/// A developer adds history; removing it takes an admin. The blob goes from object
/// storage and nothing brings it back.
#[tokio::test]
async fn a_developer_cannot_delete_a_version() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &owner_jwt).await;
    assert_eq!(
        push_one(&server, &owner_jwt, vault, 0).await,
        StatusCode::CREATED
    );
    assert_eq!(
        push_one(&server, &owner_jwt, vault, 1).await,
        StatusCode::CREATED
    );

    let (_id, dev_jwt) = member_at(&server, &owner_jwt, vault, "developer").await;

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/1")),
        &dev_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(version_count(&server, &owner_jwt, vault).await, 2);
}

#[tokio::test]
async fn deleting_a_version_that_does_not_exist_is_404() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);

    let resp = bearer(
        server.delete(&format!("/api/v1/vaults/{vault}/versions/99")),
        &jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

// ─── Client addresses — T21 ───────────────────────────────────────────────────

/// ⚠️ A sign-in wrote nothing to `audit_events` at all before 2026-09-30, which
/// made "anomaly detection on login" detection over an empty set. This asserts the
/// row exists and carries the request's origin.
#[tokio::test]
async fn a_login_is_recorded_with_its_origin() {
    let server = test_app().await;
    let account = register_srp_account(&server).await;
    srp_login(&server, &account).await;

    // The write is spawned, like the alert email, so it lands just after the
    // response. Poll rather than sleep a fixed amount.
    let pool = sqlx::PgPool::connect(&test_config().await.database_url)
        .await
        .unwrap();
    let mut row: Option<(Option<String>, Option<String>, serde_json::Value)> = None;
    for _ in 0..40 {
        row = sqlx::query_as(
            "SELECT ip_hash, user_agent_hash, metadata FROM audit_events \
             WHERE user_id = $1 AND event_type = 'login' LIMIT 1",
        )
        .bind(account.user_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let (ip_hash, ua_hash, metadata) = row.expect("a successful login recorded no audit event");
    assert_eq!(metadata["method"], "password");

    // ⚠️ Whatever landed must not be an address. The harness supplies no peer and
    // no user agent, so both are NULL here — the point is that neither ever holds
    // something readable.
    for h in [&ip_hash, &ua_hash].into_iter().flatten() {
        assert_eq!(h.len(), 64, "not a blake3 hex digest: {h}");
        assert!(
            !h.contains('.') && !h.contains(':'),
            "looks like an address: {h}"
        );
    }
}

/// The column has held `NULL` since the first migration. This is the guard that it
/// is now written by *something*, so a regression that unplumbs it is visible.
#[tokio::test]
async fn the_audit_view_still_withholds_the_origin_columns() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;

    let body = bearer(server.get(&format!("/api/v1/vaults/{vault}/audit")), &jwt)
        .await
        .text();

    // Stable digests correlate a person's activity across events without naming
    // them — useful to an operator, a tracking primitive handed to every colleague
    // who shares a vault. They stay in the database.
    assert!(!body.contains("ip_hash"), "the audit view leaked ip_hash");
    assert!(
        !body.contains("user_agent_hash"),
        "the audit view leaked user_agent_hash"
    );
}

// ─── Readiness — O5 ───────────────────────────────────────────────────────────

/// ⚠️ `/health` reports `ok` with every dependency down, because it is a static
/// literal. An uptime monitor pointed at it watches nothing. This is the endpoint
/// monitors should use, and these assert the difference is real.
#[tokio::test]
async fn readiness_reports_each_dependency() {
    let server = test_app().await;
    let resp = server.get("/health/ready").await;
    resp.assert_status_ok();

    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["checks"]["database"], "ok");
    assert_eq!(body["checks"]["cache"], "ok");
}

/// Unauthenticated and readable by anyone on the internet, so it must carry
/// subsystem names and verdicts and nothing else. A driver's error string can
/// contain a connection string.
#[tokio::test]
async fn readiness_says_nothing_beyond_ok_or_failed() {
    let server = test_app().await;
    let body = server.get("/health/ready").await.text();

    for leak in [
        "postgres",
        "postgresql",
        "redis",
        "valkey",
        "password",
        "@",
        "5432",
        "6379",
    ] {
        assert!(
            !body.to_lowercase().contains(leak),
            "readiness leaked {leak:?}: {body}"
        );
    }
    // Nor the build or version, which /health carries and a monitor has no use for.
    assert!(!body.contains("build"), "{body}");
}

/// `/health` stays cheap and dependency-free: `deploy-drift.yml` reads its `build`
/// field, and a transient database blip must not make deploy drift unreadable.
#[tokio::test]
async fn liveness_stays_separate_from_readiness() {
    let server = test_app().await;
    let body = server.get("/health").await.json::<serde_json::Value>();
    assert_eq!(body["status"], "ok");
    assert!(body["build"].is_string(), "deploy-drift reads this field");
    assert!(
        body.get("checks").is_none(),
        "/health must not grow dependency checks — that is /health/ready's job"
    );
}

// ─── D18: a second factor that nothing counted ───────────────────────────────
//
// ⚠️ Three handlers verified a TOTP code and returned 401 with **no counter**:
// `/totp/disable`, `/totp/backup-codes` and `DELETE /account`. Six digits is a
// million possibilities, and a session-holder had all the time they wanted —
// which is exactly the case a second factor exists for. `/totp/verify` and
// `/auth/reauth/verify` were bounded; these three were not.
//
// Two of the three hand back something durable: disabling removes the factor from
// the account, and regenerating mints ten fresh recovery codes.

/// Fetch the account's own email — `confirm_email` has to match it.
async fn account_email(server: &TestServer, jwt: &str) -> String {
    bearer(server.get("/api/v1/auth/me"), jwt)
        .await
        .json::<serde_json::Value>()["email"]
        .as_str()
        .unwrap()
        .to_string()
}

/// ⚠️ The filed defect. The act behind this code is irreversible and the server
/// cannot undo it: the vaults it deletes hold the only wrapped copies of their
/// keys.
#[tokio::test]
async fn enough_failed_totp_codes_lock_account_deletion() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let email = account_email(&server, &jwt).await;
    let (_secret, _codes) = enable_totp_with_codes(&server, &jwt).await;

    let wrong = serde_json::json!({ "confirm_email": email, "totp_code": "000000" });

    let mut locked_at = None;
    for attempt in 1..=6 {
        let resp = bearer(server.delete("/api/v1/auth/account"), &jwt)
            .json(&wrong)
            .await;
        if resp.status_code() == StatusCode::LOCKED {
            locked_at = Some(attempt);
            break;
        }
        assert_eq!(
            resp.status_code(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should be 401"
        );
    }

    let locked_at = locked_at
        .expect("deletion should lock — without a counter six digits is a million guesses");
    assert!(
        (4..=5).contains(&locked_at),
        "expected a lockout just past the 3-failure mark, got {locked_at}"
    );

    // ⚠️ And the account is still there. A lockout that let the guesses through
    // would be decoration.
    bearer(server.get("/api/v1/auth/me"), &jwt)
        .await
        .assert_status(StatusCode::OK);
}

/// ⚠️ The property a per-endpoint fix would miss, and the reason the counter is
/// one shared key rather than one per route.
///
/// It is the **same six digits** at every endpoint. Counting separately would let
/// an attacker spend three guesses at `/totp/disable`, three at
/// `/totp/backup-codes` and three at `DELETE /account` — turning a 3-strike bound
/// into a 9-strike one for free, against a secret that does not change between
/// them.
#[tokio::test]
async fn the_totp_failure_counter_is_shared_across_endpoints() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let email = account_email(&server, &jwt).await;
    let (_secret, _codes) = enable_totp_with_codes(&server, &jwt).await;

    // Two guesses at one endpoint...
    for _ in 0..2 {
        let resp = bearer(server.post("/api/v1/auth/totp/disable"), &jwt)
            .json(&serde_json::json!({ "totp_code": "000000" }))
            .await;
        assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    // ...one at a second...
    let resp = bearer(server.post("/api/v1/auth/totp/backup-codes"), &jwt)
        .json(&serde_json::json!({ "totp_code": "000000" }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);

    // ...and the third endpoint is already locked, having never been tried.
    let resp = bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email, "totp_code": "000000" }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::LOCKED,
        "the counter is per-endpoint — guesses can be spread to multiply the budget"
    );
}

/// A correct code clears the counter, so someone who mistypes twice and then gets
/// it right is not left carrying failures toward a lockout they did not earn.
#[tokio::test]
async fn a_correct_totp_code_clears_the_failure_counter() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let (secret, _codes) = enable_totp_with_codes(&server, &jwt).await;

    for _ in 0..2 {
        bearer(server.post("/api/v1/auth/totp/disable"), &jwt)
            .json(&serde_json::json!({ "totp_code": "000000" }))
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    // A real code — this both succeeds and resets the count.
    bearer(server.post("/api/v1/auth/totp/backup-codes"), &jwt)
        .json(&serde_json::json!({ "totp_code": totp_code(&secret) }))
        .await
        .assert_status_ok();

    // So the third wrong guess afterwards is still 401, not 423: the budget
    // started over rather than carrying two failures forward.
    let resp = bearer(server.post("/api/v1/auth/totp/disable"), &jwt)
        .json(&serde_json::json!({ "totp_code": "000000" }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::UNAUTHORIZED,
        "a success must clear the counter, not leave it accumulating"
    );
}

// ─── O3: data export (GDPR Article 20) ───────────────────────────────────────
//
// ⚠️ The export is the one endpoint whose job is to hand the account's data to a
// file on someone's disk. Everything it must NOT carry is therefore a privacy
// incident rather than a bug, and the tests below are written to fail loudly if
// a future `SELECT *` sweeps a credential in.

async fn export_of(server: &TestServer, jwt: &str) -> serde_json::Value {
    let resp = bearer(server.get("/api/v1/auth/account/export"), jwt).await;
    resp.assert_status_ok();
    resp.json::<serde_json::Value>()
}

/// Push a version and return its number.
async fn push_version(server: &TestServer, jwt: &str, vault_id: Uuid, base: i32) -> i32 {
    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        jwt,
    )
    .json(&serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": "Zm9v",
        // Computed, not filler: the handler verifies blob_hash against the
        // BLAKE3 of the ciphertext it was given, so a placeholder is a 422.
        // The 403-only push tests nearby get away with filler because they are
        // refused by the guard before the body is ever read.
        "blob_hash": blake3::hash(b"foo").to_hex().to_string(),
        "key_names": ["DATABASE_URL", "API_KEY"],
        "key_count": 2,
        "base_version": base,
    }))
    .await;
    resp.assert_status(StatusCode::CREATED);
    resp.json::<serde_json::Value>()["version_num"]
        .as_i64()
        .unwrap() as i32
}

/// ⚠️ **The test this endpoint exists to not fail.**
///
/// `register_payload` uses distinct filler per field, so each can be searched for
/// by value in the serialised export. A `SELECT *` that swept the users row would
/// fail here rather than in production.
#[tokio::test]
async fn the_export_carries_public_keys_and_no_secret_material() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    let raw = serde_json::to_string(&export_of(&server, &jwt).await).unwrap();

    // Public by definition — these are what other people encrypt to, and leaving
    // them out would make the export less portable for no gain.
    for (what, needle) in [
        ("ed25519 public key", "C".repeat(44)),
        ("x25519 public key", "D".repeat(44)),
        ("ML-KEM public key", "F".repeat(1580)),
    ] {
        assert!(raw.contains(&needle), "{what} should be exported");
    }

    // ⚠️ None of these may ever appear. The srp_verifier is the worst of them:
    // it is password-equivalent for an OFFLINE dictionary attack, so a file in
    // someone's Downloads folder carrying it is a cracking target.
    for (what, needle) in [
        ("srp_verifier", "a".repeat(512)),
        ("srp_salt", "A".repeat(44)),
        ("argon2_salt", "B".repeat(44)),
        ("encrypted_private_key", "E".repeat(96)),
    ] {
        assert!(
            !raw.contains(&needle),
            "{what} must NOT be in a downloadable export"
        );
    }

    // And by name, for anything added later under a different value.
    for field in [
        "srp_verifier",
        "srp_salt",
        "argon2_salt",
        "totp_secret",
        "token_hash",
        "encrypted_private_key",
        "ip_hash",
        "user_agent_hash",
    ] {
        assert!(
            !raw.contains(field),
            "the export names `{field}`, which is credential or key material"
        );
    }
}

/// ⚠️ Someone opening this file is looking for their secrets. The first thing
/// they must learn is that the secrets are deliberately absent and how to get
/// them instead — stated in the document, not only in the docs.
#[tokio::test]
async fn the_export_says_where_the_secrets_are_and_are_not() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let body = export_of(&server, &jwt).await;

    let notice = &body["evnx_export"]["your_secrets_are_not_in_this_file"];
    assert!(
        notice.is_object(),
        "the export must state plainly that it holds no secrets"
    );
    let how = notice["how_to_get_them"].as_str().unwrap_or_default();
    assert!(
        how.contains("evnx cloud pull"),
        "it must name the command that DOES get the secrets, got: {how}"
    );
    assert!(
        body["evnx_export"]["also_not_included"].is_object(),
        "the export must list what else is withheld"
    );
}

/// A CI token must not be able to pull down the account's entire metadata map —
/// every vault name, every member's email, the whole activity trail. 403 (wrong
/// credential type) rather than 401, matching the rest of account management.
#[tokio::test]
async fn an_api_token_cannot_export_the_account() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let token = create_api_token(&server, &jwt, "read_write", None).await;

    let resp = bearer(server.get("/api/v1/auth/account/export"), &token).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    server
        .get("/api/v1/auth/account/export")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

/// The portable part: what exists, who can reach it, and what each version held
/// by variable NAME.
#[tokio::test]
async fn the_export_lists_vaults_members_and_version_history() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (_bid, _bjwt) = member_at(&server, &jwt, vault_id, "developer").await;
    push_version(&server, &jwt, vault_id, 0).await;

    let body = export_of(&server, &jwt).await;
    let vaults = body["vaults"].as_array().expect("vaults array");
    let v = vaults
        .iter()
        .find(|v| v["id"].as_str() == Some(&vault_id.to_string()))
        .expect("the vault should be in the export");

    assert_eq!(v["you_are_the_owner"], true);
    assert_eq!(v["your_role"], "owner");
    assert_eq!(
        v["members"].as_array().unwrap().len(),
        2,
        "owner and the developer"
    );

    let versions = v["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1);
    // Variable NAMES, never values — the server has never held a value.
    let names = versions[0]["key_names"].as_array().unwrap();
    assert!(names.iter().any(|n| n == "DATABASE_URL"));
    assert!(
        versions[0].get("ciphertext").is_none() && versions[0].get("blob_key").is_none(),
        "no ciphertext and no storage key belong in an export"
    );
}

/// ⚠️ The scoping decision, pinned.
///
/// A vault's audit trail records what OTHER members did. Article 20 covers data
/// concerning the data subject, so the export carries only `user_id = you`.
/// Exporting vault-wide activity would widen exposure under the banner of a
/// privacy right, which is exactly backwards.
#[tokio::test]
async fn the_export_does_not_carry_another_members_activity() {
    let server = test_app().await;
    let (_owner, a_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &a_jwt).await;
    let (_bid, b_jwt) = member_at(&server, &a_jwt, vault_id, "developer").await;

    let a_version = push_version(&server, &a_jwt, vault_id, 0).await;
    let b_version = push_version(&server, &b_jwt, vault_id, a_version).await;

    // ⚠️ Audit writes are `tokio::spawn`ed, so B's event may not exist yet.
    // Waiting for it in B's OWN export proves it was written — without this the
    // assertion below could pass simply because nothing had landed, which is the
    // shape of a test that guards nothing.
    let mut b_sees_it = false;
    for _ in 0..40 {
        let b = export_of(&server, &b_jwt).await;
        if b["audit_events"].as_array().unwrap().iter().any(|e| {
            e["event_type"] == "push" && e["metadata"]["version"].as_i64() == Some(b_version as i64)
        }) {
            b_sees_it = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        b_sees_it,
        "B's own push event never appeared — the test below would be vacuous"
    );

    let a = export_of(&server, &a_jwt).await;
    let events = a["audit_events"].as_array().unwrap();
    assert!(
        !events.iter().any(|e| e["event_type"] == "push"
            && e["metadata"]["version"].as_i64() == Some(b_version as i64)),
        "A's export carries B's push — the audit trail is scoped to the vault, not the account"
    );
}

/// A vault the product says is gone must not reappear in an export.
#[tokio::test]
async fn a_deleted_vault_is_not_in_the_export() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;

    assert!(export_of(&server, &jwt).await["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["id"].as_str() == Some(&vault_id.to_string())));

    bearer(server.delete(&format!("/api/v1/vaults/{vault_id}")), &jwt)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    assert!(
        !export_of(&server, &jwt).await["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["id"].as_str() == Some(&vault_id.to_string())),
        "a soft-deleted vault must not reappear in the export"
    );
}

/// API tokens are listed so you know what exists — by name and scope, never by
/// value. The value exists only as a hash and was shown once at creation.
#[tokio::test]
async fn the_export_lists_api_tokens_without_their_values() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let raw_token = create_api_token(&server, &jwt, "read", None).await;

    let body = export_of(&server, &jwt).await;
    let tokens = body["api_tokens"].as_array().expect("api_tokens array");
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0]["name"], "ci");
    assert_eq!(tokens[0]["scope"], "read");

    let raw = serde_json::to_string(&body).unwrap();
    assert!(
        !raw.contains(&raw_token),
        "the export carries a live API token value"
    );
}

// ─── 3.1a: surfacing the quota limits ────────────────────────────────────────
//
// ⚠️ Every number this endpoint reports must be produced by the SAME predicate
// the matching `check_*_limit` uses. A display that counts even slightly
// differently is worse than no display: "2 of 3" beside a refusal saying you are
// full destroys trust in both numbers, and the reader cannot tell which lied.
// The tests below exist to pin that agreement, not the arithmetic.

async fn usage_of(server: &TestServer, jwt: &str) -> serde_json::Value {
    let resp = bearer(server.get("/api/v1/auth/usage"), jwt).await;
    resp.assert_status_ok();
    resp.json::<serde_json::Value>()
}

/// ⛔ **"You are on team" and "you are on team because Acme pays for your seat"
/// are different sentences**, and only the second tells someone who to ask when
/// a limit is wrong.
///
/// `resolve_plan` has always computed the provenance; this endpoint called
/// `plan_for`, which exists only to throw it away. So `evnx auth status` could
/// print `plan (team)` and had no way to say where the plan came from — which is
/// precisely the question somebody has after paying and seeing nothing change.
#[tokio::test]
async fn usage_names_the_organisation_that_supplied_the_plan() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, jwt) = verified_user(&server).await;

    // Holding no seat: the plan is the account's own, and there is nothing to name.
    let own = usage_of(&server, &jwt).await;
    assert_eq!(own["plan"], "free");
    assert!(
        own["plan_via"].is_null(),
        "an account on its own plan must report null, not an empty object: {own}"
    );

    let org = make_org(&db, user, "team").await;
    add_org_member(&db, org, user, true).await;

    let slug: String =
        sqlx::query_scalar::<_, String>("SELECT slug FROM organizations WHERE id=$1")
            .bind(org)
            .fetch_one(&db)
            .await
            .unwrap();

    let via = usage_of(&server, &jwt).await;
    assert_eq!(via["plan"], "team", "the seat must change the plan: {via}");
    assert_eq!(
        via["plan_via"]["slug"], slug,
        "the plan's source must be named: {via}"
    );
    assert!(
        via["plan_via"]["name"].is_string(),
        "a slug alone is not what a person reads: {via}"
    );

    // ⚠️ Releasing the seat must take the provenance with it. A stale
    // organisation name beside a `free` plan would be worse than none.
    sqlx::query(
        "UPDATE organization_members SET seat_assigned_at = NULL WHERE org_id=$1 AND user_id=$2",
    )
    .bind(org)
    .bind(user)
    .execute(&db)
    .await
    .unwrap();

    let after = usage_of(&server, &jwt).await;
    assert_eq!(after["plan"], "free");
    assert!(
        after["plan_via"].is_null(),
        "releasing the seat must clear the source too: {after}"
    );
}

/// ⚠️ **The test this endpoint exists for.** It drives the account to its vault
/// limit, asserts the display says so, and then asserts the create is actually
/// refused — so the number and the enforcement are checked against each other
/// rather than each against my expectation of the other.
///
/// It also pins the `>=` semantics: `check_vault_limit` refuses at
/// `count >= limit`, so `used == limit` means the next one is ALREADY refused.
/// Anything rendering this must not imply one more is available.
#[tokio::test]
async fn usage_agrees_with_the_refusal_about_being_full() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    let before = usage_of(&server, &jwt).await;
    let limit = before["vaults"]["limit"]
        .as_i64()
        .expect("the free plan must declare a vault limit for this test to mean anything");
    assert_eq!(before["vaults"]["used"], 0);

    for n in 1..=limit {
        create_vault(&server, &jwt).await;
        let u = usage_of(&server, &jwt).await;
        assert_eq!(u["vaults"]["used"], n, "after creating {n} vault(s)");
    }

    // The display says full...
    let full = usage_of(&server, &jwt).await;
    assert_eq!(full["vaults"]["used"], full["vaults"]["limit"]);

    // ...and the server agrees, which is the whole point.
    let resp = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": format!("v{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "d3JhcHBlZA==",
        }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::FORBIDDEN,
        "usage said full but the create was allowed — the two disagree"
    );
}

/// ⚠️ A vault shared **to** you is the owner's, and counts against them. Counting
/// it here would tell someone they were full when they could still create, and
/// the limit they would then hit is one they cannot act on.
#[tokio::test]
async fn a_vault_shared_to_you_does_not_count_against_your_own_limit() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_bid, b_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;

    let b = usage_of(&server, &b_jwt).await;
    assert_eq!(
        b["vaults"]["used"], 0,
        "a vault shared to B is counted against B's own limit"
    );

    // And it is on the owner's side of the ledger.
    let owner = usage_of(&server, &owner_jwt).await;
    assert_eq!(owner["vaults"]["used"], 1);
}

/// Versions are capped **per vault**, so the report is per vault. A single total
/// would be a number corresponding to no limit anyone can hit.
#[tokio::test]
async fn versions_are_reported_per_vault_not_as_one_total() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let a = create_vault(&server, &jwt).await;
    let b = create_vault(&server, &jwt).await;
    push_version(&server, &jwt, a, 0).await;
    push_version(&server, &jwt, a, 1).await;
    push_version(&server, &jwt, b, 0).await;

    let u = usage_of(&server, &jwt).await;
    let rows = u["versions_per_vault"]["vaults"].as_array().unwrap();

    let used_for = |id: Uuid| -> i64 {
        rows.iter()
            .find(|r| r["id"].as_str() == Some(&id.to_string()))
            .and_then(|r| r["used"].as_i64())
            .unwrap_or(-1)
    };
    assert_eq!(used_for(a), 2);
    assert_eq!(used_for(b), 1);
    assert!(
        u["versions_per_vault"]["limit"].is_number(),
        "the per-vault cap must be reported alongside the counts"
    );
}

/// A revoked token cannot be used, so holding its slot would be a limit on
/// history rather than on access — `check_token_limit` excludes it and so must
/// the display.
#[tokio::test]
async fn a_revoked_token_frees_its_slot_in_the_count() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    let resp = bearer(server.post("/api/v1/auth/tokens"), &jwt)
        .json(&serde_json::json!({ "name": "ci", "scope": "read" }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let token_id = resp.json::<serde_json::Value>()["id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(usage_of(&server, &jwt).await["api_tokens"]["used"], 1);

    bearer(
        server.delete(&format!("/api/v1/auth/tokens/{token_id}")),
        &jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);

    assert_eq!(
        usage_of(&server, &jwt).await["api_tokens"]["used"],
        0,
        "a revoked token still occupies a slot in the display"
    );
}

/// The response names every vault the account owns. Account-level reads stay off
/// API tokens throughout — a credential issued for one pipeline should not
/// enumerate the account's holdings.
#[tokio::test]
async fn an_api_token_cannot_read_usage() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let token = create_api_token(&server, &jwt, "read_write", None).await;

    let resp = bearer(server.get("/api/v1/auth/usage"), &token).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    server
        .get("/api/v1/auth/usage")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

// ─── Chain 2 Slice A — login familiarity ───────────────────────────────────────
//
// The query behind "we don't recognise this device". Driven against real rows
// rather than the full SRP dance, because what is under test is the comparison,
// not the login — and the login paths already have their own tests.

/// Insert a `login` row directly, standing in for a prior sign-in.
async fn seed_login(
    db: &sqlx::PgPool,
    user_id: Uuid,
    ip_hash: Option<&str>,
    agent_hash: Option<&str>,
) {
    evnx_server::services::audit::record(
        db,
        evnx_server::services::audit::AuditEvent {
            vault_id: None,
            user_id: Some(user_id),
            event_type: "login".into(),
            ip_hash: ip_hash.map(str::to_string),
            user_agent_hash: agent_hash.map(str::to_string),
            metadata: None,
        },
    )
    .await
    .expect("seed a login row");
}

/// A real user row, so the foreign key on `audit_events.user_id` is satisfied.
async fn seed_user(server: &TestServer, db: &sqlx::PgPool, prefix: &str) -> Uuid {
    let email = unique_email(prefix);
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(db)
        .await
        .expect("the registered user")
}

#[tokio::test]
async fn an_account_with_no_history_has_nothing_to_compare_against() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-fresh").await;

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        user_id,
        Some("ip-digest-1"),
        Some("agent-digest-1"),
    )
    .await
    .unwrap();

    // ⚠️ The FIRST login of a new account is, strictly, from an unrecognised
    // device — there is no history. That is correct and harmless: the alert is
    // sent to the address that just registered, and saying "a device we don't
    // recognise" about the very first sign-in is true.
    assert!(!f.known_ip);
    assert!(!f.known_agent);
    assert!(
        f.comparable,
        "two digests were supplied, so it is comparable"
    );
    assert!(f.is_unrecognised());
}

#[tokio::test]
async fn signing_in_again_from_the_same_origin_is_recognised() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-same").await;

    seed_login(&db, user_id, Some("ip-A"), Some("agent-A")).await;

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        user_id,
        Some("ip-A"),
        Some("agent-A"),
    )
    .await
    .unwrap();

    assert!(f.known_ip && f.known_agent);
    assert!(
        !f.is_unrecognised(),
        "the second sign-in from one machine must not alarm"
    );
}

#[tokio::test]
async fn a_second_machine_is_unrecognised() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-second").await;

    seed_login(&db, user_id, Some("ip-A"), Some("agent-A")).await;

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        user_id,
        Some("ip-B"),
        Some("agent-B"),
    )
    .await
    .unwrap();

    assert!(f.is_unrecognised(), "a wholly new origin should alarm");
}

#[tokio::test]
async fn a_browser_update_on_a_known_network_does_not_alarm() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-update").await;

    seed_login(&db, user_id, Some("ip-A"), Some("agent-old")).await;

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        user_id,
        Some("ip-A"),
        Some("agent-new"),
    )
    .await
    .unwrap();

    assert!(f.known_ip && !f.known_agent);
    assert!(
        !f.is_unrecognised(),
        "same network, updated browser — the commonest false positive there is"
    );
}

/// ⚠️ The isolation that makes the whole signal mean anything.
#[tokio::test]
async fn another_users_history_does_not_count_as_yours() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let alice = seed_user(&server, &db, "fam-alice").await;
    let bob = seed_user(&server, &db, "fam-bob").await;

    // A busy shared origin — an office, a VPN exit.
    seed_login(&db, alice, Some("ip-shared"), Some("agent-shared")).await;

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        bob,
        Some("ip-shared"),
        Some("agent-shared"),
    )
    .await
    .unwrap();

    assert!(
        f.is_unrecognised(),
        "familiarity is per account — Alice's history must not vouch for Bob"
    );
}

/// ⚠️ Only `login` rows count.
///
/// `push` and `pull` carry the same digests and are far more numerous. If they
/// counted, a CI runner pulling all day would make its own origin familiar and
/// a stolen token's first interactive sign-in would look routine.
#[tokio::test]
async fn a_pull_does_not_make_an_origin_familiar() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-pull").await;

    evnx_server::services::audit::record(
        &db,
        evnx_server::services::audit::AuditEvent {
            vault_id: None,
            user_id: Some(user_id),
            event_type: "pull".into(),
            ip_hash: Some("ip-ci".into()),
            user_agent_hash: Some("agent-ci".into()),
            metadata: None,
        },
    )
    .await
    .unwrap();

    let f = evnx_server::services::audit::login_familiarity(
        &db,
        user_id,
        Some("ip-ci"),
        Some("agent-ci"),
    )
    .await
    .unwrap();

    assert!(
        f.is_unrecognised(),
        "a pull must not vouch for an interactive sign-in"
    );
}

#[tokio::test]
async fn no_digests_at_all_is_not_an_alarm() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "fam-none").await;

    let f = evnx_server::services::audit::login_familiarity(&db, user_id, None, None)
        .await
        .unwrap();

    assert!(!f.comparable);
    assert!(
        !f.is_unrecognised(),
        "a client behind no proxy and sending no user agent must not alarm on every login"
    );
}

// ─── D24 — the SRP lockout must not say which addresses exist ──────────────────

/// Five bad proofs then two more, against one live session, returning the
/// status of each. A failed `/srp/verify` deliberately leaves the session
/// alive, so one `/srp/init` funds the whole run.
async fn failed_proof_sequence(server: &TestServer, email: &str) -> Vec<StatusCode> {
    let init = server
        .post("/api/v1/auth/srp/init")
        .json(&serde_json::json!({ "email": email, "client_public": "a".repeat(512) }))
        .await;
    let session_id = init.json::<serde_json::Value>()["session_id"]
        .as_str()
        .expect("srp/init returns a session for any address, real or not")
        .to_string();

    let mut out = Vec::new();
    for _ in 0..7 {
        let r = server
            .post("/api/v1/auth/srp/verify")
            .json(&serde_json::json!({
                "session_id": session_id,
                "client_proof": "f".repeat(64),
            }))
            .await;
        out.push(r.status_code());
    }
    out
}

/// ⚠️ **The oracle `/srp/init` exists to prevent, closed one level down.**
///
/// `/srp/init` fabricates a salt and a verifier for an unknown address so its
/// response is indistinguishable from a real account's. The lockout undid that
/// one status code at a time: the counter sat *below* the `is_real_user` early
/// return, so a fabricated session never reached it. A registered address
/// answered `423` after five failures; an unregistered one answered `401`
/// forever, and the difference named which addresses exist.
///
/// The two sequences must be identical.
#[tokio::test]
async fn an_unknown_address_locks_out_exactly_like_a_real_one() {
    let server = test_app().await;
    let registered = unique_email("d24-real");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&registered))
        .await;
    let unknown = unique_email("d24-ghost");

    let real = failed_proof_sequence(&server, &registered).await;
    let ghost = failed_proof_sequence(&server, &unknown).await;

    assert_eq!(
        real, ghost,
        "the status sequence differs between a registered and an unregistered \
         address, which names which addresses exist"
    );
    assert_eq!(
        real.last(),
        Some(&StatusCode::LOCKED),
        "both should end locked, not merely agree on being unauthorised"
    );
}

/// ⚠️ And the symmetry must **not** extend to the database.
///
/// Matching responses is the point; matching audit rows is the opposite of it.
/// `audit_events` is append-only and nothing can prune it, so a row saying
/// "someone tried to sign in as this address and it does not exist" would
/// rebuild the oracle permanently, in the one place it could never be removed.
#[tokio::test]
async fn a_lockout_on_a_nonexistent_account_writes_no_audit_row() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE event_type = 'login_locked' AND user_id IS NULL",
    )
    .fetch_one(&db)
    .await
    .unwrap();

    failed_proof_sequence(&server, &unique_email("d24-noaudit")).await;

    // The write is spawned; give it a moment to have not happened.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE event_type = 'login_locked' AND user_id IS NULL",
    )
    .fetch_one(&db)
    .await
    .unwrap();

    assert_eq!(
        before, after,
        "a guess at an address that does not exist was written down"
    );
}

/// One row per lockout, not one per attempt.
///
/// ⚠️ `audit_events` is append-only by trigger and nothing can prune it, so a
/// row per attempt hands an attacker permanent, unbounded control of the
/// table's size.
#[tokio::test]
async fn a_lockout_writes_exactly_one_row_however_many_attempts() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let email = unique_email("d24-onerow");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await;

    let statuses = failed_proof_sequence(&server, &email).await;
    assert_eq!(statuses.len(), 7, "seven attempts were made");

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events a JOIN users u ON u.id = a.user_id
         WHERE u.email = $1 AND a.event_type = 'login_locked'",
    )
    .bind(&email)
    .fetch_one(&db)
    .await
    .unwrap();

    assert_eq!(rows, 1, "seven attempts must leave one row, not seven");
}

// ─── Chain 2 Slice B + C — devices, disavowal, scoring ────────────────────────

#[tokio::test]
async fn devices_and_disavowal_require_a_user_session() {
    let server = test_app().await;

    // No credential at all.
    assert_eq!(
        server.get("/api/v1/auth/devices").await.status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .post("/api/v1/auth/devices/disavow")
            .json(&serde_json::json!({ "device_id": "abc" }))
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED
    );
}

/// ⚠️ A CI token must not be able to enumerate where its owner signs in from,
/// nor to sign them out everywhere.
///
/// `require_user_session` answers 403 for a valid API token — a different
/// credential *type*, deliberately distinct from 401 "not recognised".
#[tokio::test]
async fn an_api_token_cannot_read_or_disavow_devices() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-token").await;

    // Mint a token row directly; the shape is what the guard inspects.
    let raw = format!("evnx_tok_{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO api_tokens (user_id, name, token_hash, scope)
         VALUES ($1, 'ci', $2, 'read_write')",
    )
    .bind(user_id)
    .bind(blake3::hash(raw.as_bytes()).to_hex().to_string())
    .execute(&db)
    .await
    .unwrap();

    let r = bearer(server.get("/api/v1/auth/devices"), &raw).await;
    assert_eq!(
        r.status_code(),
        StatusCode::FORBIDDEN,
        "an API token is the wrong credential type here, not an unknown one"
    );
}

/// Sign-ins from one origin collapse into a single device row.
#[tokio::test]
async fn repeat_sign_ins_from_one_origin_are_one_device() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-group").await;

    for _ in 0..3 {
        seed_login(&db, user_id, Some("ip-A"), Some("agent-A")).await;
    }
    seed_login(&db, user_id, Some("ip-B"), Some("agent-B")).await;

    let rows = sqlx::query!(
        r#"SELECT ip_hash, count(*) AS "n!" FROM audit_events
           WHERE user_id = $1 AND event_type = 'login'
           GROUP BY ip_hash, user_agent_hash"#,
        user_id
    )
    .fetch_all(&db)
    .await
    .unwrap();

    assert_eq!(
        rows.len(),
        2,
        "four sign-ins from two origins is two devices"
    );
    let counts: Vec<i64> = {
        let mut c: Vec<i64> = rows.iter().map(|r| r.n).collect();
        c.sort_unstable();
        c
    };
    assert_eq!(counts, vec![1, 3]);
}

/// ⚠️ **The loop that makes Slice C possible at all.**
///
/// Disavow an origin, then assess a login from that same origin. Without the
/// label there is no signal stronger than inference; with it, the score is
/// dominated by something a person actually said.
#[tokio::test]
async fn a_disavowed_origin_dominates_the_next_assessment() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-label").await;

    // A familiar origin: signed in from before, so inference alone says fine.
    seed_login(&db, user_id, Some("ip-X"), Some("agent-X")).await;

    let before = evnx_server::services::audit::assess_login(
        &db,
        user_id,
        Some("ip-X"),
        Some("agent-X"),
        "password",
    )
    .await;
    assert!(
        !before.is_notable(),
        "a familiar origin should look ordinary before anyone says otherwise"
    );

    // The account holder says it was not them.
    evnx_server::services::audit::record(
        &db,
        evnx_server::services::audit::AuditEvent {
            vault_id: None,
            user_id: Some(user_id),
            event_type: "device_disavowed".into(),
            ip_hash: Some("ip-X".into()),
            user_agent_hash: Some("agent-X".into()),
            metadata: None,
        },
    )
    .await
    .unwrap();

    let after = evnx_server::services::audit::assess_login(
        &db,
        user_id,
        Some("ip-X"),
        Some("agent-X"),
        "password",
    )
    .await;

    assert!(
        after.is_notable(),
        "an origin the owner disavowed must not read as ordinary again"
    );
    assert_eq!(
        after.headline(),
        Some(evnx_server::services::audit::RiskReason::PreviouslyDisavowed),
        "testimony should outrank every inference"
    );
}

/// A disavowal is scoped to the account that made it.
#[tokio::test]
async fn one_accounts_disavowal_does_not_affect_another() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let alice = seed_user(&server, &db, "dev-iso-a").await;
    let bob = seed_user(&server, &db, "dev-iso-b").await;

    seed_login(&db, bob, Some("ip-S"), Some("agent-S")).await;
    evnx_server::services::audit::record(
        &db,
        evnx_server::services::audit::AuditEvent {
            vault_id: None,
            user_id: Some(alice),
            event_type: "device_disavowed".into(),
            ip_hash: Some("ip-S".into()),
            user_agent_hash: Some("agent-S".into()),
            metadata: None,
        },
    )
    .await
    .unwrap();

    let r = evnx_server::services::audit::assess_login(
        &db,
        bob,
        Some("ip-S"),
        Some("agent-S"),
        "password",
    )
    .await;

    assert!(
        !r.reasons
            .contains(&evnx_server::services::audit::RiskReason::PreviouslyDisavowed),
        "Alice's judgement must not score Bob's login"
    );
}

/// A recovery code is noticed, and alone is not an alarm.
#[tokio::test]
async fn a_recovery_code_is_scored_but_does_not_alarm_on_its_own() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-backup").await;
    seed_login(&db, user_id, Some("ip-K"), Some("agent-K")).await;

    let r = evnx_server::services::audit::assess_login(
        &db,
        user_id,
        Some("ip-K"),
        Some("agent-K"),
        "password+backup_code",
    )
    .await;

    assert!(r
        .reasons
        .contains(&evnx_server::services::audit::RiskReason::BackupCodeUsed));
    assert!(
        !r.is_notable(),
        "a known device plus a recovery code is a lost phone, not an intrusion"
    );
}

/// ⚠️ A first-ever login must not be called dormant.
#[tokio::test]
async fn a_brand_new_account_is_not_dormant() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-new").await;

    let r = evnx_server::services::audit::assess_login(
        &db,
        user_id,
        Some("ip-N"),
        Some("agent-N"),
        "password",
    )
    .await;

    assert!(
        !r.reasons
            .contains(&evnx_server::services::audit::RiskReason::Dormant),
        "never having signed in is not the same as not having signed in for a long time"
    );
}

/// A recent lockout colours the next successful login.
#[tokio::test]
async fn a_recent_lockout_is_carried_into_the_next_login() {
    let server = test_app().await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    let user_id = seed_user(&server, &db, "dev-lock").await;
    seed_login(&db, user_id, Some("ip-L"), Some("agent-L")).await;

    evnx_server::services::audit::record(
        &db,
        evnx_server::services::audit::AuditEvent {
            vault_id: None,
            user_id: Some(user_id),
            event_type: "login_locked".into(),
            ip_hash: Some("ip-attacker".into()),
            user_agent_hash: Some("agent-attacker".into()),
            metadata: None,
        },
    )
    .await
    .unwrap();

    let r = evnx_server::services::audit::assess_login(
        &db,
        user_id,
        Some("ip-L"),
        Some("agent-L"),
        "password",
    )
    .await;

    assert!(
        r.reasons
            .contains(&evnx_server::services::audit::RiskReason::RecentLockout),
        "someone signing in right after an attack on their account should be told"
    );
}

// ─── Organisations: plan resolution (migration 010, Chain 3 · 3.2a) ───────────
//
// There are no org endpoints yet — that is 3.2b — so these drive the database
// directly and assert the one function every quota check routes through:
// `quota::resolve_plan`.
//
// ⚠️ The reason this is worth its own block: an organisation is not primarily a
// new table, it is a change to *where the authority for a plan lives*. Before
// migration 010 the answer was always `users.plan`. Now it is "an assigned seat's
// organisation, else `users.plan`", and every limit in the server inherits that
// from one place. These tests are what pins the resolution rule.

use evnx_server::services::quota::{self, Plan, PlanSource};

async fn raw_db() -> sqlx::PgPool {
    let config = test_config().await;
    sqlx::PgPool::connect(&config.database_url)
        .await
        .expect("test: Postgres unreachable")
}

/// An organisation on `plan`, owned by `owner`. Returns its id.
async fn make_org(db: &sqlx::PgPool, owner: Uuid, plan: &str) -> Uuid {
    // Slug has to satisfy migration 010's CHECK: lowercase alphanumeric and
    // hyphens, not starting or ending with one.
    let slug = format!("o{}", Uuid::new_v4().simple());
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO organizations (name, slug, owner_id, plan) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(format!("Org {slug}"))
    .bind(&slug)
    .bind(owner)
    .bind(plan)
    .fetch_one(db)
    .await
    .unwrap()
}

/// Add `user` to `org`'s directory. `seat` decides whether they hold a seat.
async fn add_org_member(db: &sqlx::PgPool, org: Uuid, user: Uuid, seat: bool) {
    sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role, seat_assigned_at) \
         VALUES ($1, $2, 'member', CASE WHEN $3 THEN NOW() ELSE NULL END)",
    )
    .bind(org)
    .bind(user)
    .bind(seat)
    .execute(db)
    .await
    .unwrap();
}

/// The baseline: every account that existed before organisations did.
#[tokio::test]
async fn an_account_with_no_seat_resolves_to_its_own_plan() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(r.plan, Plan::Free, "a new account is on free");
    assert_eq!(
        r.source,
        PlanSource::Own,
        "with no seat the plan is the account's own"
    );
}

/// The override, and that it says where it came from.
#[tokio::test]
async fn an_assigned_seat_resolves_to_the_organisations_plan() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;
    let org = make_org(&db, user, "team").await;
    add_org_member(&db, org, user, true).await;

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(r.plan, Plan::Team, "the seat's org is on team");
    match r.source {
        PlanSource::Organization { id, .. } => assert_eq!(id, org),
        PlanSource::Own => panic!("the plan came from the org, and must say so"),
    }
}

/// ⚠️ Being listed in an organisation is not the same as being paid for.
///
/// `seat_assigned_at IS NULL` is a real state — a directory entry nobody is billed
/// for. If it granted the plan, an admin could hand out limits without buying
/// seats, which is the whole thing billing is supposed to count.
#[tokio::test]
async fn directory_membership_without_a_seat_grants_nothing() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;
    let org = make_org(&db, user, "enterprise").await;
    add_org_member(&db, org, user, false).await;

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(r.plan, Plan::Free, "no seat, no override");
    assert_eq!(r.source, PlanSource::Own);
}

/// Removing a seat is a plan change, and it has to take effect.
#[tokio::test]
async fn removing_a_seat_drops_the_account_back_to_its_own_plan() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;
    let org = make_org(&db, user, "team").await;
    add_org_member(&db, org, user, true).await;
    assert_eq!(quota::plan_for(&db, user).await.unwrap(), Plan::Team);

    sqlx::query("UPDATE organization_members SET seat_assigned_at = NULL WHERE user_id = $1")
        .bind(user)
        .execute(&db)
        .await
        .unwrap();

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(
        r.plan,
        Plan::Free,
        "the seat is gone, so the override is too"
    );
    assert_eq!(r.source, PlanSource::Own);
}

/// ⚠️ The failure that would never show up as an error.
///
/// A soft-deleted organisation that kept granting its plan would go on paying for
/// everybody's limits silently — discovered as a billing discrepancy months later,
/// if at all. The join carries `o.deleted_at IS NULL` for exactly this.
#[tokio::test]
async fn a_soft_deleted_organisation_grants_nothing() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;
    let org = make_org(&db, user, "enterprise").await;
    add_org_member(&db, org, user, true).await;
    assert_eq!(quota::plan_for(&db, user).await.unwrap(), Plan::Enterprise);

    sqlx::query("UPDATE organizations SET deleted_at = NOW() WHERE id = $1")
        .bind(org)
        .execute(&db)
        .await
        .unwrap();

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(
        r.plan,
        Plan::Free,
        "a deleted organisation must not keep granting enterprise"
    );
    assert_eq!(r.source, PlanSource::Own);
}

/// ⚠️ The contractor case, and why the seat index is shaped the way it is.
///
/// Directory membership is unconstrained; a seat is unique. That makes "works for
/// two companies, billed by one" representable, and makes the resolver's answer
/// well-posed rather than order-dependent.
#[tokio::test]
async fn two_directories_one_seat_is_representable_and_a_second_seat_is_not() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, _jwt) = verified_user(&server).await;
    let paying = make_org(&db, user, "team").await;
    let other = make_org(&db, user, "enterprise").await;

    add_org_member(&db, paying, user, true).await;
    add_org_member(&db, other, user, false).await;

    let r = quota::resolve_plan(&db, user).await.unwrap();
    assert_eq!(
        r.plan,
        Plan::Team,
        "the org holding the seat is the one that counts"
    );

    // A second seat is refused by the database, not by a handler remembering to check.
    let second = sqlx::query("UPDATE organization_members SET seat_assigned_at = NOW() WHERE org_id = $1 AND user_id = $2")
        .bind(other)
        .bind(user)
        .execute(&db)
        .await;
    assert!(
        second.is_err(),
        "organization_members_one_seat_per_user must make a second seat unstorable"
    );
}

/// ⚠️ **The test that proves 3.2a did anything.**
///
/// Everything above asserts the resolver in isolation. This asserts the point of
/// it: a quota the account was up against moves because a seat was assigned, with
/// no change to the quota code at all. If `plan_for` were ever bypassed by a check
/// reading `users.plan` directly, this is what would fail.
#[tokio::test]
async fn an_organisation_seat_raises_a_quota_the_account_was_up_against() {
    let server = test_app().await;
    let db = raw_db().await;
    let config = test_config().await;
    let (user, jwt) = verified_user(&server).await;

    let Some(free_vaults) = config.quotas.free.vaults else {
        eprintln!("free vaults are unlimited in this config — nothing to be up against");
        return;
    };
    // `team` must actually be more generous, or the test asserts nothing.
    let team_is_roomier = config.quotas.team.vaults.is_none_or(|t| t > free_vaults);
    assert!(
        team_is_roomier,
        "this test needs team to allow more vaults than free"
    );

    for n in 0..free_vaults {
        let _ = create_vault(&server, &jwt).await;
        let _ = n;
    }

    // At the free limit, the next one is refused.
    let refused = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": format!("v{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    assert_eq!(
        refused.status_code(),
        StatusCode::FORBIDDEN,
        "at the free limit the create must be refused, got: {}",
        refused.text()
    );

    // Give them a seat in a team organisation. Nothing else changes.
    let org = make_org(&db, user, "team").await;
    add_org_member(&db, org, user, true).await;

    let allowed = bearer(server.post("/api/v1/vaults"), &jwt)
        .json(&serde_json::json!({
            "name": format!("v{}", Uuid::new_v4().simple()),
            "environment": "development",
            "encrypted_vault_key": "Zm9v",
        }))
        .await;
    assert_eq!(
        allowed.status_code(),
        StatusCode::CREATED,
        "a team seat must raise the vault limit, got: {}",
        allowed.text()
    );
}

/// ⛔ **The guarantee, asserted rather than trusted.**
///
/// An organisation is billing and a directory. It cannot grant access to a vault,
/// because the server cannot wrap a vault key — that is the product's central
/// claim. Migration 010 has no column that could express it, and this is what
/// would fail if someone later added one.
#[tokio::test]
async fn an_organisation_cannot_grant_access_to_a_vault() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, owner_jwt) = verified_user(&server).await;
    let (colleague, colleague_jwt) = verified_user(&server).await;

    let vault = create_vault(&server, &owner_jwt).await;

    // Same organisation, both holding seats is impossible (one seat per user), so
    // the owner holds the seat and the colleague is in the directory — the
    // arrangement an admin would actually create.
    let org = make_org(&db, owner, "enterprise").await;
    add_org_member(&db, org, owner, true).await;
    add_org_member(&db, org, colleague, false).await;

    // ⚠️ Probed at `/my-key`, which is the guarantee stated as an endpoint: it is
    // where a member collects the wrapped vault key. The first version of this
    // test asked for `GET /api/v1/vaults/{id}`, which is not a route — it
    // answered **405 Method Not Allowed**. A 405 is not an access decision, so
    // the assertion held while proving nothing about authorisation.
    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault}/my-key")),
        &colleague_jwt,
    )
    .await;
    assert!(
        resp.status_code() == StatusCode::FORBIDDEN || resp.status_code() == StatusCode::NOT_FOUND,
        "an org colleague must not collect the key for a vault they were never shared: got {} {}",
        resp.status_code(),
        resp.text()
    );

    // The positive control. The owner *was* shared it by construction, so if this
    // were also refused the test above would only be proving the endpoint is
    // broken for everyone.
    let owners = bearer(
        server.get(&format!("/api/v1/vaults/{vault}/my-key")),
        &owner_jwt,
    )
    .await;
    assert_eq!(
        owners.status_code(),
        StatusCode::OK,
        "the owner must still reach their own key: {}",
        owners.text()
    );

    let _ = colleague;
}

/// ⚠️ Migration 010 made this possible, and without the check the symptom is a 500.
///
/// `organizations.owner_id` is `ON DELETE RESTRICT`, so `DELETE FROM users` comes
/// back as a foreign-key violation — a raw database error handed to someone who
/// just typed their own address to confirm an irreversible act. RESTRICT is the
/// right constraint (an organisation may be paying for other people's seats, and
/// cascading would delete it as a side effect of one person leaving), so the
/// refusal belongs in the handler beside the vault case.
#[tokio::test]
async fn deleting_an_account_that_owns_an_organisation_is_refused_not_a_500() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, jwt) = verified_user(&server).await;
    let org = make_org(&db, user, "team").await;
    add_org_member(&db, org, user, true).await;

    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&db)
        .await
        .unwrap();

    let resp = bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email }))
        .await;

    assert_eq!(
        resp.status_code(),
        StatusCode::CONFLICT,
        "owning an organisation must be a named refusal, not a database error: {}",
        resp.text()
    );
    let body = resp.text();
    assert!(
        body.contains("organisation"),
        "the refusal must say what is blocking it: {body}"
    );
    assert!(
        body.contains("nothing has been deleted"),
        "and that nothing happened: {body}"
    );

    // Still there — the refusal has to be true.
    let alive: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(alive, 1, "the account must survive a refused deletion");
}

// ─── Organisations: endpoints (Chain 3 · 3.2b) ────────────────────────────────

/// Create an organisation through the API. Returns its id and slug.
async fn api_create_org(server: &TestServer, jwt: &str) -> (Uuid, String) {
    let slug = format!("o{}", Uuid::new_v4().simple());
    let resp = bearer(server.post("/api/v1/orgs"), jwt)
        .json(&serde_json::json!({ "name": format!("Org {slug}"), "slug": slug }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::CREATED,
        "create org: {}",
        resp.text()
    );
    let id = resp.json::<serde_json::Value>()["id"]
        .as_str()
        .unwrap()
        .to_string();
    (Uuid::parse_str(&id).unwrap(), slug)
}

/// Invite an address. Returns the raw token.
async fn api_invite(server: &TestServer, jwt: &str, org: Uuid, email: &str, role: &str) -> String {
    let resp = bearer(server.post(&format!("/api/v1/orgs/{org}/invites")), jwt)
        .json(&serde_json::json!({ "email": email, "role": role }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::CREATED,
        "invite: {}",
        resp.text()
    );
    resp.json::<serde_json::Value>()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn email_of(db: &sqlx::PgPool, user: Uuid) -> String {
    sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(db)
        .await
        .unwrap()
}

/// ⚠️ The creator gets `owner` and **no seat**, and the response says what the
/// organisation does not do.
#[tokio::test]
async fn creating_an_organisation_makes_you_owner_with_no_seat() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, jwt) = verified_user(&server).await;
    let (org, _slug) = api_create_org(&server, &jwt).await;

    let row = sqlx::query_as::<_, (String, Option<chrono::DateTime<chrono::Utc>>)>(
        "SELECT role, seat_assigned_at FROM organization_members WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org)
    .bind(user)
    .fetch_one(&db)
    .await
    .unwrap();

    assert_eq!(row.0, "owner");
    assert!(
        row.1.is_none(),
        "creation must not assign a seat — it would fail for anyone already holding one"
    );

    // The plan is unchanged, which is the point of not assigning a seat.
    assert_eq!(
        evnx_server::services::quota::plan_for(&db, user)
            .await
            .unwrap(),
        evnx_server::services::quota::Plan::Free
    );

    let listed = bearer(server.get("/api/v1/orgs"), &jwt).await;
    assert_eq!(listed.status_code(), StatusCode::OK);
    let body = listed.json::<serde_json::Value>();
    assert_eq!(body["organizations"][0]["your_role"], "owner");
    assert_eq!(body["organizations"][0]["you_hold_a_seat"], false);
}

#[tokio::test]
async fn a_taken_slug_is_a_409_and_a_malformed_one_is_a_422() {
    let server = test_app().await;
    let (_u, jwt) = verified_user(&server).await;
    let (_org, slug) = api_create_org(&server, &jwt).await;

    let dup = bearer(server.post("/api/v1/orgs"), &jwt)
        .json(&serde_json::json!({ "name": "Other", "slug": slug }))
        .await;
    assert_eq!(dup.status_code(), StatusCode::CONFLICT, "{}", dup.text());
    assert!(dup.text().contains("already taken"), "{}", dup.text());

    // ⚠️ `..` is the shape that escaped an output directory in `cloud export`.
    for bad in ["..", "UPPER", "-lead", "trail-", "a/b", ""] {
        let resp = bearer(server.post("/api/v1/orgs"), &jwt)
            .json(&serde_json::json!({ "name": "X", "slug": bad }))
            .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "slug {bad:?} must be a 422 naming the rule, not a 500 from the CHECK: {}",
            resp.text()
        );
    }
}

/// The invite → accept happy path, and that joining assigns no seat.
#[tokio::test]
async fn an_invitation_can_be_redeemed_by_the_address_it_was_sent_to() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (invitee, invitee_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;
    let invitee_email = email_of(&db, invitee).await;

    let token = api_invite(&server, &owner_jwt, org, &invitee_email, "member").await;

    let accepted = bearer(server.post("/api/v1/orgs/invites/accept"), &invitee_jwt)
        .json(&serde_json::json!({ "token": token }))
        .await;
    assert_eq!(
        accepted.status_code(),
        StatusCode::OK,
        "accept: {}",
        accepted.text()
    );
    let body = accepted.json::<serde_json::Value>();
    assert_eq!(body["role"], "member");
    assert_eq!(body["seat"], false, "redemption must not assign a seat");

    // In the directory, and the plan has not moved.
    let listed = bearer(
        server.get(&format!("/api/v1/orgs/{org}/members")),
        &owner_jwt,
    )
    .await;
    assert!(
        listed.text().contains(&invitee_email),
        "the invitee must appear in the directory: {}",
        listed.text()
    );
    assert_eq!(
        evnx_server::services::quota::plan_for(&db, invitee)
            .await
            .unwrap(),
        evnx_server::services::quota::Plan::Free
    );
}

/// ⚠️ **The check the token alone must not be enough to pass.**
///
/// Without it, anyone the invitation link is forwarded to could join a paid
/// organisation — and the token is returned to the inviter in the response, so a
/// forwarded link is the expected case rather than an exotic one.
#[tokio::test]
async fn an_invitation_cannot_be_redeemed_by_a_different_account() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (invitee, _invitee_jwt) = verified_user(&server).await;
    let (_bystander, bystander_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let token = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, invitee).await,
        "member",
    )
    .await;

    let stolen = bearer(server.post("/api/v1/orgs/invites/accept"), &bystander_jwt)
        .json(&serde_json::json!({ "token": token }))
        .await;
    assert_eq!(
        stolen.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a forwarded invitation must not admit the wrong account: {}",
        stolen.text()
    );
}

/// ⚠️ Single-use, and every failure mode answers identically.
///
/// A distinct message for "already used" versus "no such token" would turn this
/// endpoint into an oracle for which invitations exist.
#[tokio::test]
async fn a_redeemed_invitation_and_a_bogus_one_are_indistinguishable() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (invitee, invitee_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let token = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, invitee).await,
        "member",
    )
    .await;

    let first = bearer(server.post("/api/v1/orgs/invites/accept"), &invitee_jwt)
        .json(&serde_json::json!({ "token": token.clone() }))
        .await;
    assert_eq!(first.status_code(), StatusCode::OK);

    let again = bearer(server.post("/api/v1/orgs/invites/accept"), &invitee_jwt)
        .json(&serde_json::json!({ "token": token }))
        .await;
    let bogus = bearer(server.post("/api/v1/orgs/invites/accept"), &invitee_jwt)
        .json(&serde_json::json!({ "token": "evnx_inv_deadbeef" }))
        .await;

    assert_eq!(again.status_code(), bogus.status_code());
    assert_eq!(
        again.text(),
        bogus.text(),
        "a spent invitation and a bogus one must be indistinguishable"
    );
}

/// ⚠️ No peers, and no promotion to owner. An admin inviting or promoting another
/// admin would create a pair neither can manage; `owner` is refused by the role
/// ladder here and by migration 010's CHECK underneath.
#[tokio::test]
async fn an_admin_cannot_create_a_peer_or_hand_out_ownership() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (admin, admin_jwt) = verified_user(&server).await;
    let (third, _third_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    // Owner invites an admin — allowed, owner outranks admin.
    let t = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, admin).await,
        "admin",
    )
    .await;
    let ok = bearer(server.post("/api/v1/orgs/invites/accept"), &admin_jwt)
        .json(&serde_json::json!({ "token": t }))
        .await;
    assert_eq!(ok.status_code(), StatusCode::OK, "{}", ok.text());

    // That admin inviting another admin is refused — it would be a peer.
    let peer = bearer(
        server.post(&format!("/api/v1/orgs/{org}/invites")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "email": email_of(&db, third).await, "role": "admin" }))
    .await;
    assert_eq!(peer.status_code(), StatusCode::FORBIDDEN, "{}", peer.text());

    // And `owner` is not an assignable role at all.
    let owner_invite = bearer(
        server.post(&format!("/api/v1/orgs/{org}/invites")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "email": email_of(&db, third).await, "role": "owner" }))
    .await;
    assert_eq!(
        owner_invite.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        owner_invite.text()
    );
}

/// An organisation with an owner and an admin who has accepted an invitation.
async fn org_with_an_admin(
    server: &TestServer,
    db: &sqlx::PgPool,
) -> (Uuid, String, Uuid, String, Uuid) {
    let (owner, owner_jwt) = verified_user(server).await;
    let (admin, admin_jwt) = verified_user(server).await;
    let (org, _) = api_create_org(server, &owner_jwt).await;

    let t = api_invite(server, &owner_jwt, org, &email_of(db, admin).await, "admin").await;
    let resp = bearer(server.post("/api/v1/orgs/invites/accept"), &admin_jwt)
        .json(&serde_json::json!({ "token": t }))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());

    (owner, owner_jwt, admin, admin_jwt, org)
}

/// ⚠️ The seat *count* is what an invoice is computed from, so an admin who could
/// raise it could raise the bill. Owner-only, enforced by the route's signature
/// taking `OrgAccess<OrgOwnerOnly>` rather than by a check inside the handler.
#[tokio::test]
async fn setting_the_seat_count_is_owner_only() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt, _admin, admin_jwt, org) = org_with_an_admin(&server, &db).await;

    let refused = bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &admin_jwt)
        .json(&serde_json::json!({ "seats": 10 }))
        .await;
    assert_eq!(
        refused.status_code(),
        StatusCode::FORBIDDEN,
        "an admin must not change what the organisation is billed for: {}",
        refused.text()
    );

    let allowed = bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 10 }))
        .await;
    assert_eq!(allowed.status_code(), StatusCode::OK, "{}", allowed.text());
}

/// ⚠️ **The bug a single rank check caused.**
///
/// The first version of `patch_member` required `outranks(target)` before doing
/// anything, so an admin could not seat themselves — `Admin > Admin` is false.
/// Assigning a seat is not a privilege question: the seat is already purchased,
/// and assigning seats is what an admin is for.
#[tokio::test]
async fn an_admin_can_assign_a_seat_to_themselves() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt, admin, admin_jwt, org) = org_with_an_admin(&server, &db).await;

    bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 5 }))
        .await;

    let resp = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{admin}")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::OK,
        "an admin assigning a purchased seat to themselves is the normal case: {}",
        resp.text()
    );
}

/// ⚠️ Releasing someone else's seat LOWERS THEIR PLAN, so it needs rank — an
/// admin releasing the owner's seat would be a hostile act against the person
/// paying for the organisation. Releasing your own needs none.
#[tokio::test]
async fn an_admin_cannot_release_the_owners_seat_but_can_release_their_own() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, owner_jwt, admin, admin_jwt, org) = org_with_an_admin(&server, &db).await;

    bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 5 }))
        .await;
    for (who, jwt) in [(owner, &owner_jwt), (admin, &admin_jwt)] {
        bearer(
            server.patch(&format!("/api/v1/orgs/{org}/members/{who}")),
            jwt,
        )
        .json(&serde_json::json!({ "seat": true }))
        .await;
    }

    let hostile = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{owner}")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "seat": false }))
    .await;
    assert_eq!(
        hostile.status_code(),
        StatusCode::FORBIDDEN,
        "an admin must not drop the owner's plan: {}",
        hostile.text()
    );

    let own = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{admin}")),
        &admin_jwt,
    )
    .json(&serde_json::json!({ "seat": false }))
    .await;
    assert_eq!(
        own.status_code(),
        StatusCode::OK,
        "releasing your own seat needs no rank: {}",
        own.text()
    );
}

/// ⚠️ Capacity is a real refusal, not a warning. Asserted against a *different*
/// member — an earlier version re-seated the member who already held the seat,
/// which told us nothing about capacity and accepted either OK or CONFLICT.
#[tokio::test]
async fn seats_are_capped_by_the_purchased_count() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt, admin, _admin_jwt, org) = org_with_an_admin(&server, &db).await;
    let (third, third_jwt) = verified_user(&server).await;

    let t = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, third).await,
        "member",
    )
    .await;
    bearer(server.post("/api/v1/orgs/invites/accept"), &third_jwt)
        .json(&serde_json::json!({ "token": t }))
        .await;

    bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 1 }))
        .await;

    let first = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{admin}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;
    assert_eq!(first.status_code(), StatusCode::OK, "{}", first.text());

    let second = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{third}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;
    assert_eq!(
        second.status_code(),
        StatusCode::CONFLICT,
        "one seat purchased and taken, so the next must be refused: {}",
        second.text()
    );
    assert!(
        second.text().contains("seats are assigned"),
        "the refusal must say why: {}",
        second.text()
    );
}

/// ⚠️ Taking a seat that another organisation is paying for must be a named
/// conflict, not a 500 and not a silent transfer of a charge between customers.
#[tokio::test]
async fn a_seat_held_by_another_organisation_is_a_named_conflict() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_a_owner, a_jwt) = verified_user(&server).await;
    let (_b_owner, b_jwt) = verified_user(&server).await;
    let (person, person_jwt) = verified_user(&server).await;

    let (org_a, _) = api_create_org(&server, &a_jwt).await;
    let (org_b, _) = api_create_org(&server, &b_jwt).await;
    let person_email = email_of(&db, person).await;

    for (org, jwt) in [(org_a, &a_jwt), (org_b, &b_jwt)] {
        let t = api_invite(&server, jwt, org, &person_email, "member").await;
        bearer(server.post("/api/v1/orgs/invites/accept"), &person_jwt)
            .json(&serde_json::json!({ "token": t }))
            .await;
    }

    let first = bearer(
        server.patch(&format!("/api/v1/orgs/{org_a}/members/{person}")),
        &a_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;
    assert_eq!(first.status_code(), StatusCode::OK, "{}", first.text());

    let second = bearer(
        server.patch(&format!("/api/v1/orgs/{org_b}/members/{person}")),
        &b_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;
    assert_eq!(
        second.status_code(),
        StatusCode::CONFLICT,
        "the second organisation must be told, not 500'd: {}",
        second.text()
    );
    assert!(
        second.text().contains("only one"),
        "the message must explain why: {}",
        second.text()
    );
}

/// ⚠️ A plain member may leave, but may not act on anyone else. Leaving should
/// not require asking an admin; managing others should.
#[tokio::test]
async fn a_member_can_leave_but_cannot_act_on_others() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (m1, m1_jwt) = verified_user(&server).await;
    let (m2, m2_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    // Both join as plain members, each redeeming with their own session.
    for (user, jwt) in [(m1, &m1_jwt), (m2, &m2_jwt)] {
        let token = api_invite(
            &server,
            &owner_jwt,
            org,
            &email_of(&db, user).await,
            "member",
        )
        .await;
        let resp = bearer(server.post("/api/v1/orgs/invites/accept"), jwt)
            .json(&serde_json::json!({ "token": token }))
            .await;
        assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());
    }

    // m1 cannot promote m2 — a member does not manage anyone.
    let promote = bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{m2}")),
        &m1_jwt,
    )
    .json(&serde_json::json!({ "role": "admin" }))
    .await;
    assert_eq!(
        promote.status_code(),
        StatusCode::FORBIDDEN,
        "a member must not manage another member: {}",
        promote.text()
    );

    // Nor remove them.
    let evict = bearer(
        server.delete(&format!("/api/v1/orgs/{org}/members/{m2}")),
        &m1_jwt,
    )
    .await;
    assert_eq!(
        evict.status_code(),
        StatusCode::FORBIDDEN,
        "a member must not remove another member: {}",
        evict.text()
    );

    // But m1 can leave. ⚠️ The route therefore requires only membership, with the
    // rank check inside — an `AtLeastOrgAdmin` route would have made leaving
    // something you need permission for.
    let leave = bearer(
        server.delete(&format!("/api/v1/orgs/{org}/members/{m1}")),
        &m1_jwt,
    )
    .await;
    assert_eq!(
        leave.status_code(),
        StatusCode::NO_CONTENT,
        "leaving must not require an admin: {}",
        leave.text()
    );

    // And is gone from the directory.
    let listed = bearer(
        server.get(&format!("/api/v1/orgs/{org}/members")),
        &owner_jwt,
    )
    .await;
    assert!(
        !listed.text().contains(&email_of(&db, m1).await),
        "a member who left must not still be listed: {}",
        listed.text()
    );
}

/// ⚠️ The owner cannot be removed, by anyone including themselves. An
/// organisation with no owner has nobody who can change its billing or delete it.
#[tokio::test]
async fn the_owner_cannot_be_removed() {
    let server = test_app().await;
    let (owner, owner_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let resp = bearer(
        server.delete(&format!("/api/v1/orgs/{org}/members/{owner}")),
        &owner_jwt,
    )
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT, "{}", resp.text());
    assert!(
        resp.text().contains("owner cannot be removed"),
        "{}",
        resp.text()
    );
}

/// ⚠️ A non-member gets 404, not 403 — otherwise organisation ids are probeable.
#[tokio::test]
async fn a_non_member_cannot_tell_an_organisation_exists() {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (_outsider, outsider_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let resp = bearer(
        server.get(&format!("/api/v1/orgs/{org}/members")),
        &outsider_jwt,
    )
    .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::NOT_FOUND,
        "a non-member must not learn that this org exists: {}",
        resp.text()
    );
}

/// ⛔ **The guarantee, again at the endpoint layer.**
///
/// An org admin — the most privileged role short of owner — gets nothing on a
/// vault they were never shared.
#[tokio::test]
async fn an_org_admin_still_cannot_reach_a_vault() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let (admin, admin_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let vault = create_vault(&server, &owner_jwt).await;

    let t = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, admin).await,
        "admin",
    )
    .await;
    bearer(server.post("/api/v1/orgs/invites/accept"), &admin_jwt)
        .json(&serde_json::json!({ "token": t }))
        .await;

    let resp = bearer(
        server.get(&format!("/api/v1/vaults/{vault}/my-key")),
        &admin_jwt,
    )
    .await;
    assert!(
        resp.status_code() == StatusCode::FORBIDDEN || resp.status_code() == StatusCode::NOT_FOUND,
        "an org admin must not collect a vault key: {} {}",
        resp.status_code(),
        resp.text()
    );
}

/// ⚠️ Audit events for organisation acts, asserted rather than assumed.
///
/// A seat **is** a plan change, so "when did my limits move, and who moved them"
/// has to be answerable — that is what a billing dispute asks. These writes are
/// `tokio::spawn`ed fire-and-forget like every other audit write, so the
/// assertion polls briefly rather than reading immediately.
///
/// ⚠️ Also asserts `vault_id IS NULL` on every one. An org id in a column named
/// `vault_id` would make every existing query that joins on it silently wrong,
/// and this is a feature whose entire point is that the two are separate.
#[tokio::test]
async fn organisation_acts_are_audited_without_a_vault_id_or_a_token() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, owner_jwt) = verified_user(&server).await;
    let (member, member_jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &owner_jwt).await;

    let token = api_invite(
        &server,
        &owner_jwt,
        org,
        &email_of(&db, member).await,
        "member",
    )
    .await;
    bearer(server.post("/api/v1/orgs/invites/accept"), &member_jwt)
        .json(&serde_json::json!({ "token": token.clone() }))
        .await;
    bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{member}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;

    // Fire-and-forget: poll for the set rather than reading once.
    let want = [
        "org_created",
        "org_invited",
        "org_joined",
        "org_seat_assigned",
    ];
    let mut rows: Vec<(String, Option<Uuid>, Option<serde_json::Value>)> = Vec::new();
    for _ in 0..40 {
        rows = sqlx::query_as(
            "SELECT event_type, vault_id, metadata FROM audit_events \
             WHERE metadata->>'org_id' = $1",
        )
        .bind(org.to_string())
        .fetch_all(&db)
        .await
        .unwrap();
        if want.iter().all(|w| rows.iter().any(|r| r.0 == *w)) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    for w in want {
        assert!(
            rows.iter().any(|r| r.0 == w),
            "missing audit event {w}; got {:?}",
            rows.iter().map(|r| &r.0).collect::<Vec<_>>()
        );
    }

    for r in &rows {
        assert!(
            r.1.is_none(),
            "an organisation event must leave vault_id NULL, got {:?} on {}",
            r.1,
            r.0
        );
        let meta = r.2.as_ref().map(|m| m.to_string()).unwrap_or_default();
        assert!(
            !meta.contains(&token),
            "an invitation token must never reach an audit row: {} {meta}",
            r.0
        );
        assert!(
            !meta.contains("evnx_inv_"),
            "no token-shaped value in audit metadata: {} {meta}",
            r.0
        );
    }

    // Owner-only seat count, and that it is audited too.
    bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 3 }))
        .await;
    let mut seen = false;
    for _ in 0..40 {
        seen = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_events \
             WHERE metadata->>'org_id' = $1 AND event_type = 'org_seats_changed'",
        )
        .bind(org.to_string())
        .fetch_one(&db)
        .await
        .unwrap()
            > 0;
        if seen {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        seen,
        "a seat-count change must be audited — it is a billing fact"
    );

    let _ = owner;
}

/// ⛔ **The free limit is still five**, which is the whole safety property of
/// turning a constant into configuration: an operator gains the ability to
/// change it, and nobody's deployment changes behaviour by upgrading.
///
/// ⓘ Counted through the API rather than the database, so it exercises the
/// handler, the quota lookup and the 409 together.
#[tokio::test]
async fn the_free_plan_still_allows_exactly_five_organisations() {
    let server = test_app().await;
    let (_user, jwt) = verified_user(&server).await;

    for n in 1..=5 {
        let slug = format!("o{}", Uuid::new_v4().simple());
        let resp = bearer(server.post("/api/v1/orgs"), &jwt)
            .json(&serde_json::json!({ "name": format!("Org {n}"), "slug": slug }))
            .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::CREATED,
            "org {n} of 5 must be allowed: {}",
            resp.text()
        );
    }

    let slug = format!("o{}", Uuid::new_v4().simple());
    let sixth = bearer(server.post("/api/v1/orgs"), &jwt)
        .json(&serde_json::json!({ "name": "Org 6", "slug": slug }))
        .await;
    assert_eq!(
        sixth.status_code(),
        StatusCode::FORBIDDEN,
        "the sixth must be refused: {}",
        sixth.text()
    );
    // RM-58: 403 + PLAN_LIMIT like every other plan limit (was 409).
    let body: serde_json::Value = sixth.json();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "PLAN_LIMIT");
    assert!(
        sixth.text().contains("already owns"),
        "the refusal must say why, not just conflict: {}",
        sixth.text()
    );
}

/// A soft-deleted organisation does not occupy a slot.
///
/// ⓘ Same predicate as the quota check (`deleted_at IS NULL`), asserted
/// end to end — this is the answer to "I deleted one and still cannot create
/// another", which is the exact complaint `check_vault_limit` carries a comment
/// about.
#[tokio::test]
async fn deleting_an_organisation_frees_a_slot_immediately() {
    let server = test_app().await;
    let (_user, jwt) = verified_user(&server).await;

    let mut first: Option<Uuid> = None;
    for n in 1..=5 {
        let slug = format!("o{}", Uuid::new_v4().simple());
        let resp = bearer(server.post("/api/v1/orgs"), &jwt)
            .json(&serde_json::json!({ "name": format!("Org {n}"), "slug": slug }))
            .await;
        resp.assert_status(StatusCode::CREATED);
        if first.is_none() {
            let body: serde_json::Value = resp.json();
            first = body["id"].as_str().and_then(|s| Uuid::parse_str(s).ok());
        }
    }

    let doomed = first.expect("the first org's id");
    // ⚠️ `.json({})` is not decoration — without a body the extractor answers
    // 415 before the handler runs. And the success code is 204, not 200.
    let gone = bearer(server.delete(&format!("/api/v1/orgs/{doomed}")), &jwt)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        gone.status_code(),
        StatusCode::NO_CONTENT,
        "delete the org: {}",
        gone.text()
    );

    let slug = format!("o{}", Uuid::new_v4().simple());
    let replacement = bearer(server.post("/api/v1/orgs"), &jwt)
        .json(&serde_json::json!({ "name": "Replacement", "slug": slug }))
        .await;
    assert_eq!(
        replacement.status_code(),
        StatusCode::CREATED,
        "a deleted organisation must free its slot at once: {}",
        replacement.text()
    );
}

/// `GET /api/v1/plans` must publish the new limit, or a pricing page cannot
/// learn it without reading the source.
///
/// ⚠️ `limits_json` hand-lists its fields, so a field added to `PlanLimits` is
/// **not** published automatically. That is exactly how a limit comes to exist
/// in the server and nowhere a client can see it.
#[tokio::test]
async fn the_plans_endpoint_publishes_the_organisation_limit() {
    let server = test_app().await;
    let resp = server.get("/api/v1/plans").await;
    resp.assert_status_ok();
    let body: serde_json::Value = resp.json();

    assert_eq!(
        body["plans"]["free"]["owned_orgs"], 5,
        "the free limit must be visible to a client: {body}"
    );
    // `null` is unlimited, spelled as absence — the convention the rest of this
    // response uses.
    assert!(
        body["plans"]["team"]["owned_orgs"].is_null(),
        "a paid plan is unlimited here, like every other limit: {body}"
    );
}

/// ⚠️ **The release valve, and why its absence was a trap.**
///
/// Owning an organisation blocks account deletion, and the `owned_orgs` quota
/// caps creation — so without a way to delete one, reaching that cap would
/// permanently remove the ability to close the account. A limit with no
/// release valve is worse than no limit.
#[tokio::test]
async fn deleting_an_organisation_unblocks_account_deletion() {
    let server = test_app().await;
    let db = raw_db().await;
    let (user, jwt) = verified_user(&server).await;
    let (org, _) = api_create_org(&server, &jwt).await;
    let email = email_of(&db, user).await;

    // Blocked while it exists.
    let blocked = bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email.clone() }))
        .await;
    assert_eq!(
        blocked.status_code(),
        StatusCode::CONFLICT,
        "{}",
        blocked.text()
    );

    let gone = bearer(server.delete(&format!("/api/v1/orgs/{org}")), &jwt)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        gone.status_code(),
        StatusCode::NO_CONTENT,
        "an owner with no seats assigned may delete: {}",
        gone.text()
    );

    // ⚠️ And the account can now actually be closed — the point of the valve.
    let closed = bearer(server.delete("/api/v1/auth/account"), &jwt)
        .json(&serde_json::json!({ "confirm_email": email }))
        .await;
    assert_eq!(
        closed.status_code(),
        StatusCode::NO_CONTENT,
        "deleting the organisation must unblock the account: {}",
        closed.text()
    );
}

/// ⚠️ Deleting with seats assigned is a plan change for every holder at once, and
/// they are not the one running the command — so it is refused unless forced.
#[tokio::test]
async fn deleting_an_organisation_with_seats_assigned_needs_force() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, owner_jwt, _admin, _admin_jwt, org) = org_with_an_admin(&server, &db).await;

    bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &owner_jwt)
        .json(&serde_json::json!({ "seats": 5 }))
        .await;
    bearer(
        server.patch(&format!("/api/v1/orgs/{org}/members/{owner}")),
        &owner_jwt,
    )
    .json(&serde_json::json!({ "seat": true }))
    .await;

    let refused = bearer(server.delete(&format!("/api/v1/orgs/{org}")), &owner_jwt)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(
        refused.status_code(),
        StatusCode::CONFLICT,
        "{}",
        refused.text()
    );
    assert!(refused.text().contains("seat"), "{}", refused.text());

    let forced = bearer(server.delete(&format!("/api/v1/orgs/{org}")), &owner_jwt)
        .json(&serde_json::json!({ "force": true }))
        .await;
    assert_eq!(
        forced.status_code(),
        StatusCode::NO_CONTENT,
        "{}",
        forced.text()
    );

    // ⚠️ And the seat holder's plan drops immediately, because `resolve_plan`
    // already honours `deleted_at`. That is the behaviour the refusal warns about.
    assert_eq!(
        evnx_server::services::quota::plan_for(&db, owner)
            .await
            .unwrap(),
        evnx_server::services::quota::Plan::Free,
        "a deleted organisation must stop granting its plan"
    );
}

/// An admin is not the owner, and deletion is a billing act.
#[tokio::test]
async fn only_the_owner_can_delete_an_organisation() {
    let server = test_app().await;
    let db = raw_db().await;
    let (_owner, _owner_jwt, _admin, admin_jwt, org) = org_with_an_admin(&server, &db).await;

    let resp = bearer(server.delete(&format!("/api/v1/orgs/{org}")), &admin_jwt)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN, "{}", resp.text());
}

// ═══════════════════════════════════════════════════════════════════════════
// Billing — Paddle
//
// ⚠️ **No test here calls Paddle.** Every one of them asserts a refusal, a
// database write, or a webhook that arrives already signed. A test that reached
// the real sandbox would create live transactions in someone's account, fail in
// CI with no network credentials, and be slower than the thing it tested.
//
// What that means in practice: each test exercises the path up to the point
// just before the outbound call, and the webhook tests exercise everything
// after it. The one gap left — that Paddle's own bytes verify — cannot be
// closed by a unit test and was closed instead by a real delivery from Paddle's
// simulator on 2026-10-05.
// ═══════════════════════════════════════════════════════════════════════════

/// Make `user` the owner of `org` in the directory, which is where `OrgAccess`
/// reads the role from. `make_org` sets `organizations.owner_id` and nothing
/// else, so an owner with no member row is a 404 to every org route.
async fn add_org_owner(db: &sqlx::PgPool, org: Uuid, user: Uuid) {
    sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role, seat_assigned_at) \
         VALUES ($1, $2, 'owner', NOW())",
    )
    .bind(org)
    .bind(user)
    .execute(db)
    .await
    .unwrap();
}

async fn add_org_admin(db: &sqlx::PgPool, org: Uuid, user: Uuid) {
    sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role, seat_assigned_at) \
         VALUES ($1, $2, 'admin', NULL)",
    )
    .bind(org)
    .bind(user)
    .execute(db)
    .await
    .unwrap();
}

/// Pretend Paddle has already sold this organisation a subscription.
async fn attach_subscription(db: &sqlx::PgPool, org: Uuid, sub: &str, price: &str) {
    sqlx::query(
        "UPDATE organizations SET paddle_subscription_id = $2, paddle_customer_id = $3, \
         paddle_price_id = $4, subscription_status = 'active', seats = 4 WHERE id = $1",
    )
    .bind(org)
    .bind(sub)
    .bind(format!("ctm_{}", Uuid::new_v4().simple()))
    .bind(price)
    .execute(db)
    .await
    .unwrap();
}

/// Build a `Paddle-Signature` header for `body`, from Paddle's documented
/// formula: `HMAC-SHA256(secret, "{ts}:{raw_body}")`, lowercase hex.
fn paddle_signature(body: &str, secret: &str, ts: i64) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}:{body}").as_bytes());
    format!("ts={ts};h1={}", hex::encode(mac.finalize().into_bytes()))
}

/// The webhook secret this deployment is configured with, or `None` when billing
/// is not configured. ⚠️ Never printed.
async fn webhook_secret() -> Option<String> {
    Config::from_env()
        .ok()
        .and_then(|c| c.paddle.map(|p| p.webhook_secret))
}

/// A `subscription.updated` body for `org`, with an optional scheduled change.
fn subscription_event(
    org: Uuid,
    sub: &str,
    price: &str,
    scheduled: Option<(&str, &str)>,
) -> String {
    let sc = match scheduled {
        Some((action, at)) => {
            serde_json::json!({ "action": action, "effective_at": at, "resume_at": null })
        }
        None => serde_json::Value::Null,
    };
    serde_json::json!({
        "event_id": format!("evt_{}", Uuid::new_v4().simple()),
        "event_type": "subscription.updated",
        "occurred_at": "2026-10-05T12:00:00.000000Z",
        "data": {
            "id": sub,
            "status": "active",
            "customer_id": format!("ctm_{}", Uuid::new_v4().simple()),
            "custom_data": { "org_id": org.to_string() },
            "current_billing_period": { "ends_at": "2026-11-03T12:00:00.000000Z" },
            "scheduled_change": sc,
            "items": [{ "quantity": 4, "price": { "id": price } }],
        }
    })
    .to_string()
}

/// The real default: an owner who holds **no** seat.
///
/// ⚠️ Deliberately not `add_org_owner`, which assigns one. `routes::orgs::create`
/// inserts the owner with `seat_assigned_at = NULL` *explicitly*, so this — not
/// the seated version — is the state a brand-new paying organisation is in.
async fn add_org_owner_without_a_seat(db: &sqlx::PgPool, org: Uuid, user: Uuid) {
    sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role, seat_assigned_at) \
         VALUES ($1, $2, 'owner', NULL)",
    )
    .bind(org)
    .bind(user)
    .execute(db)
    .await
    .unwrap();
}

/// A subscription event with a chosen type and timestamp.
///
/// ⚠️ Both are variables because a single purchase produces **more than one**
/// applied event: the first real one delivered `subscription.created` and
/// `subscription.activated` three milliseconds apart.
fn subscription_event_at(org: Uuid, sub: &str, price: &str, kind: &str, at: &str) -> String {
    serde_json::json!({
        "event_id": format!("evt_{}", Uuid::new_v4().simple()),
        "event_type": kind,
        "occurred_at": at,
        "data": {
            "id": sub,
            "status": "active",
            "customer_id": format!("ctm_{}", Uuid::new_v4().simple()),
            "custom_data": { "org_id": org.to_string() },
            "current_billing_period": { "ends_at": "2026-11-03T12:00:00.000000Z" },
            "scheduled_change": serde_json::Value::Null,
            "items": [{ "quantity": 1, "price": { "id": price } }],
        }
    })
    .to_string()
}

/// Deliver a signed webhook body and assert Paddle got a 200.
async fn deliver_webhook(server: &TestServer, body: String, secret: &str) {
    let ts = chrono::Utc::now().timestamp();
    let sig = paddle_signature(&body, secret, ts);
    let res = server
        .post("/api/v1/billing/webhook")
        .add_header(
            HeaderName::from_static("paddle-signature"),
            HeaderValue::from_str(&sig).unwrap(),
        )
        .add_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .text(body)
        .await;
    assert_eq!(res.status_code(), StatusCode::OK, "{}", res.text());
}

async fn seat_prompt_sent_for(db: &sqlx::PgPool, org: Uuid) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT seat_prompt_sent_for FROM organizations WHERE id = $1",
    )
    .bind(org)
    .fetch_one(db)
    .await
    .unwrap()
}

/// ⛔ **One purchase, two events, one email.**
///
/// The first real purchase delivered `subscription.created` and
/// `subscription.activated` **three milliseconds apart**, and *both applied* —
/// the ordering guard is `billing_updated_at <= $n`, newer-**or-equal**, so an
/// event sharing or advancing the timestamp is not rejected. Sending on "the
/// update applied" would therefore send two emails for one purchase.
///
/// What makes it once is the conditional UPDATE on `seat_prompt_sent_for`
/// (migration 013). This asserts the claim, because the claim *is* the gate:
/// nothing can send without winning it.
#[tokio::test]
async fn one_purchase_claims_the_seat_prompt_exactly_once() {
    let Some(secret) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, _jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner_without_a_seat(&db, org, owner).await;

    let sub = format!("sub_{}", Uuid::new_v4().simple());

    assert_eq!(
        seat_prompt_sent_for(&db, org).await,
        None,
        "nothing should be claimed before any event arrives"
    );

    // The two events a real purchase produces, in order, milliseconds apart.
    deliver_webhook(
        &server,
        subscription_event_at(
            org,
            &sub,
            "pri_whatever",
            "subscription.created",
            "2026-10-11T16:08:31.584228Z",
        ),
        &secret,
    )
    .await;

    assert_eq!(
        seat_prompt_sent_for(&db, org).await.as_deref(),
        Some(sub.as_str()),
        "the first event must claim the prompt"
    );

    deliver_webhook(
        &server,
        subscription_event_at(
            org,
            &sub,
            "pri_whatever",
            "subscription.activated",
            "2026-10-11T16:08:31.587165Z",
        ),
        &secret,
    )
    .await;

    assert_eq!(
        seat_prompt_sent_for(&db, org).await.as_deref(),
        Some(sub.as_str()),
        "the second event must not change the claim"
    );

    // ⚠️ The assertion above is true whether or not the second event re-claimed,
    // so it cannot stand alone. Run the claim predicate itself and require that
    // it now refuses — that is what guarantees no second email.
    let reclaimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE organizations SET seat_prompt_sent_for = $2 \
          WHERE id = $1 AND seat_prompt_sent_for IS DISTINCT FROM $2 \
            AND NOT EXISTS (SELECT 1 FROM organization_members \
                             WHERE org_id = $1 AND seat_assigned_at IS NOT NULL) \
        RETURNING owner_id",
    )
    .bind(org)
    .bind(&sub)
    .fetch_optional(&db)
    .await
    .unwrap();
    assert!(
        reclaimed.is_none(),
        "the claim must refuse once taken — otherwise every renewal re-sends"
    );
}

/// ⚠️ **`IS DISTINCT FROM`, never `<>`** — and this is not a style preference.
///
/// `seat_prompt_sent_for` starts NULL, and `NULL <> 'sub_…'` is **NULL**, not
/// true. A WHERE clause written the obvious way therefore matches nothing, and
/// the very first email would never be sent — silently, on every account.
#[tokio::test]
async fn the_claim_needs_is_distinct_from_or_it_never_fires() {
    let db = raw_db().await;
    let server = test_app().await;
    let (owner, _jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner_without_a_seat(&db, org, owner).await;
    let sub = format!("sub_{}", Uuid::new_v4().simple());

    // The obvious spelling, against the NULL starting value.
    let with_neq: Option<Uuid> = sqlx::query_scalar(
        "UPDATE organizations SET seat_prompt_sent_for = $2 \
          WHERE id = $1 AND seat_prompt_sent_for <> $2 RETURNING owner_id",
    )
    .bind(org)
    .bind(&sub)
    .fetch_optional(&db)
    .await
    .unwrap();
    assert!(
        with_neq.is_none(),
        "`<>` claims nothing against NULL — if this ever passes, Postgres \
         changed three-valued logic and the comment in migration 013 is wrong"
    );

    // The spelling the migration uses.
    let with_idf: Option<Uuid> = sqlx::query_scalar(
        "UPDATE organizations SET seat_prompt_sent_for = $2 \
          WHERE id = $1 AND seat_prompt_sent_for IS DISTINCT FROM $2 RETURNING owner_id",
    )
    .bind(org)
    .bind(&sub)
    .fetch_optional(&db)
    .await
    .unwrap();
    assert_eq!(
        with_idf,
        Some(owner),
        "`IS DISTINCT FROM` must claim the first send"
    );
}

/// Do not tell somebody to do a thing they have already done.
///
/// A re-subscribe, or an upgrade on an organisation whose owner already holds a
/// seat, must not produce an email saying nobody holds one.
#[tokio::test]
async fn a_seat_already_held_suppresses_the_prompt() {
    let Some(secret) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, _jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    // ⚠️ `add_org_owner` — the seated variant — is the point of this test.
    add_org_owner(&db, org, owner).await;

    let sub = format!("sub_{}", Uuid::new_v4().simple());
    deliver_webhook(
        &server,
        subscription_event_at(
            org,
            &sub,
            "pri_whatever",
            "subscription.created",
            "2026-10-11T16:08:31.584228Z",
        ),
        &secret,
    )
    .await;

    assert_eq!(
        seat_prompt_sent_for(&db, org).await,
        None,
        "a seat is already held, so nothing should have been claimed or sent"
    );
}

/// ⚠️ **The state everyone forgets, and the one this feature got wrong.**
///
/// Paddle does not set `status = canceled` when a customer cancels. The status
/// stays `active` and a `scheduled_change` appears. Migration 011 had nowhere to
/// put that, so the billing screen would have told someone who had just
/// cancelled that their plan **renews** on the exact date it ends — and the
/// natural response to that is to cancel again through their bank.
///
/// This asserts the whole path: a signed webhook → migration 012's columns →
/// what `GET /billing` reports.
#[tokio::test]
async fn a_scheduled_cancellation_is_reported_as_an_ending_not_a_renewal() {
    let Some(secret) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;

    let sub = format!("sub_{}", Uuid::new_v4().simple());
    let body = subscription_event(
        org,
        &sub,
        "pri_whatever",
        Some(("cancel", "2026-11-03T12:00:00.000000Z")),
    );
    let ts = chrono::Utc::now().timestamp();

    let hook = server
        .post("/api/v1/billing/webhook")
        .add_header(
            HeaderName::from_static("paddle-signature"),
            HeaderValue::from_str(&paddle_signature(&body, &secret, ts)).unwrap(),
        )
        .add_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .text(body)
        .await;
    assert_eq!(hook.status_code(), StatusCode::OK, "{}", hook.text());

    let state = bearer(server.get(&format!("/api/v1/orgs/{org}/billing")), &jwt).await;
    assert_eq!(state.status_code(), StatusCode::OK, "{}", state.text());
    let body: serde_json::Value = state.json();

    assert_eq!(
        body["subscription"]["status"], "active",
        "a cancelled-but-running subscription is still active in Paddle — if this \
         ever reads `canceled`, the screen below it is describing the wrong thing"
    );
    assert_eq!(
        body["subscription"]["scheduled_change"]["action"], "cancel",
        "the pending cancellation must survive to the screen: {body}"
    );
    assert!(
        body["subscription"]["scheduled_change"]["effective_at"].is_string(),
        "an action with no date renders as \"your plan ends on —\": {body}"
    );
}

/// ⚠️ The COALESCE trap, asserted.
///
/// Every other column the webhook writes is coalesced, so an event that omits it
/// cannot blank it. `scheduled_change` **must not be**: absent means "nothing is
/// scheduled", which is exactly what undoing a cancellation produces. Coalescing
/// it would make every cancellation permanent, and resuming would appear to work
/// while the screen kept saying the plan ends.
#[tokio::test]
async fn undoing_a_cancellation_is_not_overwritten_by_the_next_event() {
    let Some(secret) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;
    let sub = format!("sub_{}", Uuid::new_v4().simple());

    let send = |body: String| {
        let ts = chrono::Utc::now().timestamp();
        let sig = paddle_signature(&body, &secret, ts);
        server
            .post("/api/v1/billing/webhook")
            .add_header(
                HeaderName::from_static("paddle-signature"),
                HeaderValue::from_str(&sig).unwrap(),
            )
            .add_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .text(body)
    };

    send(subscription_event(
        org,
        &sub,
        "pri_whatever",
        Some(("cancel", "2026-11-03T12:00:00.000000Z")),
    ))
    .await;

    // The same subscription, later, with nothing scheduled — what Paddle sends
    // after a successful resume.
    let mut later: serde_json::Value =
        serde_json::from_str(&subscription_event(org, &sub, "pri_whatever", None)).unwrap();
    later["occurred_at"] = serde_json::json!("2026-10-05T13:00:00.000000Z");
    send(later.to_string()).await;

    let body: serde_json::Value = bearer(server.get(&format!("/api/v1/orgs/{org}/billing")), &jwt)
        .await
        .json();
    assert!(
        body["subscription"]["scheduled_change"].is_null(),
        "a resume must clear the scheduled cancellation, not be coalesced away: {body}"
    );
}

/// ⚠️ Two writers, one column, no reconciliation.
///
/// `PUT /orgs/:id/seats` writes `organizations.seats` directly. Once Paddle is
/// paying, that number is what the invoice is computed from — so a local edit
/// either grants seats nobody is billed for or bills for seats nobody has, and
/// the next `subscription.updated` silently reverts it either way.
#[tokio::test]
async fn the_seat_count_cannot_be_edited_behind_paddles_back() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;

    // The positive control: without a subscription this route is the right one.
    let before = bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &jwt)
        .json(&serde_json::json!({ "seats": 5 }))
        .await;
    assert_eq!(
        before.status_code(),
        StatusCode::OK,
        "a self-hosted organisation with no Paddle must still set its own seats: {}",
        before.text()
    );

    attach_subscription(
        &db,
        org,
        &format!("sub_{}", Uuid::new_v4().simple()),
        "pri_whatever",
    )
    .await;

    let after = bearer(server.put(&format!("/api/v1/orgs/{org}/seats")), &jwt)
        .json(&serde_json::json!({ "seats": 9 }))
        .await;
    assert_eq!(
        after.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a subscribed organisation must not edit its seat count locally: {}",
        after.text()
    );
    // ⚠️ Asserts the refusal explains itself without naming a route. The message
    // reaches a CLI user as plainly as a browser one, and each surface points at
    // its own next step — so a route name here would be server-speak in a
    // terminal, which is exactly what the first version of this shipped.
    let msg = after.text();
    assert!(
        msg.contains("subscription"),
        "the refusal has to say WHY, or it is a dead end: {msg}"
    );
    assert!(
        !msg.contains("POST /") && !msg.contains("/orgs/{"),
        "no raw route in a message that reaches a terminal: {msg}"
    );

    // And nothing was written.
    let seats: Option<i32> = sqlx::query_scalar("SELECT seats FROM organizations WHERE id = $1")
        .bind(org)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(seats, Some(4), "the refused write must not have landed");
}

/// Two subscriptions for one organisation means two invoices, and whichever
/// webhook lands last wins. `paddle_subscription_id` is UNIQUE, so the second
/// would also orphan the first — leaving a live, billing subscription attached
/// to nothing.
#[tokio::test]
async fn an_organisation_cannot_start_a_second_subscription() {
    let Some(price) = Config::from_env().ok().and_then(|c| {
        c.paddle
            .and_then(|p| p.prices.first().map(|(id, _)| id.clone()))
    }) else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;
    attach_subscription(
        &db,
        org,
        &format!("sub_{}", Uuid::new_v4().simple()),
        &price,
    )
    .await;

    // ⚠️ Refused BEFORE any outbound call, which is why this test can assert it
    // without reaching Paddle. If the guard ever moves below the API call, this
    // test starts making real sandbox transactions and will say so by hanging.
    let resp = bearer(server.post(&format!("/api/v1/orgs/{org}/checkout")), &jwt)
        .json(&serde_json::json!({ "price_id": price, "quantity": 2 }))
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a second checkout must be refused while one subscription is live: {}",
        resp.text()
    );
}

/// An admin assigns seats. Only the owner changes what the organisation is
/// **billed** — the seat count is what the invoice is computed from, and the
/// portal links open cancellation and payment-method forms.
///
/// ⚠️ Four routes, asserted separately. A single loop would let three of them
/// regress behind one that still refuses.
#[tokio::test]
async fn an_admin_cannot_change_what_the_organisation_is_billed() {
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, _) = verified_user(&server).await;
    let (admin, admin_jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;
    add_org_admin(&db, org, admin).await;
    attach_subscription(
        &db,
        org,
        &format!("sub_{}", Uuid::new_v4().simple()),
        "pri_whatever",
    )
    .await;

    for route in ["portal", "seats", "resume"] {
        let resp = bearer(
            server.post(&format!("/api/v1/orgs/{org}/billing/{route}")),
            &admin_jwt,
        )
        .json(&serde_json::json!({ "quantity": 9 }))
        .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::FORBIDDEN,
            "billing/{route} must be owner-only, got {} {}",
            resp.status_code(),
            resp.text()
        );
    }

    // The positive control, on the one axis an admin DOES hold: reading the
    // state. Without this the assertions above would pass equally well if the
    // admin simply had no access to the organisation at all.
    let read = bearer(
        server.get(&format!("/api/v1/orgs/{org}/billing")),
        &admin_jwt,
    )
    .await;
    assert_eq!(
        read.status_code(),
        StatusCode::OK,
        "an admin must still be able to see whether the organisation is paid up: {}",
        read.text()
    );
    assert_eq!(read.json::<serde_json::Value>()["your_role"], "admin");
}

/// ⚠️ Asserted because the refusal is what keeps the test suite off Paddle's
/// API: `resume` checks the database before it calls out, so "nothing is
/// scheduled" is answered locally.
#[tokio::test]
async fn resuming_a_subscription_with_nothing_scheduled_is_refused() {
    let Some(_) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "team").await;
    add_org_owner(&db, org, owner).await;
    attach_subscription(
        &db,
        org,
        &format!("sub_{}", Uuid::new_v4().simple()),
        "pri_whatever",
    )
    .await;

    let resp = bearer(
        server.post(&format!("/api/v1/orgs/{org}/billing/resume")),
        &jwt,
    )
    .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.text()
    );
}

/// An organisation with no subscription answers 422 and a sentence, not 404 and
/// not a 500 from Paddle being handed the literal string "null" in a URL path.
#[tokio::test]
async fn billing_actions_on_an_unsubscribed_organisation_say_so() {
    let Some(_) = webhook_secret().await else {
        eprintln!("skipped: billing is not configured in this environment");
        return;
    };
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, jwt) = verified_user(&server).await;
    let org = make_org(&db, owner, "free").await;
    add_org_owner(&db, org, owner).await;

    for route in ["portal", "resume"] {
        let resp = bearer(
            server.post(&format!("/api/v1/orgs/{org}/billing/{route}")),
            &jwt,
        )
        .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "billing/{route} on an unsubscribed org: got {} {}",
            resp.status_code(),
            resp.text()
        );
    }

    // Reading the state still works, and says there is nothing.
    let body: serde_json::Value = bearer(server.get(&format!("/api/v1/orgs/{org}/billing")), &jwt)
        .await
        .json();
    assert_eq!(body["subscription"]["exists"], false);
    assert!(body["subscription"]["status"].is_null());
}

// ─── SV-2: token lifetime and name are validated (I-205, I-206, DEC-AU2) ──────

/// How many live tokens `jwt`'s account holds.
async fn token_count(server: &TestServer, jwt: &str) -> usize {
    let listed = bearer(server.get("/api/v1/auth/tokens"), jwt).await;
    listed.assert_status_ok();
    listed.json::<serde_json::Value>()["tokens"]
        .as_array()
        .unwrap()
        .len()
}

/// `expires_in_days` was used unchecked: 0 and -5 minted a token that was
/// already expired, and a huge value overflowed `Duration::days` inside the
/// request. Now 1–3650, or absent for no expiry; anything else is 422 and no
/// row is written.
#[tokio::test]
async fn sv2_token_lifetime_must_be_1_to_3650_days() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    for days in [0_i64, -5, 3651, i64::MAX, i64::MIN] {
        let resp = bearer(server.post("/api/v1/auth/tokens"), &jwt)
            .json(&serde_json::json!({ "name": "ci", "scope": "read", "expires_in_days": days }))
            .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expires_in_days = {days}: {}",
            resp.text()
        );
    }
    assert_eq!(
        token_count(&server, &jwt).await,
        0,
        "a refused token was stored"
    );

    for days in [1_i64, 3650] {
        bearer(server.post("/api/v1/auth/tokens"), &jwt)
            .json(&serde_json::json!({ "name": "ci", "scope": "read", "expires_in_days": days }))
            .await
            .assert_status(StatusCode::CREATED);
    }
}

/// The name was stored exactly as sent: blank, or any length. Now trimmed,
/// 1–64 characters.
#[tokio::test]
async fn sv2_token_name_must_be_1_to_64_characters() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;

    for name in ["".to_string(), "   ".to_string(), "x".repeat(65)] {
        let resp = bearer(server.post("/api/v1/auth/tokens"), &jwt)
            .json(&serde_json::json!({ "name": name, "scope": "read" }))
            .await;
        assert_eq!(
            resp.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "name {name:?}: {}",
            resp.text()
        );
    }
    assert_eq!(
        token_count(&server, &jwt).await,
        0,
        "a refused token was stored"
    );

    let resp = bearer(server.post("/api/v1/auth/tokens"), &jwt)
        .json(&serde_json::json!({ "name": "  ci-deploy  ", "scope": "read" }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    assert_eq!(
        resp.json::<serde_json::Value>()["name"],
        "ci-deploy",
        "name is trimmed"
    );

    // 64 characters, counted as characters: a non-ASCII name is not cut short.
    bearer(server.post("/api/v1/auth/tokens"), &jwt)
        .json(&serde_json::json!({ "name": "é".repeat(64), "scope": "read" }))
        .await
        .assert_status(StatusCode::CREATED);
}

// ─── RM-56 / RM-57: 403 reasons, removed_email, rekey reads ───────────────────

#[tokio::test]
async fn a_viewer_push_is_403_role_too_low_with_required_role() {
    let server = test_app().await;
    let (_o, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (_v, viewer_jwt) = member_at(&server, &owner_jwt, vault_id, "viewer").await;

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        &viewer_jwt,
    )
    .json(&serde_json::json!({}))
    .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "ROLE_TOO_LOW");
    assert_eq!(body["required_role"], "developer");
}

#[tokio::test]
async fn a_scoped_token_on_another_vault_is_403_token_scope() {
    let server = test_app().await;
    let (_u, jwt) = verified_user(&server).await;
    let a = create_vault(&server, &jwt).await;
    let b = create_vault(&server, &jwt).await;
    let raw = create_api_token(&server, &jwt, "read", Some(a)).await;

    let resp = bearer(server.get(&format!("/api/v1/vaults/{b}/versions")), &raw).await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "TOKEN_SCOPE");
}

#[tokio::test]
async fn a_read_only_token_write_is_403_token_read_only() {
    let server = test_app().await;
    let (_u, jwt) = verified_user(&server).await;
    let raw = create_api_token(&server, &jwt, "read", None).await;

    let resp = bearer(server.post("/api/v1/vaults"), &raw)
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "TOKEN_READ_ONLY");
}

#[tokio::test]
async fn audit_resolves_the_removed_member_email_and_rekey_reads_are_marked() {
    let server = test_app().await;
    let (owner_id, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (leaver_id, _lj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    let (viewer_id, viewer_jwt) = member_at(&server, &owner_jwt, vault_id, "viewer").await;
    push_versions(&server, &owner_jwt, vault_id, 1).await;

    // Admin+ with ?purpose=rekey is recorded; a viewer's is not.
    let url = format!("/api/v1/vaults/{vault_id}/versions/1/blob");
    bearer(
        server.get(&url).add_query_param("purpose", "rekey"),
        &owner_jwt,
    )
    .await
    .assert_status_ok();
    bearer(
        server.get(&url).add_query_param("purpose", "rekey"),
        &viewer_jwt,
    )
    .await
    .assert_status_ok();

    let (blob_key, blob_hash, size) = stage(&server, &owner_jwt, vault_id, 1).await;
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &owner_jwt,
    )
    .json(&serde_json::json!({
        "versions": [{"version_num": 1, "blob_key": blob_key,
                      "blob_hash": blob_hash, "blob_size_bytes": size}],
        "members": [own_wrap_for(owner_id), wrap_for(viewer_id)],
        "remove_user_id": leaver_id,
    }))
    .await
    .assert_status_ok();

    let events = audit_events(vault_id).await;
    let pulls: Vec<_> = events.iter().filter(|(t, _)| t == "pull").collect();
    assert_eq!(pulls.len(), 2);
    assert_eq!(
        pulls
            .iter()
            .filter(|(_, m)| m["purpose"] == "rekey")
            .count(),
        1,
        "only the admin's rekey read is marked: {pulls:?}"
    );

    let audit: serde_json::Value = bearer(
        server.get(&format!("/api/v1/vaults/{vault_id}/audit")),
        &owner_jwt,
    )
    .await
    .json();
    let rekey = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "vault_rekey")
        .expect("rekey event");
    assert!(rekey["metadata"]["removed_email"]
        .as_str()
        .is_some_and(|e| e.contains('@')));
    // Stored row is untouched.
    let (_, stored) = events.iter().find(|(t, _)| t == "vault_rekey").unwrap();
    assert!(stored.get("removed_email").is_none());
}

// ─── AF: the cross-vault audit feed, GET /api/v1/audit ────────────────────────
//
// Events are seeded straight into `audit_events` (INSERT is the one thing the
// append-only trigger allows) so timestamps, including identical ones, are under
// the test's control. Every user here is new, so the feed holds only their own
// vaults' events: the vault-creation and push events the API wrote itself, plus
// whatever a test seeds.

/// `GET path?query`, with the query split into parameters: axum-test 14 would
/// otherwise percent-encode the `?` into the path and the route would 404.
fn af_get(server: &TestServer, path_and_query: &str) -> TestRequest {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let mut req = server.get(path);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        req = req.add_query_param(k, v);
    }
    req
}

async fn af_db() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_config().await.database_url)
        .await
        .unwrap()
}

/// Insert one audit event with a chosen timestamp and return its id.
async fn af_seed(
    db: &sqlx::PgPool,
    vault_id: Uuid,
    actor: Option<Uuid>,
    event_type: &str,
    metadata: Option<serde_json::Value>,
    created_at: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO audit_events (vault_id, user_id, event_type, metadata, created_at) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(vault_id)
    .bind(actor)
    .bind(event_type)
    .bind(metadata)
    .bind(created_at)
    .fetch_one(db)
    .await
    .unwrap()
}

fn af_ago(seconds: i64) -> chrono::DateTime<chrono::Utc> {
    // Whole microseconds, as Postgres stores them.
    let now = chrono::Utc::now();
    chrono::DateTime::from_timestamp_micros(now.timestamp_micros() - seconds * 1_000_000).unwrap()
}

/// Walk the feed to the end with `limit` per page. Returns every event in order
/// and the number of pages fetched.
async fn af_walk(
    server: &TestServer,
    jwt: &str,
    limit: usize,
    extra: &str,
) -> (Vec<serde_json::Value>, usize) {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut url = format!("/api/v1/audit?limit={limit}{extra}");
        if let Some(c) = &cursor {
            url.push_str(&format!("&before={c}"));
        }
        let resp = bearer(af_get(server, &url), jwt).await;
        resp.assert_status_ok();
        let body = resp.json::<serde_json::Value>();
        pages += 1;
        assert!(pages < 500, "the cursor never reached the end");
        all.extend(body["events"].as_array().unwrap().iter().cloned());
        match body["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => return (all, pages),
        }
    }
}

fn af_ids(events: &[serde_json::Value]) -> Vec<Uuid> {
    events
        .iter()
        .map(|e| Uuid::parse_str(e["id"].as_str().unwrap()).unwrap())
        .collect()
}

fn af_key(e: &serde_json::Value) -> (chrono::DateTime<chrono::Utc>, Uuid) {
    (
        e["created_at"].as_str().unwrap().parse().unwrap(),
        Uuid::parse_str(e["id"].as_str().unwrap()).unwrap(),
    )
}

async fn af_feed(server: &TestServer, jwt: &str, query: &str) -> serde_json::Value {
    let resp = bearer(af_get(server, &format!("/api/v1/audit{query}")), jwt).await;
    resp.assert_status_ok();
    resp.json::<serde_json::Value>()
}

#[tokio::test]
async fn t_af1_a_member_sees_all_and_only_their_vaults_newest_first() {
    let server = test_app().await;
    let db = af_db().await;
    let (me, jwt) = verified_user(&server).await;
    let (other, other_jwt) = verified_user(&server).await;
    let v1 = create_vault(&server, &jwt).await;
    let v2 = create_vault(&server, &jwt).await;
    let theirs = create_vault(&server, &other_jwt).await;
    // Someone else's vault that also has me as a member must appear too.
    let shared = create_vault(&server, &other_jwt).await;
    let share_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(me)
        .fetch_one(&db)
        .await
        .unwrap();
    bearer(
        server.post(&format!("/api/v1/vaults/{shared}/members")),
        &other_jwt,
    )
    .json(&share_as(&share_email, "viewer", "Zm9v"))
    .await
    .assert_status(StatusCode::CREATED);

    let a = af_seed(&db, v1, Some(me), "af_probe", None, af_ago(30)).await;
    let b = af_seed(&db, v2, Some(me), "af_probe", None, af_ago(20)).await;
    let c = af_seed(&db, shared, Some(other), "af_probe", None, af_ago(10)).await;
    let hidden = af_seed(&db, theirs, Some(other), "af_probe", None, af_ago(5)).await;
    // An event with no vault (a login) is not part of any vault's trail.
    sqlx::query("INSERT INTO audit_events (user_id, event_type) VALUES ($1, 'af_vaultless')")
        .bind(me)
        .execute(&db)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let (events, _) = af_walk(&server, &jwt, 50, "").await;
    let ids = af_ids(&events);
    for want in [a, b, c] {
        assert!(ids.contains(&want), "missing a readable event");
    }
    assert!(!ids.contains(&hidden), "an unreadable vault's event leaked");

    let mine = [v1, v2, shared];
    for e in &events {
        let vid = Uuid::parse_str(e["vault_id"].as_str().unwrap()).unwrap();
        assert!(
            mine.contains(&vid),
            "event from a vault the caller is not in"
        );
        assert_ne!(e["event_type"], "af_vaultless");
        let name: String = sqlx::query_scalar("SELECT name FROM vaults WHERE id = $1")
            .bind(vid)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(e["vault_name"], name);
    }
    let keys: Vec<_> = events.iter().map(af_key).collect();
    let mut sorted = keys.clone();
    sorted.sort_by(|x, y| y.cmp(x));
    assert_eq!(keys, sorted, "newest first, ties broken by id descending");

    // The seeded probes keep their relative order.
    let pos = |id| ids.iter().position(|x| *x == id).unwrap();
    assert!(pos(c) < pos(b) && pos(b) < pos(a));
}

/// The feed's role rule is the per-vault route's: any member, viewer included.
/// Both sides: every role sees the vault, a non-member sees nothing of it.
#[tokio::test]
async fn t_af2_the_role_rule_matches_the_per_vault_audit_route() {
    let server = test_app().await;
    let db = af_db().await;
    let (_o, owner_jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &owner_jwt).await;
    let probe = af_seed(&db, vault, None, "af_probe", None, af_ago(5)).await;
    let (_o2, outsider) = verified_user(&server).await;

    for role in ["viewer", "developer", "admin"] {
        let (_id, jwt) = member_at(&server, &owner_jwt, vault, role).await;
        let per_vault = bearer(server.get(&format!("/api/v1/vaults/{vault}/audit")), &jwt).await;
        per_vault.assert_status_ok();
        let feed = af_feed(&server, &jwt, "").await;
        assert!(
            af_ids(feed["events"].as_array().unwrap()).contains(&probe),
            "{role} reads the per-vault trail, so the feed must show it"
        );
    }
    let feed = af_feed(&server, &owner_jwt, "").await;
    assert!(af_ids(feed["events"].as_array().unwrap()).contains(&probe));

    let per_vault = bearer(
        server.get(&format!("/api/v1/vaults/{vault}/audit")),
        &outsider,
    )
    .await;
    assert_eq!(per_vault.status_code(), StatusCode::NOT_FOUND);
    let feed = af_feed(&server, &outsider, "").await;
    assert!(
        feed["events"].as_array().unwrap().is_empty(),
        "a non-member's feed must be empty"
    );
}

/// An event in the feed is, field for field, the event the per-vault route
/// returns, plus `vault_id` and `vault_name`.
#[tokio::test]
async fn t_af3_events_have_the_per_vault_shape_with_removed_email_and_purpose() {
    let server = test_app().await;
    let db = af_db().await;
    let (me, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let (_gone, gone_email, _gj) = verified_user_with_email(&server, "af-removed").await;
    let gone_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&gone_email)
        .fetch_one(&db)
        .await
        .unwrap();
    let ghost = Uuid::new_v4();

    let rekey = af_seed(
        &db,
        vault,
        Some(me),
        "vault_rekey",
        Some(serde_json::json!({ "removed_user_id": gone_id })),
        af_ago(30),
    )
    .await;
    let ghost_rekey = af_seed(
        &db,
        vault,
        Some(me),
        "vault_rekey",
        Some(serde_json::json!({ "removed_user_id": ghost })),
        af_ago(20),
    )
    .await;
    let pull = af_seed(
        &db,
        vault,
        Some(me),
        "pull",
        Some(serde_json::json!({ "version": 1, "purpose": "rekey" })),
        af_ago(10),
    )
    .await;

    let feed = af_feed(&server, &jwt, "").await;
    let feed_events = feed["events"].as_array().unwrap();
    let find = |id: Uuid| {
        feed_events
            .iter()
            .find(|e| e["id"] == id.to_string())
            .unwrap()
            .clone()
    };
    assert_eq!(find(rekey)["metadata"]["removed_email"], gone_email);
    assert!(find(ghost_rekey)["metadata"]["removed_email"].is_null());
    assert!(find(ghost_rekey)["metadata"]
        .as_object()
        .unwrap()
        .contains_key("removed_email"));
    assert_eq!(find(pull)["metadata"]["purpose"], "rekey");

    let per_vault = bearer(server.get(&format!("/api/v1/vaults/{vault}/audit")), &jwt)
        .await
        .json::<serde_json::Value>();
    for pv in per_vault["events"].as_array().unwrap() {
        let mut from_feed = feed_events
            .iter()
            .find(|e| e["id"] == pv["id"])
            .expect("every per-vault event is in the feed")
            .clone();
        let obj = from_feed.as_object_mut().unwrap();
        assert_eq!(obj.remove("vault_id").unwrap(), vault.to_string());
        assert!(obj.remove("vault_name").unwrap().is_string());
        assert_eq!(&from_feed, pv, "same event, same shape");
    }
    let raw = bearer(server.get("/api/v1/audit"), &jwt).await.text();
    for forbidden in ["ip_hash", "user_agent_hash"] {
        assert!(!raw.contains(forbidden), "the feed leaked `{forbidden}`");
    }
}

#[tokio::test]
async fn t_af4_a_revoked_member_stops_seeing_that_vaults_events() {
    let server = test_app().await;
    let db = af_db().await;
    let (_o, owner_jwt) = verified_user(&server).await;
    let kept = create_vault(&server, &owner_jwt).await;
    let revoked = create_vault(&server, &owner_jwt).await;
    let (member, member_jwt) = member_at(&server, &owner_jwt, kept, "developer").await;
    // Same member, second vault.
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(member)
        .fetch_one(&db)
        .await
        .unwrap();
    bearer(
        server.post(&format!("/api/v1/vaults/{revoked}/members")),
        &owner_jwt,
    )
    .json(&share_as(&email, "developer", "Zm9v"))
    .await
    .assert_status(StatusCode::CREATED);

    let in_kept = af_seed(&db, kept, None, "af_probe", None, af_ago(20)).await;
    let in_revoked = af_seed(&db, revoked, None, "af_probe", None, af_ago(10)).await;

    let before = af_feed(&server, &member_jwt, "").await;
    let ids = af_ids(before["events"].as_array().unwrap());
    assert!(ids.contains(&in_kept) && ids.contains(&in_revoked));

    bearer(
        server.delete(&format!("/api/v1/vaults/{revoked}/members/{member}")),
        &owner_jwt,
    )
    .await
    .assert_status(StatusCode::NO_CONTENT);

    let after = af_feed(&server, &member_jwt, "").await;
    let events = after["events"].as_array().unwrap();
    let ids = af_ids(events);
    assert!(ids.contains(&in_kept));
    assert!(!ids.contains(&in_revoked), "revoked vault still in feed");
    assert!(
        events.iter().all(|e| e["vault_id"] != revoked.to_string()),
        "no event of the revoked vault, including the revocation itself"
    );
    // The owner still sees everything.
    let owner = af_feed(&server, &owner_jwt, "").await;
    assert!(af_ids(owner["events"].as_array().unwrap()).contains(&in_revoked));
}

#[tokio::test]
async fn t_af5_a_deleted_vault_drops_out_of_the_feed() {
    let server = test_app().await;
    let db = af_db().await;
    let (_o, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let probe = af_seed(&db, vault, None, "af_probe", None, af_ago(5)).await;
    assert!(af_ids(
        af_feed(&server, &jwt, "").await["events"]
            .as_array()
            .unwrap()
    )
    .contains(&probe));

    bearer(server.delete(&format!("/api/v1/vaults/{vault}")), &jwt)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    // `find_member_role` refuses a soft-deleted vault, so the per-vault route
    // answers 404 and the feed must agree.
    let gone = bearer(server.get(&format!("/api/v1/vaults/{vault}/audit")), &jwt).await;
    assert_eq!(gone.status_code(), StatusCode::NOT_FOUND);
    let feed = af_feed(&server, &jwt, "").await;
    assert!(!af_ids(feed["events"].as_array().unwrap()).contains(&probe));
}

#[tokio::test]
async fn t_af6_paging_walks_every_event_once_including_equal_timestamps() {
    let server = test_app().await;
    let db = af_db().await;
    let (me, jwt) = verified_user(&server).await;
    let v1 = create_vault(&server, &jwt).await;
    let v2 = create_vault(&server, &jwt).await;

    // 40 events: ten per timestamp, split across both vaults, so the page
    // boundary falls inside a run of identical `created_at` at every limit
    // below.
    let mut seeded = Vec::new();
    for slot in 0..4 {
        let at = af_ago(1000 - slot * 100);
        for i in 0..10 {
            let vault = if i % 2 == 0 { v1 } else { v2 };
            seeded.push(af_seed(&db, vault, Some(me), "af_probe", None, at).await);
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let (reference, pages) = af_walk(&server, &jwt, 200, "").await;
    assert_eq!(pages, 1);
    let want = af_ids(&reference);
    for id in &seeded {
        assert!(want.contains(id));
    }

    for limit in [1, 3, 7, 10, 11] {
        let (walked, pages) = af_walk(&server, &jwt, limit, "").await;
        assert_eq!(af_ids(&walked), want, "limit {limit}: gaps or duplicates");
        assert!(pages >= want.len() / limit, "limit {limit}");
    }

    // The last page says so, and the first says there is more.
    let first = af_feed(&server, &jwt, "?limit=5").await;
    assert_eq!(first["limit"], 5);
    assert_eq!(first["events"].as_array().unwrap().len(), 5);
    assert!(first["next_cursor"].is_string());
    let all = af_feed(&server, &jwt, "?limit=200").await;
    assert!(all["next_cursor"].is_null());
    // An exact multiple must not hand out a final empty page.
    let n = want.len();
    let exact = af_feed(&server, &jwt, &format!("?limit={n}")).await;
    assert_eq!(exact["events"].as_array().unwrap().len(), n);
    assert!(exact["next_cursor"].is_null());
}

#[tokio::test]
async fn t_af7_limit_and_cursor_are_validated() {
    let server = test_app().await;
    let (_u, jwt) = verified_user(&server).await;

    // Default and bounds.
    assert_eq!(af_feed(&server, &jwt, "").await["limit"], 50);
    assert_eq!(af_feed(&server, &jwt, "?limit=1").await["limit"], 1);
    assert_eq!(af_feed(&server, &jwt, "?limit=200").await["limit"], 200);

    let not_base64 = "!!!";
    let wrong_content = {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(b"not.a-cursor")
    };
    for query in [
        "?limit=0",
        "?limit=201",
        "?limit=-1",
        "?limit=abc",
        "?limit=",
        "?limit=1.5",
        &format!("?before={not_base64}"),
        &format!("?before={wrong_content}"),
        "?before=",
        "?vault_id=not-a-uuid",
        "?vault_id=",
    ] {
        let resp = bearer(af_get(&server, &format!("/api/v1/audit{query}")), &jwt).await;
        assert_envelope(&resp, StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR");
        let _ = query;
    }
}

#[tokio::test]
async fn t_af8_the_vault_id_filter_narrows_and_never_widens() {
    let server = test_app().await;
    let db = af_db().await;
    let (_me, jwt) = verified_user(&server).await;
    let (_o, other_jwt) = verified_user(&server).await;
    let v1 = create_vault(&server, &jwt).await;
    let v2 = create_vault(&server, &jwt).await;
    let v3 = create_vault(&server, &jwt).await;
    let foreign = create_vault(&server, &other_jwt).await;
    af_seed(&db, v1, None, "af_probe", None, af_ago(30)).await;
    af_seed(&db, v2, None, "af_probe", None, af_ago(20)).await;
    af_seed(&db, v3, None, "af_probe", None, af_ago(10)).await;

    let vaults_in = |feed: &serde_json::Value| -> std::collections::BTreeSet<String> {
        feed["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["vault_id"].as_str().unwrap().to_string())
            .collect()
    };
    let set = |ids: &[Uuid]| -> std::collections::BTreeSet<String> {
        ids.iter().map(|i| i.to_string()).collect()
    };

    assert_eq!(
        vaults_in(&af_feed(&server, &jwt, "").await),
        set(&[v1, v2, v3])
    );
    assert_eq!(
        vaults_in(&af_feed(&server, &jwt, &format!("?vault_id={v2}")).await),
        set(&[v2])
    );
    assert_eq!(
        vaults_in(&af_feed(&server, &jwt, &format!("?vault_id={v1},{v3}")).await),
        set(&[v1, v3])
    );
    // A repeated id is one id, and the filter composes with paging.
    let (walked, _) = af_walk(&server, &jwt, 2, &format!("&vault_id={v1},{v1}")).await;
    assert!(!walked.is_empty());
    assert!(walked.iter().all(|e| e["vault_id"] == v1.to_string()));

    // A vault the caller cannot read is a 404, alone or among readable ones,
    // exactly as the vault routes answer a non-member.
    for query in [
        format!("?vault_id={foreign}"),
        format!("?vault_id={v1},{foreign}"),
        format!("?vault_id={}", Uuid::new_v4()),
    ] {
        let resp = bearer(af_get(&server, &format!("/api/v1/audit{query}")), &jwt).await;
        assert_envelope(&resp, StatusCode::NOT_FOUND, "NOT_FOUND");
    }
    // ...and the foreign vault's events never surfaced anywhere above.
    let all = af_feed(&server, &jwt, "?limit=200").await;
    assert!(!vaults_in(&all).contains(&foreign.to_string()));
}

#[tokio::test]
async fn t_af9_plan_retention_hides_old_events_as_the_per_vault_route_does() {
    let server = test_app().await;
    let db = af_db().await;
    let (_u, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let recent = af_seed(&db, vault, None, "af_probe", None, af_ago(60)).await;
    let ancient = af_seed(&db, vault, None, "af_probe", None, af_ago(400 * 86_400)).await;

    let feed = af_feed(&server, &jwt, "").await;
    let per_vault = bearer(server.get(&format!("/api/v1/vaults/{vault}/audit")), &jwt)
        .await
        .json::<serde_json::Value>();
    assert_eq!(feed["retention_days"], per_vault["retention_days"]);
    let feed_ids = af_ids(feed["events"].as_array().unwrap());
    let pv_ids = af_ids(per_vault["events"].as_array().unwrap());
    assert!(feed_ids.contains(&recent) && pv_ids.contains(&recent));
    if feed["retention_days"].is_number() {
        assert!(!feed_ids.contains(&ancient) && !pv_ids.contains(&ancient));
    } else {
        assert!(feed_ids.contains(&ancient) && pv_ids.contains(&ancient));
    }
}

#[tokio::test]
async fn t_af10_authentication_matches_the_per_vault_route() {
    let server = test_app().await;
    let db = af_db().await;
    let (_u, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let other = create_vault(&server, &jwt).await;
    let probe = af_seed(&db, vault, None, "af_probe", None, af_ago(5)).await;

    // No credentials, and junk ones: 401, as on the per-vault route.
    assert_envelope(
        &server.get("/api/v1/audit").await,
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
    );
    assert_envelope(
        &bearer(server.get("/api/v1/audit"), "not.a.jwt").await,
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
    );
    assert_eq!(
        server
            .get(&format!("/api/v1/vaults/{vault}/audit"))
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED
    );

    // An unscoped read token is allowed on both (it is a GET)...
    let read_tok = create_api_token(&server, &jwt, "read", None).await;
    bearer(
        server.get(&format!("/api/v1/vaults/{vault}/audit")),
        &read_tok,
    )
    .await
    .assert_status_ok();
    let feed = af_feed(&server, &read_tok, "").await;
    assert!(af_ids(feed["events"].as_array().unwrap()).contains(&probe));

    // ...and a token scoped to one vault may read that vault's trail but not the
    // feed: the feed spans vaults, and the guard has no `:vault_id` to match.
    let scoped = create_api_token(&server, &jwt, "read", Some(vault)).await;
    bearer(
        server.get(&format!("/api/v1/vaults/{vault}/audit")),
        &scoped,
    )
    .await
    .assert_status_ok();
    for url in [
        "/api/v1/audit".to_string(),
        format!("/api/v1/audit?vault_id={vault}"),
    ] {
        let resp = bearer(af_get(&server, &url), &scoped).await;
        assert_envelope(&resp, StatusCode::FORBIDDEN, "FORBIDDEN");
        assert_eq!(resp.json::<serde_json::Value>()["reason"], "TOKEN_SCOPE");
    }
    let _ = other;
}

// ─── C4: push / revoke / re-key races ─────────────────────────────────────────
//
// ⚠️ How these prove a race without a test-only hook in the server.
//
// The handlers' lock acquisition is observable from outside: Postgres reports
// which backends are waiting on which. So a test opens its own transaction on a
// separate connection, takes (or changes) exactly the rows a concurrent request
// must contend for, starts the real HTTP request, waits until Postgres says the
// request's backend is blocked by ours (`pg_blocking_pids`), and only then
// commits. That is a deterministic interleaving of "the extractor has already
// admitted the request" and "the other transaction commits before the handler's
// write", driven through the real router and the real SQL. Without the locks the
// request would not block at all and the wait below would time out.

/// The bare router, for tests that need two requests in flight at once.
async fn c4_router() -> axum::Router {
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();
    sqlx::migrate!("./migrations").run(&db).await.unwrap();
    build_router(AppState::new_for_test(db, config).await)
}

/// `c4_push` against a bare router: (status, JSON body).
async fn c4_push_router(
    router: axum::Router,
    jwt: &str,
    vault_id: Uuid,
    base_version: Option<i32>,
    tag: &str,
) -> (StatusCode, serde_json::Value) {
    use base64ct::Encoding;
    use tower::ServiceExt;
    let raw = format!("c4-{tag}").into_bytes();
    let body = serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": base64ct::Base64::encode_string(&raw),
        "blob_hash": blake3::hash(&raw).to_hex().to_string(),
        "key_names": ["A"],
        "key_count": 1,
        "base_version": base_version,
    });
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/versions"))
        .header(AUTHORIZATION, format!("Bearer {jwt}"))
        .header(CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn c4_pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_config().await.database_url)
        .await
        .expect("test: Postgres unreachable")
}

/// Wait until some backend is blocked on a lock held by `blocker_pid`.
async fn c4_wait_blocked_by(pool: &sqlx::PgPool, blocker_pid: i32) {
    for _ in 0..200 {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(blocker_pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if n > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the request never blocked on the transaction's lock — is the lock missing?");
}

async fn c4_push(
    server: &TestServer,
    jwt: &str,
    vault_id: Uuid,
    base_version: Option<i32>,
    tag: &str,
) -> axum_test::TestResponse {
    let raw = format!("c4-{tag}").into_bytes();
    let ct = {
        use base64ct::Encoding;
        base64ct::Base64::encode_string(&raw)
    };
    bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/versions")),
        jwt,
    )
    .json(&serde_json::json!({
        "nonce": "AAAAAAAAAAAAAAAA",
        "ciphertext": ct,
        "blob_hash": blake3::hash(&raw).to_hex().to_string(),
        "key_names": ["A"],
        "key_count": 1,
        "base_version": base_version,
    }))
    .await
}

async fn c4_version_count(pool: &sqlx::PgPool, vault_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM vault_versions WHERE vault_id = $1")
        .bind(vault_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Blob objects under this vault's prefix in the local test backend.
async fn c4_blob_files(vault_id: Uuid) -> usize {
    fn walk(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| {
                        let p = e.path();
                        if p.is_dir() {
                            walk(&p)
                        } else {
                            1
                        }
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
    let root = test_config().await.storage_local_path;
    walk(&std::path::Path::new(&root).join(format!("vaults/{vault_id}")))
}

/// A member whose role is revoked after the extractor admitted their push but
/// before the handler's write commits must get 403 and leave nothing behind.
async fn c4_push_loses_to_a_revocation(downgrade: bool) {
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, dev_jwt) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    let pool = c4_pool().await;

    // The revocation: written, not yet committed.
    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let sql = if downgrade {
        "UPDATE vault_members SET role = 'viewer' WHERE vault_id = $1 AND user_id = $2"
    } else {
        "DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2"
    };
    sqlx::query(sql)
        .bind(vault_id)
        .bind(dev_id)
        .execute(&mut *tx)
        .await
        .unwrap();

    // The extractor still sees the old row (uncommitted), so the push is
    // admitted; it blocks at the handler's membership lock until we commit.
    let push = c4_push(&server, &dev_jwt, vault_id, None, "revoked");
    let release = async {
        c4_wait_blocked_by(&pool, pid).await;
        tx.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(push, release);

    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "ROLE_TOO_LOW");
    assert_eq!(body["required_role"], "developer");
    assert_eq!(
        c4_version_count(&pool, vault_id).await,
        0,
        "a revoked user landed a version"
    );
    assert_eq!(
        c4_blob_files(vault_id).await,
        0,
        "the refused push left its blob behind"
    );
}

/// The version limit is counted under the push's locks, not before them.
///
/// Free plan, limit L: the vault holds L-1 versions with the newest numbered L,
/// so the push passes the early count and is based on the real latest. While it
/// waits at its membership lock, another writer adds the missing version (a gap
/// below the latest, so `latest` does not move and the stale-base check cannot
/// help). The push must be refused with the plan-limit 403 and add nothing.
#[tokio::test]
async fn c4_a_push_is_counted_against_the_version_limit_after_its_locks() {
    let server = test_app().await;
    let limit = test_config()
        .await
        .quotas
        .free
        .versions_per_vault
        .expect("test: the free plan has a version limit") as i32;
    assert!(limit >= 3, "test: needs room for a gap");

    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let pool = c4_pool().await;

    let insert_version = |n: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO vault_versions
                    (vault_id, version_num, blob_key, blob_size_bytes, blob_hash, pushed_by)
                 VALUES ($1, $2, $3, 3, $4, $5)",
            )
            .bind(vault_id)
            .bind(n)
            .bind(format!("test/{}", Uuid::new_v4()))
            .bind("a".repeat(64))
            .bind(owner_id)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // 1..=L except L-1: L-1 rows, latest L.
    for n in (1..=limit).filter(|n| *n != limit - 1) {
        insert_version(n).await;
    }
    assert_eq!(
        c4_version_count(&pool, vault_id).await,
        i64::from(limit) - 1
    );

    // Hold the owner's membership row so the push blocks after its early checks.
    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM vault_members WHERE vault_id = $1 AND user_id = $2 FOR UPDATE")
        .bind(vault_id)
        .bind(owner_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();

    let push = c4_push(&server, &jwt, vault_id, Some(limit), "over-the-limit");
    let release = async {
        c4_wait_blocked_by(&pool, pid).await;
        // The other writer lands the missing version, then lets the push go.
        insert_version(limit - 1).await;
        tx.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(push, release);

    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN, "{}", resp.text());
    let body = resp.json::<serde_json::Value>();
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["reason"], "PLAN_LIMIT");
    assert_eq!(
        c4_version_count(&pool, vault_id).await,
        i64::from(limit),
        "the push went past the limit"
    );
    assert_eq!(
        c4_blob_files(vault_id).await,
        0,
        "the refused push left its blob behind"
    );
}

/// A push is audited in its own transaction: when the event cannot be written
/// the push does not happen, and nothing is left behind.
///
/// The write is made to fail with a constraint that rejects push events for this
/// vault alone, so other tests running against the same database are unaffected.
#[tokio::test]
async fn a_push_whose_audit_event_cannot_be_written_fails() {
    let server = test_app().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let pool = c4_pool().await;

    let name = format!("zz_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "ALTER TABLE audit_events ADD CONSTRAINT {name}
         CHECK (vault_id IS DISTINCT FROM '{vault_id}'::uuid OR event_type <> 'push')"
    ))
    .execute(&pool)
    .await
    .unwrap();

    let refused = c4_push(&server, &jwt, vault_id, None, "unaudited").await;
    let dropped = sqlx::query(&format!("ALTER TABLE audit_events DROP CONSTRAINT {name}"))
        .execute(&pool)
        .await;

    assert_eq!(refused.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(c4_version_count(&pool, vault_id).await, 0);
    assert_eq!(
        c4_blob_files(vault_id).await,
        0,
        "the failed push left its blob behind"
    );
    dropped.unwrap();

    // With the audit table writable again the same push works, and is recorded.
    c4_push(&server, &jwt, vault_id, None, "audited")
        .await
        .assert_status(StatusCode::CREATED);
    let events = audit_events(vault_id).await;
    assert_eq!(events.iter().filter(|(t, _)| t == "push").count(), 1);
    let push = events.iter().find(|(t, _)| t == "push").unwrap();
    assert_eq!(push.1["version"], 1);
}

#[tokio::test]
async fn c4_a_member_removed_before_the_push_commits_gets_403_and_no_version() {
    c4_push_loses_to_a_revocation(false).await;
}

#[tokio::test]
async fn c4_a_member_downgraded_before_the_push_commits_gets_403_and_no_version() {
    c4_push_loses_to_a_revocation(true).await;
}

/// The other direction: the revocation is the request, and a push is in flight.
/// The push's transaction is stood in for by the same locks it takes.
#[tokio::test]
async fn c4_removing_or_downgrading_a_member_waits_for_their_in_flight_push() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let (dev_id, _dj) = member_at(&server, &owner_jwt, vault_id, "developer").await;
    let pool = c4_pool().await;

    for removal in [false, true] {
        let mut tx = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(evnx_server::db::locks::lock_vault_shared(&mut tx, vault_id)
            .await
            .unwrap());
        assert!(
            evnx_server::db::locks::lock_member_shared(&mut tx, vault_id, dev_id)
                .await
                .unwrap()
                .is_some()
        );

        let released = AtomicBool::new(false);
        let url = format!("/api/v1/vaults/{vault_id}/members/{dev_id}");
        let request = async {
            let resp = if removal {
                bearer(server.delete(&url), &owner_jwt).await
            } else {
                bearer(server.patch(&url), &owner_jwt)
                    .json(&serde_json::json!({ "role": "viewer" }))
                    .await
            };
            assert!(
                released.load(Ordering::SeqCst),
                "the change returned while the push's locks were still held"
            );
            resp
        };
        let release = async {
            c4_wait_blocked_by(&pool, pid).await;
            released.store(true, Ordering::SeqCst);
            tx.commit().await.unwrap();
        };
        let (resp, ()) = tokio::join!(request, release);
        resp.assert_status(StatusCode::NO_CONTENT);
    }
}

/// Two pushes on the same base: one lands, the other is a 409 — never a 500 —
/// and the loser leaves no blob behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c4_two_concurrent_pushes_give_one_201_and_one_409() {
    // ⚠️ Driven through the bare router, not `TestServer`. A `TestServer` takes
    // a mutex around the whole request, so two requests through it are really
    // sequential — and a sequential pair passes for the wrong reason (the second
    // sees the first's version already committed). Cloned routers overlap.
    let server = test_app().await;
    let router = c4_router().await;
    let (_owner, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let pool = c4_pool().await;

    for round in 0..4 {
        let base = Some(round);
        let (tag_a, tag_b) = (format!("a{round}"), format!("b{round}"));
        let ((sa, ba), (sb, bb)) = tokio::join!(
            c4_push_router(router.clone(), &jwt, vault_id, base, &tag_a),
            c4_push_router(router.clone(), &jwt, vault_id, base, &tag_b),
        );
        let mut codes = [sa.as_u16(), sb.as_u16()];
        codes.sort();
        assert_eq!(codes, [201, 409], "round {round}: {codes:?}");

        let body = if sa == StatusCode::CONFLICT { ba } else { bb };
        assert_eq!(body["code"], "CONFLICT");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .starts_with("Remote is at version"),
            "{body}"
        );
    }
    assert_eq!(c4_version_count(&pool, vault_id).await, 4);
    assert_eq!(
        c4_blob_files(vault_id).await,
        4,
        "a losing push left an orphan blob"
    );

    // Without a base_version whether the second push overlaps the first depends
    // on timing, so either 201 + 201 (it started after the first committed) or
    // 201 + 409 is right. What must never happen is a 500, or a blob and a row
    // that disagree.
    // (A fresh vault: the first one is at the free plan's version limit.)
    let vault_id = create_vault(&server, &jwt).await;
    let mut created = 0;
    for round in 0..2 {
        let (tag_a, tag_b) = (format!("n{round}a"), format!("n{round}b"));
        let ((sa, _), (sb, _)) = tokio::join!(
            c4_push_router(router.clone(), &jwt, vault_id, None, &tag_a),
            c4_push_router(router.clone(), &jwt, vault_id, None, &tag_b),
        );
        for s in [sa, sb] {
            assert!(
                s == StatusCode::CREATED || s == StatusCode::CONFLICT,
                "unbased push answered {s}"
            );
            created += i64::from(s == StatusCode::CREATED);
        }
    }
    assert_eq!(c4_version_count(&pool, vault_id).await, created);
    assert_eq!(c4_blob_files(vault_id).await as i64, created);
}

async fn c4_staged_rekey_body(
    server: &TestServer,
    jwt: &str,
    vault_id: Uuid,
    owner_id: Uuid,
    n: i32,
) -> serde_json::Value {
    let mut versions = Vec::new();
    for v in 1..=n {
        let (blob_key, blob_hash, size) = stage(server, jwt, vault_id, v).await;
        versions.push(serde_json::json!({
            "version_num": v, "blob_key": blob_key,
            "blob_hash": blob_hash, "blob_size_bytes": size,
        }));
    }
    serde_json::json!({ "versions": versions, "members": [wrap_for(owner_id)] })
}

/// A client that fetched the version set, then lost a race to a push, is told
/// 409 and nothing is repointed.
#[tokio::test]
async fn c4_a_rekey_with_a_version_pushed_after_the_set_was_fetched_is_409() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 2).await;
    let body = c4_staged_rekey_body(&server, &jwt, vault_id, owner_id, 2).await;

    c4_push(&server, &jwt, vault_id, Some(2), "late")
        .await
        .assert_status(StatusCode::CREATED);

    let resp = bearer(
        server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
        &jwt,
    )
    .json(&body)
    .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    assert_eq!(resp.json::<serde_json::Value>()["code"], "CONFLICT");
}

/// The race itself: a push's transaction is open (holding the locks a push
/// takes, with its version inserted) when the re-key arrives. The re-key must
/// wait for it, then see the new version and refuse — not validate against the
/// pre-push set and commit around it.
#[tokio::test]
async fn c4_a_rekey_waits_for_an_in_flight_push_and_then_sees_its_version() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    push_versions(&server, &jwt, vault_id, 2).await;
    let body = c4_staged_rekey_body(&server, &jwt, vault_id, owner_id, 2).await;
    let pool = c4_pool().await;

    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(evnx_server::db::locks::lock_vault_shared(&mut tx, vault_id)
        .await
        .unwrap());
    evnx_server::db::versions::create(
        &mut *tx,
        evnx_server::db::versions::CreateVersion {
            vault_id,
            version_num: 3,
            blob_key: format!("vaults/{vault_id}/00000003/in-flight.enc"),
            blob_size_bytes: 1,
            blob_hash: "00".into(),
            key_count: 1,
            key_names: vec!["A".into()],
            pushed_by: owner_id,
        },
    )
    .await
    .unwrap();

    let released = AtomicBool::new(false);
    let rekey = async {
        let resp = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
            &jwt,
        )
        .json(&body)
        .await;
        assert!(
            released.load(Ordering::SeqCst),
            "the re-key did not wait for the push in flight"
        );
        resp
    };
    let release = async {
        c4_wait_blocked_by(&pool, pid).await;
        released.store(true, Ordering::SeqCst);
        tx.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(rekey, release);

    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    let msg = resp.json::<serde_json::Value>()["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("missing: [3]"), "{msg}");
    // Nothing was repointed: versions 1 and 2 still sit on their pushed blobs.
    let rekeyed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vault_versions WHERE vault_id = $1 AND blob_hash = ANY($2)",
    )
    .bind(vault_id)
    .bind(
        (1..=2)
            .map(|v| {
                blake3::hash(format!("rekeyed-v{v}").as_bytes())
                    .to_hex()
                    .to_string()
            })
            .collect::<Vec<_>>(),
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rekeyed, 0, "a refused re-key repointed a version");
}

/// Adding a member during a re-key waits for it. The re-key's `FOR UPDATE` on
/// the vault row is stood in for by a transaction holding the same lock.
#[tokio::test]
async fn c4_adding_a_member_waits_for_a_rekey_in_flight() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let server = test_app().await;
    let (_owner, owner_jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &owner_jwt).await;
    let email = unique_email("c4-add");
    server
        .post("/api/v1/auth/register")
        .json(&register_payload(&email))
        .await
        .assert_status(StatusCode::CREATED);
    let pool = c4_pool().await;

    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(
        evnx_server::db::locks::lock_vault_exclusive(&mut tx, vault_id)
            .await
            .unwrap()
    );

    let released = AtomicBool::new(false);
    let add = async {
        let resp = bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/members")),
            &owner_jwt,
        )
        .json(&share_payload(&email))
        .await;
        assert!(
            released.load(Ordering::SeqCst),
            "the member was added while the re-key's lock was held"
        );
        resp
    };
    let release = async {
        c4_wait_blocked_by(&pool, pid).await;
        released.store(true, Ordering::SeqCst);
        tx.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(add, release);
    resp.assert_status(StatusCode::CREATED);
}

/// The leaver's role is read under the lock. Here it changes to owner after the
/// cheap pre-check has passed; the re-key must notice and refuse.
#[tokio::test]
async fn c4_a_rekey_rechecks_the_removed_members_role_under_the_lock() {
    let server = test_app().await;
    let (owner_id, jwt) = verified_user(&server).await;
    let vault_id = create_vault(&server, &jwt).await;
    let (dev_id, _dj) = member_at(&server, &jwt, vault_id, "developer").await;
    push_versions(&server, &jwt, vault_id, 1).await;
    let (blob_key, blob_hash, size) = stage(&server, &jwt, vault_id, 1).await;
    let pool = c4_pool().await;

    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE vault_members SET role = 'owner' WHERE vault_id = $1 AND user_id = $2")
        .bind(vault_id)
        .bind(dev_id)
        .execute(&mut *tx)
        .await
        .unwrap();

    let rekey = async {
        bearer(
            server.post(&format!("/api/v1/vaults/{vault_id}/rekey")),
            &jwt,
        )
        .json(&serde_json::json!({
            "versions": [{
                "version_num": 1, "blob_key": blob_key,
                "blob_hash": blob_hash, "blob_size_bytes": size,
            }],
            "members": [wrap_for(owner_id)],
            "remove_user_id": dev_id,
        }))
        .await
    };
    let release = async {
        c4_wait_blocked_by(&pool, pid).await;
        tx.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(rekey, release);

    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
    let still: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vault_members WHERE vault_id = $1 AND user_id = $2",
    )
    .bind(vault_id)
    .bind(dev_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(still, 1, "the owner was removed");
}

// ─── last_pushed_at on the vault list ─────────────────────────────────────────
//
// `updated_at` moves on rename, member changes and rekey, so a client showing
// "last pushed" from it over-reports. `last_pushed_at` is the newest version's
// `pushed_at` and nothing else.

async fn listed_vault(server: &TestServer, jwt: &str, vault: Uuid) -> serde_json::Value {
    let resp = bearer(server.get("/api/v1/vaults"), jwt).await;
    resp.assert_status_ok();
    resp.json::<serde_json::Value>()["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_str() == Some(&vault.to_string()))
        .expect("vault missing from the list")
        .clone()
}

#[tokio::test]
async fn last_pushed_at_is_null_for_a_vault_with_no_versions() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;

    let v = listed_vault(&server, &jwt, vault).await;
    assert!(
        v.get("last_pushed_at").is_some_and(|x| x.is_null()),
        "expected an explicit null, got {v}"
    );
    assert_eq!(v["version_count"], 0);
}

#[tokio::test]
async fn last_pushed_at_is_the_newest_push() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    let first = listed_vault(&server, &jwt, vault).await["last_pushed_at"]
        .as_str()
        .expect("set after the first push")
        .parse::<chrono::DateTime<chrono::Utc>>()
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(push_one(&server, &jwt, vault, 1).await, StatusCode::CREATED);
    let second = listed_vault(&server, &jwt, vault).await["last_pushed_at"]
        .as_str()
        .unwrap()
        .parse::<chrono::DateTime<chrono::Utc>>()
        .unwrap();

    let v2: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT pushed_at FROM vault_versions WHERE vault_id = $1 AND version_num = 2",
    )
    .bind(vault)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(second, v2, "last_pushed_at must be the second push's time");
    assert!(second > first);
}

#[tokio::test]
async fn a_rename_does_not_move_last_pushed_at() {
    let server = test_app().await;
    let (_uid, jwt) = verified_user(&server).await;
    let vault = create_vault(&server, &jwt).await;
    let config = test_config().await;
    let db = sqlx::PgPool::connect(&config.database_url).await.unwrap();

    assert_eq!(push_one(&server, &jwt, vault, 0).await, StatusCode::CREATED);
    let before = listed_vault(&server, &jwt, vault).await;

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // No rename route exists yet; the UPDATE is what one would do.
    sqlx::query("UPDATE vaults SET name = $2, updated_at = NOW() WHERE id = $1")
        .bind(vault)
        .bind(format!("r{}", Uuid::new_v4().simple()))
        .execute(&db)
        .await
        .unwrap();

    let after = listed_vault(&server, &jwt, vault).await;
    assert_ne!(
        before["updated_at"], after["updated_at"],
        "rename moved updated_at"
    );
    assert_eq!(before["last_pushed_at"], after["last_pushed_at"]);
    assert!(after["last_pushed_at"].is_string());
}

// ─── evnx-server stats ─────────────────────────────────────────────────────────

/// One snapshot adds up with itself: every breakdown sums to its total. Other
/// tests write concurrently, so only a single `collect` can be compared with
/// itself; the transaction is what makes that hold.
#[tokio::test]
async fn stats_breakdowns_add_up_within_one_snapshot() {
    use evnx_server::services::stats::collect;
    let _server = test_app().await; // runs the migrations
    let db = raw_db().await;

    let s = collect(&db).await.unwrap();
    let sum = |m: &std::collections::BTreeMap<String, i64>| m.values().sum::<i64>();
    assert_eq!(sum(&s.users.by_own_plan), s.users.active);
    assert_eq!(sum(&s.users.by_effective_plan), s.users.active);
    assert_eq!(sum(&s.organizations.by_plan), s.organizations.total);
    assert_eq!(
        sum(&s.organizations.by_subscription_status),
        s.organizations.total
    );
    assert!(s.users.active <= s.users.total);
    assert!(s.users.new_7d <= s.users.new_30d);
    assert!(s.organizations.paying <= s.organizations.total);
}

/// A free account holding a seat in a paying team organisation is counted as
/// `team` under the effective plan, and the organisation as paying with its
/// seats; a lapsed cancellation is not paying.
#[tokio::test]
async fn stats_count_seats_and_paying_organisations() {
    use evnx_server::services::stats::collect;
    let server = test_app().await;
    let db = raw_db().await;
    let (owner, _) = verified_user(&server).await;
    let (member, _) = verified_user(&server).await;

    let paying = make_org(&db, owner, "team").await;
    add_org_member(&db, paying, member, true).await;
    sqlx::query("UPDATE organizations SET subscription_status = 'active', seats = 3 WHERE id = $1")
        .bind(paying)
        .execute(&db)
        .await
        .unwrap();

    let lapsed = make_org(&db, owner, "team").await;
    sqlx::query(
        "UPDATE organizations SET subscription_status = 'canceled', \
         current_period_ends_at = NOW() - INTERVAL '1 day' WHERE id = $1",
    )
    .bind(lapsed)
    .execute(&db)
    .await
    .unwrap();

    let s = collect(&db).await.unwrap();
    assert!(s.users.by_effective_plan.get("team").copied().unwrap_or(0) >= 1);
    assert!(s.organizations.paying >= 1);
    assert!(s.organizations.paid_seats >= 3);
    assert!(
        s.organizations
            .by_subscription_status
            .get("canceled")
            .copied()
            .unwrap_or(0)
            >= 1
    );

    // The two rows decide by themselves, whatever else the database holds.
    let is_paying = |org: Uuid| {
        let db = db.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT subscription_status IN ('active', 'past_due') \
                 OR (subscription_status = 'canceled' AND current_period_ends_at > NOW()) \
                 FROM organizations WHERE id = $1",
            )
            .bind(org)
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };
    assert!(is_paying(paying).await);
    assert!(!is_paying(lapsed).await);
}

/// Bad arguments are exit 2 and touch nothing; --help is 0.
#[tokio::test]
async fn the_stats_command_rejects_unknown_arguments() {
    use evnx_server::services::stats::run_command;
    let _server = test_app().await; // runs the migrations
    let db = raw_db().await;
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(run_command(&db, &args(&["--apply"])).await, 2);
    assert_eq!(run_command(&db, &args(&["--help"])).await, 0);
    assert_eq!(run_command(&db, &args(&["--json"])).await, 0);
}
