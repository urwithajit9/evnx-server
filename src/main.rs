// src/main.rs

//! Binary entry point. All application logic lives in the library
//! (`src/lib.rs`) so integration tests can exercise it; this file only wires
//! configuration to live infrastructure and serves the router.

use std::net::SocketAddr;

use evnx_server::config::Config;
use evnx_server::services::cache::CacheService;
use evnx_server::services::email::EmailService;
use evnx_server::services::jwt::JwtService;
use evnx_server::services::storage::StorageService;
use evnx_server::{build_router, AppState};

#[tokio::main]
async fn main() {
    // `evnx-server <admin command>` (below) prints its report on stdout, so its
    // log lines go to stderr: `evnx-server stats --json | jq` must read only
    // JSON. The server itself keeps logging to stdout, where hosts expect it.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let admin_command = matches!(
        args.first().map(String::as_str),
        Some("stats" | "sweep-blobs")
    );

    // Logging first — before anything that might need to report a failure.
    // RUST_LOG=evnx_server=debug,tower_http=debug controls verbosity.
    let logging = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::from_env("RUST_LOG")
            .add_directive("evnx_server=info".parse().unwrap()),
    );
    if admin_command {
        logging.with_writer(std::io::stderr).init();
    } else {
        logging.init();
    }

    tracing::info!("🚀 evnx-server starting up");

    // Fails fast and lists every missing variable, not just the first.
    let config = Config::from_env().unwrap_or_else(|e| {
        tracing::error!("Configuration error: {}", e);
        std::process::exit(1);
    });

    tracing::info!(environment = ?config.environment, "Configuration loaded");

    // `evnx-server sweep-blobs [--apply]`: an admin command that needs the
    // database and object storage and nothing else, so it runs before Valkey
    // and the migrations and never starts the server.
    if args.first().map(String::as_str) == Some("sweep-blobs") {
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&config.database_url)
            .await
            .unwrap_or_else(|e| {
                eprintln!("Failed to connect to database: {e}");
                std::process::exit(1);
            });
        let storage = StorageService::from_config(&config).unwrap_or_else(|e| {
            eprintln!("Object storage configuration error: {e}");
            std::process::exit(1);
        });
        std::process::exit(
            evnx_server::services::blob_sweep::run_command(&db, &storage, &args[1..]).await,
        );
    }

    // `evnx-server stats [--json]`: account, plan and subscription counts.
    // Read only and database only, like the sweep above.
    if args.first().map(String::as_str) == Some("stats") {
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&config.database_url)
            .await
            .unwrap_or_else(|e| {
                eprintln!("Failed to connect to database: {e}");
                std::process::exit(1);
            });
        std::process::exit(evnx_server::services::stats::run_command(&db, &args[1..]).await);
    }

    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .connect(&config.database_url)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Failed to connect to database: {}", e);
            std::process::exit(1);
        });

    tracing::info!("✓ Database connected");

    // Valkey. The `redis` crate is the client and the URL scheme is still
    // redis:// — Valkey is wire-compatible, so only VALKEY_URL differs.
    let valkey_client = redis::Client::open(config.valkey_url.as_str()).unwrap_or_else(|e| {
        tracing::error!("Failed to create Valkey client: {}", e);
        std::process::exit(1);
    });

    let valkey = redis::aio::ConnectionManager::new(valkey_client)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Failed to connect to Valkey: {}", e);
            std::process::exit(1);
        });

    tracing::info!("✓ Valkey connected");

    // Safe to run repeatedly — sqlx tracks what has already been applied.
    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Migration failed: {}", e);
            std::process::exit(1);
        });

    tracing::info!("✓ Migrations applied");

    // Closes master-key rotation snapshots whose undo window has run out and
    // clears the old account material in them. Hourly, and once now.
    spawn_snapshot_expiry(db.clone());

    let jwt = JwtService::new(&config.jwt_secret, config.jwt_expiry_minutes);

    let storage = StorageService::from_config(&config).unwrap_or_else(|e| {
        tracing::error!("Object storage configuration error: {}", e);
        std::process::exit(1);
    });

    tracing::info!(
        backend = storage.backend_name(),
        bucket = %config.storage_bucket,
        "✓ Object storage configured"
    );

    let email = EmailService::from_config(&config);
    tracing::info!(transport = email.transport_name(), "✓ Email configured");

    // ⚠️ Said once, loudly, because the consequence is silent. Behind a proxy with
    // this off, every audit row records the proxy's own address: one value for
    // every user, which looks like data and is not. The setting defaults to off
    // because the other mistake — trusting a header nothing sanitises — lets a
    // client choose what gets written about them, and that is worse.
    if config.is_production() && !config.trust_proxy_header {
        tracing::warn!(
            "TRUST_PROXY_HEADER is off in production — audit events will record the \
             proxy's address, not the client's. Set it to true when running behind \
             docker/Caddyfile, which replaces X-Forwarded-For with the real peer."
        );
    }

    let cache = CacheService::new(valkey.clone());
    let state = AppState::new(db, cache, valkey, config.clone(), jwt, email, storage);
    let app = build_router(state);

    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .expect("Invalid server address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Failed to bind to {}: {}", addr, e);
            std::process::exit(1);
        });

    tracing::info!("✓ Listening on http://{}", addr);

    // `into_make_service_with_connect_info` is what puts the peer address in the
    // request extensions; without it `ClientContext` has no socket to fall back to
    // and silently records nothing. Nothing else in the stack needs it, which is
    // exactly why it is easy to leave out.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .unwrap_or_else(|e| {
        tracing::error!("Server error: {}", e);
        std::process::exit(1);
    });
}

/// Expire stale rotation snapshots on a timer. A failure is logged and retried
/// at the next tick; nothing depends on this running promptly.
fn spawn_snapshot_expiry(db: sqlx::PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match evnx_server::db::rotation::expire_all_stale_snapshots(&db).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(count = n, "expired master-key rotation snapshots"),
                Err(e) => tracing::warn!(error = %e, "could not expire rotation snapshots"),
            }
        }
    });
}

/// Wait for Ctrl+C or SIGTERM, then let Axum drain in-flight requests.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let sigterm = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let sigterm = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c  => { tracing::info!("Received Ctrl+C, shutting down"); }
        _ = sigterm => { tracing::info!("Received SIGTERM, shutting down"); }
    }
}
