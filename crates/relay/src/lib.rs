pub mod auth;
pub mod error;
pub mod handlers;
pub mod models;
pub mod ws;

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use dashmap::DashMap;
use kurobar_protocol::OpEnvelope;
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    Op {
        seq: i64,
        envelope: OpEnvelope,
    },
    PairingRequested {
        pairing_id: String,
        device_id: String,
        device_name: String,
        platform: String,
    },
    PairingApproved {
        pairing_id: String,
        device_id: String,
    },
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub events: Arc<DashMap<String, broadcast::Sender<ServerEvent>>>,
    pub nonces: Arc<DashMap<String, i64>>,
}

impl AppState {
    pub fn new(db: PgPool) -> Self {
        Self {
            db,
            events: Arc::new(DashMap::new()),
            nonces: Arc::new(DashMap::new()),
        }
    }

    pub fn publish(&self, space_id: &str, event: ServerEvent) {
        if let Some(sender) = self.events.get(space_id) {
            let _ = sender.send(event);
        }
    }

    pub fn subscribe(&self, space_id: &str) -> broadcast::Receiver<ServerEvent> {
        let sender = self
            .events
            .entry(space_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone();
        sender.subscribe()
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/spaces", post(handlers::create_space))
        .route(
            "/v1/spaces/{space}/pairings",
            post(handlers::create_pairing),
        )
        .route("/v1/pairings/{pairing_id}", get(handlers::pairing_status))
        .route(
            "/v1/pairings/{pairing_id}/join",
            post(handlers::join_pairing),
        )
        .route(
            "/v1/pairings/{pairing_id}/approve",
            post(handlers::approve_pairing),
        )
        .route("/v1/spaces/{space}/keys", get(handlers::get_keys))
        .route(
            "/v1/spaces/{space}/ops",
            get(handlers::get_ops).post(handlers::post_ops),
        )
        .route("/v1/spaces/{space}/devices", get(handlers::list_devices))
        .route(
            "/v1/spaces/{space}/devices/{device_id}/revoke",
            post(handlers::revoke_device),
        )
        .route(
            "/v1/spaces/{space}/status",
            get(handlers::get_status).post(handlers::put_status),
        )
        .route(
            "/v1/spaces/{space}/commands",
            get(handlers::get_commands).post(handlers::post_command),
        )
        .route("/v1/ws", get(ws::ws_handler))
        .with_state(state)
}

pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "db": "ok",
                "protocol": kurobar_protocol::PROTOCOL_VERSION,
            })),
        ),
        Err(error) => {
            tracing::error!(error = %error, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "error", "db": "unavailable" })),
            )
        }
    }
}
