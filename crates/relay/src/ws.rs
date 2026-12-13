use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::State,
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use kurobar_protocol::crypto::b64_to_64;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast;
use tokio::time::{timeout, Duration};

use crate::{auth::authenticate_ws, AppState};

#[derive(Debug, Deserialize)]
struct WsAuthMessage {
    #[serde(rename = "type")]
    kind: String,
    space_id: String,
    device_id: String,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct ClientMessage {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Serialize)]
struct AuthOk {
    #[serde(rename = "type")]
    kind: &'static str,
    latest_seq: i64,
}

pub async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();

    let first = timeout(Duration::from_secs(10), receiver.next()).await;
    let Ok(Some(Ok(Message::Text(text)))) = first else {
        let _ = sender
            .send(Message::Text(
                json!({"type":"error","error":"unauthorized","message":"auth required"})
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    };

    let auth: WsAuthMessage = match serde_json::from_str(text.as_str()) {
        Ok(value) => value,
        Err(_) => {
            let _ = sender
                .send(Message::Text(
                    json!({"type":"error","error":"bad_request","message":"invalid auth message"})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };
    if auth.kind != "auth" {
        let _ = sender
            .send(Message::Text(
                json!({"type":"error","error":"unauthorized","message":"first message must be auth"})
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    }
    if b64_to_64(&auth.signature, "signature").is_err() {
        let _ = sender
            .send(Message::Text(
                json!({"type":"error","error":"unauthorized","message":"invalid signature encoding"})
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    }

    let device = match authenticate_ws(
        &state,
        &auth.space_id,
        &auth.device_id,
        auth.timestamp,
        &auth.nonce,
        &auth.signature,
    )
    .await
    {
        Ok(device) => device,
        Err(error) => {
            tracing::warn!(?error, device = %auth.device_id, "ws auth failed");
            let _ = sender
                .send(Message::Text(
                    json!({"type":"error","error":"unauthorized","message":"auth failed"})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };

    let latest_seq: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM ops WHERE space_id = $1")
            .bind(&device.space_id)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);

    if sender
        .send(Message::Text(
            serde_json::to_string(&AuthOk {
                kind: "auth_ok",
                latest_seq,
            })
            .unwrap()
            .into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let mut events = state.subscribe(&device.space_id);
    tracing::info!(
        space = %device.space_id,
        device = %device.device_id,
        "ws connected"
    );

    loop {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(message) = serde_json::from_str::<ClientMessage>(&text) {
                            if message.kind == "ping" {
                                let _ = sender.send(Message::Text(
                                    json!({"type":"pong"}).to_string().into()
                                )).await;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            event = events.recv() => {
                match event {
                    Ok(crate::ServerEvent::DeviceRevoked { device_id })
                        if device_id == device.device_id =>
                    {
                        let _ = sender
                            .send(Message::Text(
                                json!({"type":"revoked","device_id":device_id})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        break;
                    }
                    Ok(event) => {
                        match serde_json::to_string(&event) {
                            Ok(text) => {
                                if sender.send(Message::Text(text.into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(error) => tracing::error!(error = %error, "serialize ws event"),
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "ws subscriber lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    tracing::info!(
        space = %device.space_id,
        device = %device.device_id,
        "ws disconnected"
    );
}
