//! OAuth 2.0 Token Exchange (RFC 8693) at `/oauth2/token`.
//!
//! A caller that proves a SPIFFE identity, as for every other route, trades a delegation token
//! whose current actor it is for a credential the configuration lists under `[broker] exchange`.
//! The broker issues it through the gateway's ledger: the token must cover the credential, the
//! gate must let the caller obtain it (an exposed caller gets nothing), and the fence revokes it
//! when the caller is exposed later, as it does the credentials the gateway presents upstream.
//!
//! Unlike those, an exchanged credential is handed to the caller: the workload that asked keeps it
//! from its model. The request and response are RFC 8693's (§2.1, §2.2), sent as RFC 6749 has a
//! token endpoint's: a form-encoded `POST`, and JSON back that no cache keeps.

use std::sync::Arc;

use axum::{
    Extension,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use sanitaire_broker::exchange::{ExchangeError, ExchangeRequest, MAX_REQUEST_BYTES};
use serde::Serialize;

use crate::server::{App, Peer};

/// RFC 6749 §5.1: token responses are not to be stored.
fn no_store(status: StatusCode, body: &impl Serialize) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn error(status: StatusCode, code: &'static str, description: impl Into<String>) -> Response {
    no_store(
        status,
        &serde_json::json!({ "error": code, "error_description": description.into() }),
    )
}

fn exchange_error(error: &ExchangeError) -> Response {
    no_store(
        StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST),
        error,
    )
}

/// `POST /oauth2/token`.
pub async fn token(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = app.check_origin(&headers) {
        return response;
    }
    // RFC 6749 §5.2: a client that tried to authenticate with the Authorization header gets 401,
    // naming the scheme.
    let caller = match app.authenticate(&peer, &headers) {
        Ok(caller) => caller,
        Err(why) => {
            let mut response = error(StatusCode::UNAUTHORIZED, "invalid_client", why);
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return response;
        }
    };
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the request is a form: Content-Type: application/x-www-form-urlencoded",
        );
    }
    if body.len() > MAX_REQUEST_BYTES {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("the request is larger than {MAX_REQUEST_BYTES} bytes"),
        );
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the request is not UTF-8",
        );
    };
    let request = match ExchangeRequest::from_form(text) {
        Ok(request) => request,
        Err(error) => return exchange_error(&error),
    };
    let target = match request.target() {
        Ok(target) => target,
        Err(error) => return exchange_error(&error),
    };
    if !app.config.broker.exchange.contains(&target) {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            format!("the gateway does not exchange tokens for {target}"),
        );
    }
    let Some(broker) = app.credentials.broker() else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "no broker is configured",
        );
    };
    let gate = app.gate.clone();
    let holder = caller.id.clone();
    match tokio::task::spawn_blocking(move || broker.exchange_in(&*gate, &request, Some(holder)))
        .await
    {
        Ok(Ok(response)) => {
            eprintln!(
                "sanitaire gateway: exchanged a delegation token from {} for {} ({})",
                caller.id, target, response.sanitaire_grant
            );
            no_store(StatusCode::OK, &response)
        }
        Ok(Err(error)) => exchange_error(&error),
        Err(join) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            join.to_string(),
        ),
    }
}
