use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

#[cfg(feature = "axum")]
use axum::{Json, http::StatusCode, response::IntoResponse};

pub type FieldErrors = BTreeMap<String, Vec<String>>;

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub detail: Value,
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("Authentication credentials were not provided.")]
    Unauthenticated,
    #[error("You do not have permission to perform this action.")]
    Forbidden,
    #[error("Not found.")]
    NotFound,
    #[error("{0}")]
    NotFoundDetail(String),
    #[error("Method \"{0}\" not allowed.")]
    MethodNotAllowed(String),
    #[error("Not implemented: {0}")]
    NotImplemented(String),
    #[error("{0}")]
    Parse(String),
    #[error("{0}")]
    RawBadRequest(String),
    #[error("validation failed")]
    Validation(FieldErrors),
    /// Field errors as a top-level object, without a detail envelope.
    #[error("validation failed")]
    FieldErrors(FieldErrors),
    /// A complete JSON error body, including arrays for bulk requests.
    #[error("{0}")]
    BadRequest(Value),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("internal server error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl ApiError {
    #[must_use]
    pub fn internal(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Box::new(error))
    }
}

#[cfg(feature = "axum")]
impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let (status, detail) = match self {
            Self::BadRequest(body) => return (StatusCode::BAD_REQUEST, Json(body)).into_response(),
            Self::FieldErrors(errors) => {
                return (StatusCode::BAD_REQUEST, Json(errors)).into_response();
            }
            Self::RawBadRequest(message) => {
                return (StatusCode::BAD_REQUEST, Json(Value::String(message))).into_response();
            }
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                Value::String("Authentication credentials were not provided.".into()),
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                Value::String("You do not have permission to perform this action.".into()),
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, Value::String("Not found.".into())),
            Self::NotFoundDetail(message) => (StatusCode::NOT_FOUND, Value::String(message)),
            Self::MethodNotAllowed(method) => (
                StatusCode::METHOD_NOT_ALLOWED,
                Value::String(format!("Method \"{method}\" not allowed.")),
            ),
            Self::NotImplemented(name) => (
                StatusCode::NOT_IMPLEMENTED,
                Value::String(format!("Not implemented: {name}")),
            ),
            Self::Parse(message) => (StatusCode::BAD_REQUEST, Value::String(message)),
            Self::Validation(errors) => (
                StatusCode::BAD_REQUEST,
                serde_json::to_value(errors).unwrap_or(Value::Null),
            ),
            Self::Conflict(message) => (StatusCode::CONFLICT, Value::String(message)),
            Self::Internal(error) => {
                tracing_error(&*error);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Value::String("Internal Server Error".into()),
                )
            }
        };
        (status, Json(ErrorBody { detail })).into_response()
    }
}

#[cfg(feature = "axum")]
fn tracing_error(error: &(dyn std::error::Error + Send + Sync)) {
    tracing::error!(error = %error, "dynamic REST request failed");
}

#[cfg(all(test, feature = "application"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn bad_requests_keep_the_selected_wire_shape() {
        let fields = FieldErrors::from([("count".into(), vec!["Invalid".into()])]);
        let bulk = json!([{}, {"count":["Invalid"]}]);
        for (error, expected) in [
            (
                ApiError::Validation(fields.clone()),
                json!({"detail":fields}),
            ),
            (ApiError::FieldErrors(fields.clone()), json!(fields)),
            (ApiError::BadRequest(bulk.clone()), bulk),
            (ApiError::RawBadRequest("Invalid".into()), json!("Invalid")),
        ] {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
    }
}
