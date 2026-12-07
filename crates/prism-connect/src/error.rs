use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable error categories returned across IPC boundaries alongside human text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    NeedAdmin,
    CoreMissing,
    ZapretNoStrategy,
    ZapretStartFailed,
    WarpQuotaExceeded,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),
    /// Machine-readable codes: the UI maps these to localized messages.
    #[error("NEED_ADMIN")]
    NeedAdmin,
    #[error("CORE_MISSING")]
    CoreMissing,
    #[error("{0}")]
    ZapretNoStrategy(String),
    #[error("{0}")]
    ZapretStartFailed(String),
    #[error("{0}")]
    WarpQuotaExceeded(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// `reqwest` hides the real reason ("dns error", "connection reset", certificate problems) a few
/// levels down, and puts the URL (often a secret subscription token) in the message. Show the
/// cause chain, never the URL.
impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        let e = e.without_url();
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            let part = s.to_string();
            if !msg.contains(&part) {
                msg.push_str(": ");
                msg.push_str(&part);
            }
            src = s.source();
        }
        Error::Msg(msg)
    }
}

impl Error {
    pub fn msg(m: impl Into<String>) -> Self {
        Self::Msg(m.into())
    }

    /// Optional structured code for UI branching without string-prefix matching.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::NeedAdmin => Some(ErrorCode::NeedAdmin),
            Self::CoreMissing => Some(ErrorCode::CoreMissing),
            Self::ZapretNoStrategy(_) => Some(ErrorCode::ZapretNoStrategy),
            Self::ZapretStartFailed(_) => Some(ErrorCode::ZapretStartFailed),
            Self::WarpQuotaExceeded(_) => Some(ErrorCode::WarpQuotaExceeded),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_maps_variants_and_serializes_screaming_snake_case() {
        assert_eq!(Error::NeedAdmin.code(), Some(ErrorCode::NeedAdmin));
        assert_eq!(Error::CoreMissing.code(), Some(ErrorCode::CoreMissing));
        assert_eq!(Error::ZapretNoStrategy("none".into()).code(), Some(ErrorCode::ZapretNoStrategy));
        assert_eq!(Error::ZapretStartFailed("boom".into()).code(), Some(ErrorCode::ZapretStartFailed));
        assert_eq!(Error::msg("plain").code(), None);

        assert_eq!(serde_json::to_string(&ErrorCode::NeedAdmin).unwrap(), "\"NEED_ADMIN\"");
        assert_eq!(serde_json::to_string(&ErrorCode::CoreMissing).unwrap(), "\"CORE_MISSING\"");
        assert_eq!(serde_json::to_string(&ErrorCode::ZapretNoStrategy).unwrap(), "\"ZAPRET_NO_STRATEGY\"");
        assert_eq!(serde_json::to_string(&ErrorCode::ZapretStartFailed).unwrap(), "\"ZAPRET_START_FAILED\"");
    }
}
