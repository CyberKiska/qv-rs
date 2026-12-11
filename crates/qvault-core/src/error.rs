use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QvCode {
    EntropyFailed,
    KeyRejected,
    InvalidSelection,
    /// The selected pin does not anchor the supplied capsules.
    PolicyNotSatisfied,
    /// Recovery was refused: the set is locked or incomplete, or the run was cancelled.
    RestoreFailed,
}

impl QvCode {
    /// Stable `qvCode` strings emitted in `--json` error reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EntropyFailed => "ENTROPY_FAILED",
            Self::KeyRejected => "KEY_REJECTED",
            Self::InvalidSelection => "AMBIGUOUS_INPUTS",
            Self::PolicyNotSatisfied => "POLICY_NOT_SATISFIED",
            Self::RestoreFailed => "RECOVERY_REFUSED",
        }
    }
}

#[derive(Debug)]
pub enum QvError {
    Message(String),
    Coded { code: QvCode, message: String },
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for QvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message) | Self::Coded { message, .. } => f.write_str(message),
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Json(error) => write!(f, "JSON error: {error}"),
        }
    }
}

impl std::error::Error for QvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for QvError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for QvError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl QvError {
    pub fn qv_code(&self) -> Option<QvCode> {
        match self {
            Self::Coded { code, .. } => Some(*code),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, QvError>;

pub fn err(message: impl Into<String>) -> QvError {
    QvError::Message(message.into())
}

pub fn coded(code: QvCode, message: impl Into<String>) -> QvError {
    QvError::Coded {
        code,
        message: message.into(),
    }
}
