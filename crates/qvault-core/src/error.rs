use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QvCode {
    EntropyFailed,
    KeyRejected,
    AeadFailed,
    SignatureImportFailed,
    InvalidFormat,
    InvalidSelection,
    AmbiguousInputs,
    NotEnoughShards,
    IntegrityMismatch,
    VerificationFailed,
    PolicyNotSatisfied,
    ReshareContractViolation,
    UnsupportedFormat,
    RestoreFailed,
    /// Reconstructed `.qenc` / private key material failed hash or header binding checks.
    RestoredIntegrityFailed,
    /// Selected cohort embeds multiple lifecycle-bundle digests; operator must pass explicit acknowledgement.
    RestoreLifecycleVariantAckRequired,
}

impl QvCode {
    /// Stable `qvCode` strings aligned with `quantum-vault` `src/core/cli/lib/exit.js` (`QV_CODE`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EntropyFailed => "ENTROPY_FAILED",
            Self::KeyRejected => "KEY_REJECTED",
            Self::AeadFailed => "AEAD_FAILED",
            Self::SignatureImportFailed => "SIGNATURE_IMPORT_FAILED",
            Self::InvalidFormat | Self::UnsupportedFormat => "FORMAT_POLICY_REJECT",
            Self::InvalidSelection | Self::AmbiguousInputs => "AMBIGUOUS_INPUTS",
            Self::NotEnoughShards => "QUORUM_UNREACHABLE",
            Self::IntegrityMismatch => "QUORUM_UNREACHABLE",
            Self::VerificationFailed => "UNEXPECTED",
            Self::PolicyNotSatisfied => "POLICY_NOT_SATISFIED",
            Self::ReshareContractViolation => "RESHARE_CONTRACT_VIOLATION",
            Self::RestoreFailed => "UNEXPECTED",
            Self::RestoredIntegrityFailed => "RESTORED_INTEGRITY_FAILED",
            Self::RestoreLifecycleVariantAckRequired => "RESTORE_LIFECYCLE_VARIANT_ACK_REQUIRED",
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
