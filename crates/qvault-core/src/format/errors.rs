use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecoderErrorCode {
    FormatInvalid,
    ResourceLimit,
    UnsupportedGeneration,
    UnsupportedSuite,
}

impl DecoderErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FormatInvalid => "format-invalid",
            Self::ResourceLimit => "resource-limit",
            Self::UnsupportedGeneration => "unsupported-generation",
            Self::UnsupportedSuite => "unsupported-suite",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::FormatInvalid => "input format is invalid",
            Self::ResourceLimit => "input exceeds a resource limit",
            Self::UnsupportedGeneration => "input generation is unsupported",
            Self::UnsupportedSuite => "input suite is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderError {
    code: DecoderErrorCode,
}

impl DecoderError {
    pub const fn new(code: DecoderErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> DecoderErrorCode {
        self.code
    }
}

impl Display for DecoderError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for DecoderError {}

impl From<DecoderErrorCode> for DecoderError {
    fn from(code: DecoderErrorCode) -> Self {
        Self::new(code)
    }
}

pub type DecoderResult<T> = Result<T, DecoderError>;
