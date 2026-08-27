mod bounded_reader;
mod errors;
mod limits;

pub use bounded_reader::{checked_add_unsigned, checked_multiply_unsigned, BoundedReader};
pub use errors::{DecoderError, DecoderErrorCode, DecoderResult};
pub use limits::{DecoderLimits, DecoderProfile};
