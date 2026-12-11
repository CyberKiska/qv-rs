mod bounded_reader;
mod canonical_json;
mod errors;
mod limits;

pub use bounded_reader::{checked_add_unsigned, checked_multiply_unsigned, BoundedReader};
pub use canonical_json::{
    assert_closed_object, assert_supported_generation, assert_supported_suite,
    decode_canonical_json, CanonicalJsonMetrics, DecodedCanonicalJson, JsonDecoderLimits,
};
pub use errors::{DecoderError, DecoderErrorCode, DecoderResult};
pub use limits::{DecoderLimits, DecoderProfile};
