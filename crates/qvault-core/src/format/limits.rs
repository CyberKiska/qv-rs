#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderProfile {
    pub format: &'static str,
    pub status: &'static str,
}

impl DecoderProfile {
    pub const PROPOSED_DISABLED: Self = Self {
        format: "quantum-vault-v3-resource-limit-profile/v1",
        status: "proposed-disabled",
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderLimits {
    pub control_object_maximum_bytes: usize,
    pub binary_control_region_maximum_bytes: usize,
    pub json_maximum_depth: usize,
    pub object_maximum_members: usize,
    pub array_maximum_items: usize,
    pub text_maximum_utf8_bytes: usize,
    pub identifier_maximum_ascii_bytes: usize,
}

impl DecoderLimits {
    pub const PROPOSED_DISABLED: Self = Self {
        control_object_maximum_bytes: 1_048_576,
        binary_control_region_maximum_bytes: 1_048_576,
        json_maximum_depth: 24,
        object_maximum_members: 256,
        array_maximum_items: 4_096,
        text_maximum_utf8_bytes: 65_536,
        identifier_maximum_ascii_bytes: 128,
    };
}
