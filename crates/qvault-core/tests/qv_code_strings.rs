use qvault_core::error::QvCode;

#[test]
fn qv_code_strings_are_stable() {
    assert_eq!(QvCode::EntropyFailed.as_str(), "ENTROPY_FAILED");
    assert_eq!(QvCode::KeyRejected.as_str(), "KEY_REJECTED");
    assert_eq!(QvCode::PolicyNotSatisfied.as_str(), "POLICY_NOT_SATISFIED");
    assert_eq!(QvCode::InvalidSelection.as_str(), "AMBIGUOUS_INPUTS");
    assert_eq!(QvCode::RestoreFailed.as_str(), "RECOVERY_REFUSED");
}
