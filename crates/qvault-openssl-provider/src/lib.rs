//! Narrow, safe KMAC256 and AES-256-KW adapter over OpenSSL 3's provider API, the
//! writer and opener of the protected key backup (a closed-profile PKCS#8
//! container), and ML-DSA-87 signing for reshare continuity receipts.
//!
//! All foreign calls and pointer ownership are contained here so callers can
//! retain `#![forbid(unsafe_code)]`. The format semantics remain SP 800-185
//! KMAC256 with a fixed requested output length (`xof = 0`).

#![deny(unsafe_op_in_unsafe_fn)]

use core::fmt;
use std::ptr::{self, NonNull};

use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::lib_ctx::LibCtx;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::provider::Provider;
use openssl::sign::Verifier;
use openssl_sys::{EVP_MAC, EVP_MAC_CTX, OSSL_LIB_CTX, OSSL_PARAM, OSSL_PARAM_BLD, OSSL_PROVIDER};
use zeroize::{Zeroize, Zeroizing};

mod ml_dsa;
mod pkcs8_backup;

pub const SLH_SPKI_PREFIX: [u8; 18] = [
    0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18, 0x03,
    0x41, 0x00,
];

/// Pure SLH-DSA-SHA2-256s verification over the exact input bytes, with an empty context.
/// The DER wrapper is fixed to id-slh-dsa-sha2-256s with absent parameters.
pub fn verify_slh_dsa_sha2_256s(
    raw_public_key: &[u8; 64],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, openssl::error::ErrorStack> {
    let mut spki = [0_u8; 82];
    spki[..SLH_SPKI_PREFIX.len()].copy_from_slice(&SLH_SPKI_PREFIX);
    spki[SLH_SPKI_PREFIX.len()..].copy_from_slice(raw_public_key);
    let key = PKey::public_key_from_der(&spki)?;
    let mut verifier = Verifier::new_without_digest(&key)?;
    verifier.verify_oneshot(signature, message)
}
/// Sign a candidate request with Pure SLH-DSA-SHA2-256s and its empty native context.
pub fn sign_slh_dsa_sha2_256s(
    der: &[u8],
    expected_public_key: &[u8; 64],
    message: &[u8],
) -> Result<Vec<u8>, &'static str> {
    const PREFIX: &[u8] = &[
        0x30, 0x81, 0x93, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x03, 0x18, 0x04, 0x81, 0x80,
    ];
    if der.len() != PREFIX.len() + 128 || !der.starts_with(PREFIX) {
        return Err("invalid SLH-DSA-SHA2-256s private key");
    }
    pkcs8_backup::check_environment(&|name| std::env::var_os(name).is_some())
        .map_err(|_| "unavailable signing provider")?;
    let failed = |_| {
        clear_error_queue();
        "SLH-DSA-SHA2-256s signing failed"
    };
    let key = PKey::private_key_from_pkcs8(der).map_err(failed)?;
    let spki = key.public_key_to_der().map_err(failed)?;
    if spki.strip_prefix(SLH_SPKI_PREFIX.as_slice()) != Some(expected_public_key.as_slice()) {
        return Err("SLH signing key mismatch");
    }
    let mut signer = openssl::sign::Signer::new_without_digest(&key).map_err(failed)?;
    let signature = signer.sign_oneshot_to_vec(message).map_err(failed)?;
    if signature.len() != 29792 {
        return Err("unexpected SLH signature size");
    }
    Ok(signature)
}

pub use ml_dsa::{
    verify_ml_dsa_87, MlDsa87SigningKey, MlDsaError, ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES, ML_DSA_87_SPKI_PREFIX,
};
pub use pkcs8_backup::{
    open_ml_kem_1024_seed_backup, seal_ml_kem_1024_seed_backup, Pkcs8BackupError,
    PKCS8_BACKUP_BYTES, PKCS8_BACKUP_SECRET_BYTES,
};

/// The reviewed upstream OpenSSL release, linked statically (third_party/openssl).
pub const EXPECTED_OPENSSL_RELEASE: &str = "3.5.10";
/// SHA-256 of the upstream release archive that third_party/openssl/build.sh builds.
pub const EXPECTED_OPENSSL_SOURCE_SHA256: &str =
    "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03";
/// OpenSSL version reported by the exact-pinned `openssl-sys` build script.
pub const EXPECTED_OPENSSL_BUILD_VERSION_NUMBER: &str = "305000a0";
/// OpenSSL's encoded numeric form for the reviewed OpenSSL 3.5.10 release.
pub const EXPECTED_OPENSSL_RUNTIME_VERSION: u64 = 0x3050_00a0;
/// Minimum OpenSSL branch whose EVP_MAC semantics are accepted by this adapter.
pub const MINIMUM_OPENSSL_RUNTIME_VERSION: u64 = 0x3050_0000;
/// KMAC's Keccak-p[1600] rate for KMAC256/cSHAKE256, in bytes.
pub const KMAC256_RATE_BYTES: usize = 136;
/// OpenSSL's KMAC provider limit, measured in input key bytes.
pub const KMAC256_MINIMUM_KEY_BYTES: usize = 4;
/// OpenSSL's KMAC provider limit, measured in input key bytes.
pub const KMAC256_MAXIMUM_KEY_BYTES: usize = 512;
/// OpenSSL's KMAC provider limit, measured in customization-string bytes.
pub const KMAC256_MAXIMUM_CUSTOMIZATION_BYTES: usize = 512;
/// Quantum Vault's bounded fixed-length KMAC output ceiling.
pub const KMAC256_MAXIMUM_OUTPUT_BYTES: usize = 64;
/// The only OpenSSL provider property accepted by this adapter.
pub const KMAC_PROVIDER_PROPERTIES: &str = "provider=default";
/// The exact non-padded RFC 3394 / SP 800-38F cipher fetched for DEK wrap and unwrap.
pub const AES_256_KW_ALGORITHM: &str = "AES-256-WRAP";
/// The only OpenSSL provider property accepted by the AES-KW adapter.
pub const AES_256_KW_PROVIDER_PROPERTIES: &str = "provider=default";

const KMAC_ALGORITHM: &[u8] = b"KMAC-256\0";
const DEFAULT_PROVIDER: &[u8] = b"default\0";
const PROVIDER_PROPERTIES: &[u8] = b"provider=default\0";
const PARAM_CUSTOM: &[u8] = b"custom\0";
const PARAM_SIZE: &[u8] = b"size\0";
const PARAM_XOF: &[u8] = b"xof\0";

/// Stable failure classes emitted by the safe adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KmacError {
    /// The linked OpenSSL runtime is not the reviewed exact release.
    UnsupportedRuntime,
    /// The key is outside OpenSSL's explicit KMAC provider bounds.
    InvalidKeyLength,
    /// The customization byte string exceeds OpenSSL's explicit bound.
    InvalidCustomizationLength,
    /// The requested fixed output is outside Quantum Vault's bounded profile.
    InvalidOutputLength,
    /// A checked output allocation could not be satisfied.
    AllocationFailed,
    /// The isolated built-in default provider could not be loaded.
    ProviderUnavailable,
    /// The fetched implementation did not identify as KMAC-256.
    ProviderIdentityMismatch,
    /// OpenSSL could not construct the exact fixed-length parameter set.
    ParameterConstructionFailed,
    /// OpenSSL rejected initialization, update, or finalization.
    ProviderOperationFailed,
}

impl fmt::Display for KmacError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedRuntime => "unsupported OpenSSL runtime",
            Self::InvalidKeyLength => "KMAC256 key length is outside 4..=512 bytes",
            Self::InvalidCustomizationLength => "KMAC256 customization exceeds 512 bytes",
            Self::InvalidOutputLength => "KMAC256 output length is outside 1..=64 bytes",
            Self::AllocationFailed => "KMAC256 output allocation failed",
            Self::ProviderUnavailable => "OpenSSL default KMAC provider is unavailable",
            Self::ProviderIdentityMismatch => "OpenSSL provider identity is not KMAC-256",
            Self::ParameterConstructionFailed => "OpenSSL KMAC parameter construction failed",
            Self::ProviderOperationFailed => "OpenSSL KMAC operation failed",
        })
    }
}

impl std::error::Error for KmacError {}

/// Stable failure classes emitted by the fixed-geometry AES-256-KW adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AesKwError {
    /// The linked OpenSSL runtime is not the reviewed exact release.
    UnsupportedRuntime,
    /// The isolated built-in default provider or exact cipher was unavailable.
    ProviderUnavailable,
    /// The fetched cipher did not have AES-256-KW's exact non-padded geometry.
    ProviderIdentityMismatch,
    /// RFC 3394's integrity check failed for a fixed-size unwrap.
    IntegrityCheckFailed,
    /// OpenSSL rejected the operation or returned unexpected output geometry.
    ProviderOperationFailed,
}

impl fmt::Display for AesKwError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedRuntime => "unsupported OpenSSL runtime",
            Self::ProviderUnavailable => "OpenSSL default AES-256-KW provider is unavailable",
            Self::ProviderIdentityMismatch => {
                "OpenSSL provider identity is not non-padded AES-256-KW"
            }
            Self::IntegrityCheckFailed => "AES-256-KW integrity check failed",
            Self::ProviderOperationFailed => "OpenSSL AES-256-KW operation failed",
        })
    }
}

impl std::error::Error for AesKwError {}

/// Return the SHA-256 of the upstream release archive that the linked
/// OpenSSL was built from, as the build script verified it.
pub fn reviewed_source_sha256() -> &'static str {
    env!("QV_OPENSSL_SOURCE_SHA256")
}

/// Return the version reported through `openssl-sys`'s Cargo `links` metadata.
///
/// This is build-configuration evidence, not independent proof of the final
/// executable's link map. [`runtime_version_number`] supplies a separate
/// runtime check.
pub fn configured_openssl_version_number() -> &'static str {
    env!("QV_OPENSSL_BUILD_VERSION_NUMBER")
}

/// Return the linked OpenSSL runtime version number.
pub fn runtime_version_number() -> u64 {
    // SAFETY: `OpenSSL_version_num` takes no pointers and has no preconditions.
    unsafe { openssl_sys::OpenSSL_version_num() as u64 }
}

/// One initialized RFC 3394 operation: the exact non-padded `AES-256-WRAP`
/// cipher fetched from an explicitly loaded built-in default provider in a
/// private library context. Fields drop in declaration order, the operation
/// context first and the library context last.
struct AesKwOperation {
    context: CipherCtx,
    _cipher: Cipher,
    _provider: Provider,
    _library: LibCtx,
}

// Substitute an empty provider error stack at the real error-mapping boundary.
// Production builds evaluate the original call alone.
#[cfg(test)]
thread_local! {
    static KW_FAILURE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

macro_rules! kw_call {
    ($stage:literal, $call:expr) => {{
        #[cfg(test)]
        if KW_FAILURE.get() == Some($stage) {
            KW_FAILURE.set(None);
            Err(openssl::error::ErrorStack::get())
        } else {
            $call
        }
        #[cfg(not(test))]
        {
            $call
        }
    }};
}

impl AesKwOperation {
    fn new(kek: &[u8; 32], wrap: bool) -> Result<Self, AesKwError> {
        openssl::init();
        if runtime_version_number() != EXPECTED_OPENSSL_RUNTIME_VERSION {
            return Err(AesKwError::UnsupportedRuntime);
        }
        let library = LibCtx::new().map_err(|_| AesKwError::ProviderUnavailable)?;
        // OSSL_PROVIDER_load disables fallback loading after this explicit load.
        // The private context and property query prevent process-global provider
        // configuration from selecting a different implementation.
        let provider = Provider::load(Some(&library), "default")
            .map_err(|_| AesKwError::ProviderUnavailable)?;
        let cipher = kw_call!(
            "fetch",
            Cipher::fetch(
                Some(&library),
                AES_256_KW_ALGORITHM,
                Some(AES_256_KW_PROVIDER_PROPERTIES),
            )
        )
        .map_err(|_| AesKwError::ProviderUnavailable)?;
        // AES-256-WRAP-PAD has a distinct NID and a four-byte IV. The exact NID and
        // geometry make an alias/substitution error fail before secret-bearing use.
        if cipher.nid() != Nid::ID_AES256_WRAP
            || cipher.key_length() != 32
            || cipher.iv_length() != 8
            || cipher.block_size() != 8
        {
            return Err(AesKwError::ProviderIdentityMismatch);
        }
        let mut context =
            kw_call!("allocate", CipherCtx::new()).map_err(|_| AesKwError::ProviderUnavailable)?;
        context.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
        // Passing no IV selects RFC 3394's default A6A6A6A6A6A6A6A6 initial value.
        if wrap {
            context
                .encrypt_init(Some(&cipher), Some(kek), None)
                .map_err(|_| AesKwError::ProviderOperationFailed)?;
        } else {
            kw_call!(
                "decrypt-init",
                context.decrypt_init(Some(&cipher), Some(kek), None)
            )
            .map_err(|_| AesKwError::ProviderOperationFailed)?;
        }
        // This is defense in depth: non-padding is already fixed by the fetched
        // algorithm identity. The safe wrapper exposes OpenSSL's padding control.
        context.set_padding(false);
        Ok(Self {
            context,
            _cipher: cipher,
            _provider: provider,
            _library: library,
        })
    }
}

/// Wrap exactly one 32-byte DEK under one 32-byte KEK using RFC 3394, through the
/// same private provider, exact cipher identity and default IV as the unwrap.
/// The wrapped value is public; any provider error or length mismatch fails closed.
pub fn aes256_kw_wrap_32(kek: &[u8; 32], dek: &[u8; 32]) -> Result<[u8; 40], AesKwError> {
    let mut operation = AesKwOperation::new(kek, true)?;
    // openssl's checked wrap-mode update requires input + 8 bytes of output room.
    let mut provider_output = [0_u8; 48];
    let written = operation
        .context
        .cipher_update(dek, Some(provider_output.as_mut_slice()))
        .map_err(|_| AesKwError::ProviderOperationFailed)?;
    if written != 40 {
        return Err(AesKwError::ProviderOperationFailed);
    }
    let final_written = operation
        .context
        .cipher_final(&mut provider_output[written..])
        .map_err(|_| AesKwError::ProviderOperationFailed)?;
    if final_written != 0 {
        return Err(AesKwError::ProviderOperationFailed);
    }
    let mut wrapped = [0_u8; 40];
    wrapped.copy_from_slice(&provider_output[..40]);
    Ok(wrapped)
}

// In the pinned default provider, AES-256-WRAP with admitted fixed input lengths can return
// this pair only from the RFC 3394 inverse transform's integrity check. EVP appends its
// update error. Empty, mixed or unfamiliar queues are terminal, including on a runtime change.
fn classify_unwrap_update(errors: impl Iterator<Item = (i32, i32)>) -> AesKwError {
    const PROVIDER_CIPHER_OPERATION_FAILED: (i32, i32) = (57, 102);
    const EVP_UPDATE_ERROR: (i32, i32) = (6, 189);
    if errors.eq([PROVIDER_CIPHER_OPERATION_FAILED, EVP_UPDATE_ERROR]) {
        AesKwError::IntegrityCheckFailed
    } else {
        AesKwError::ProviderOperationFailed
    }
}

/// Unwrap exactly one 32-byte DEK under one 32-byte KEK using RFC 3394.
///
/// Any provider error, length mismatch, or integrity failure is fail closed;
/// provider output is zeroized on every return path.
pub fn aes256_kw_unwrap_32(
    kek: &[u8; 32],
    wrapped: &[u8; 40],
) -> Result<Zeroizing<[u8; 32]>, AesKwError> {
    let mut operation = AesKwOperation::new(kek, false)?;
    // openssl's checked wrap-mode update requires input + 8 bytes even when
    // unwrapping. Zeroizing covers provider output on success and failure.
    let mut provider_output = Zeroizing::new([0_u8; 48]);
    let written = kw_call!(
        "update",
        operation
            .context
            .cipher_update(wrapped, Some(provider_output.as_mut_slice()))
    )
    .map_err(|stack| {
        classify_unwrap_update(
            stack
                .errors()
                .iter()
                .map(|error| (error.library_code(), error.reason_code())),
        )
    })?;
    if written != 32 {
        return Err(AesKwError::ProviderOperationFailed);
    }
    let final_written = kw_call!(
        "final",
        operation
            .context
            .cipher_final(&mut provider_output[written..])
    )
    .map_err(|_| AesKwError::ProviderOperationFailed)?;
    if final_written != 0 {
        return Err(AesKwError::ProviderOperationFailed);
    }

    let mut output = Zeroizing::new([0_u8; 32]);
    output.copy_from_slice(&provider_output[..32]);
    Ok(output)
}

/// Compute fixed-length SP 800-185 KMAC256 (`xof = 0`).
///
/// Successful output remains in a zeroizing owner so no safe adapter call can
/// accidentally return provider-derived bytes in a plain `Vec<u8>`.
pub fn kmac256(
    key: &[u8],
    message: &[u8],
    output_len: usize,
    customization: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KmacError> {
    let mut context = Kmac256::new(key, output_len, customization)?;
    context.update(message)?;
    context.finalize()
}

/// Incremental fixed-length KMAC256 context.
///
/// The type deliberately has no clone operation. Dropping it invokes the
/// reviewed OpenSSL 3.5.10 cleanup for its persistent provider-owned encoded key,
/// customization, and Keccak state. This makes no claim about compiler copies,
/// registers, or provider stack temporaries.
pub struct Kmac256 {
    failed: bool,
    handles: ProviderHandles,
    output_len: usize,
}

impl Kmac256 {
    /// Construct a context with exact `custom`, `size`, and `xof = 0` params.
    pub fn new(key: &[u8], output_len: usize, customization: &[u8]) -> Result<Self, KmacError> {
        validate_inputs(key, output_len, customization)?;
        openssl_sys::init();
        let runtime_version = runtime_version_number();
        if runtime_version != EXPECTED_OPENSSL_RUNTIME_VERSION
            || runtime_version < MINIMUM_OPENSSL_RUNTIME_VERSION
        {
            return Err(KmacError::UnsupportedRuntime);
        }

        let handles = ProviderHandles::new()?;
        let params = KmacParams::new(output_len, customization)?;
        clear_error_queue();
        // SAFETY: all handles are live and owned by `handles`; the borrowed
        // key and params remain valid for the duration of EVP_MAC_init, which
        // copies the encoded key and parameter values into the MAC context.
        let initialized = unsafe {
            openssl_sys::EVP_MAC_init(
                handles.mac_context.as_ptr(),
                key.as_ptr(),
                key.len(),
                params.as_ptr(),
            )
        };
        if initialized != 1 {
            drain_error_queue();
            return Err(KmacError::ProviderOperationFailed);
        }

        Ok(Self {
            failed: false,
            handles,
            output_len,
        })
    }

    /// Absorb another message fragment without buffering it in Rust.
    pub fn update(&mut self, data: &[u8]) -> Result<(), KmacError> {
        if self.failed {
            return Err(KmacError::ProviderOperationFailed);
        }
        clear_error_queue();
        // SAFETY: `mac_context` is live; `data` is borrowed for this call and
        // OpenSSL consumes exactly `data.len()` bytes synchronously.
        let updated = unsafe {
            openssl_sys::EVP_MAC_update(
                self.handles.mac_context.as_ptr(),
                data.as_ptr(),
                data.len(),
            )
        };
        if updated != 1 {
            self.failed = true;
            drain_error_queue();
            return Err(KmacError::ProviderOperationFailed);
        }
        Ok(())
    }

    /// Finalize once, checking the size and returning zeroizing ownership.
    pub fn finalize(self) -> Result<Zeroizing<Vec<u8>>, KmacError> {
        if self.failed {
            return Err(KmacError::ProviderOperationFailed);
        }
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(self.output_len)
            .map_err(|_| KmacError::AllocationFailed)?;
        output.resize(self.output_len, 0);
        let mut written = 0usize;
        clear_error_queue();
        // SAFETY: `output` owns a writable allocation of exactly
        // `self.output_len`; the live context was initialized with the same
        // fixed `size` and `xof = 0` parameters.
        let finalized = unsafe {
            openssl_sys::EVP_MAC_final(
                self.handles.mac_context.as_ptr(),
                output.as_mut_ptr(),
                &mut written,
                output.len(),
            )
        };
        if finalized != 1 || written != self.output_len {
            output.zeroize();
            drain_error_queue();
            return Err(KmacError::ProviderOperationFailed);
        }
        Ok(output)
    }
}

fn validate_inputs(key: &[u8], output_len: usize, customization: &[u8]) -> Result<(), KmacError> {
    if !(KMAC256_MINIMUM_KEY_BYTES..=KMAC256_MAXIMUM_KEY_BYTES).contains(&key.len()) {
        return Err(KmacError::InvalidKeyLength);
    }
    if customization.len() > KMAC256_MAXIMUM_CUSTOMIZATION_BYTES {
        return Err(KmacError::InvalidCustomizationLength);
    }
    if !(1..=KMAC256_MAXIMUM_OUTPUT_BYTES).contains(&output_len) {
        return Err(KmacError::InvalidOutputLength);
    }
    Ok(())
}

struct ProviderHandles {
    library_context: NonNull<OSSL_LIB_CTX>,
    provider: NonNull<OSSL_PROVIDER>,
    algorithm: NonNull<EVP_MAC>,
    mac_context: NonNull<EVP_MAC_CTX>,
}

impl ProviderHandles {
    fn new() -> Result<Self, KmacError> {
        clear_error_queue();
        // SAFETY: constructors accept null/default auxiliary arguments and
        // return independently owned opaque handles checked below.
        let library_context = match NonNull::new(unsafe { openssl_sys::OSSL_LIB_CTX_new() }) {
            Some(context) => context,
            None => {
                drain_error_queue();
                return Err(KmacError::ProviderUnavailable);
            }
        };
        // SAFETY: `library_context` is live; the provider name is NUL-terminated.
        let provider = match NonNull::new(unsafe {
            openssl_sys::OSSL_PROVIDER_load(
                library_context.as_ptr(),
                DEFAULT_PROVIDER.as_ptr().cast(),
            )
        }) {
            Some(provider) => provider,
            None => {
                // SAFETY: this context was just created and is still owned here.
                unsafe { openssl_sys::OSSL_LIB_CTX_free(library_context.as_ptr()) };
                drain_error_queue();
                return Err(KmacError::ProviderUnavailable);
            }
        };
        // SAFETY: the private library context and NUL-terminated strings are
        // live. The property query restricts selection to provider=default.
        let algorithm = match NonNull::new(unsafe {
            openssl_sys::EVP_MAC_fetch(
                library_context.as_ptr(),
                KMAC_ALGORITHM.as_ptr().cast(),
                PROVIDER_PROPERTIES.as_ptr().cast(),
            )
        }) {
            Some(algorithm) => algorithm,
            None => {
                // SAFETY: both handles are live and locally owned.
                unsafe {
                    openssl_sys::OSSL_PROVIDER_unload(provider.as_ptr());
                    openssl_sys::OSSL_LIB_CTX_free(library_context.as_ptr());
                }
                drain_error_queue();
                return Err(KmacError::ProviderUnavailable);
            }
        };

        // SAFETY: `algorithm` is live; both accessors return borrowed provider
        // metadata and the queried algorithm alias is NUL-terminated.
        let provider_matches = unsafe {
            openssl_sys::EVP_MAC_get0_provider(algorithm.as_ptr()) == provider.as_ptr()
                && openssl_sys::EVP_MAC_is_a(algorithm.as_ptr(), KMAC_ALGORITHM.as_ptr().cast())
                    == 1
        };
        if !provider_matches {
            // SAFETY: all handles are live and are released in dependency order.
            unsafe {
                openssl_sys::EVP_MAC_free(algorithm.as_ptr());
                openssl_sys::OSSL_PROVIDER_unload(provider.as_ptr());
                openssl_sys::OSSL_LIB_CTX_free(library_context.as_ptr());
            }
            drain_error_queue();
            return Err(KmacError::ProviderIdentityMismatch);
        }

        // SAFETY: `algorithm` is a live fetched EVP_MAC handle.
        let mac_context =
            match NonNull::new(unsafe { openssl_sys::EVP_MAC_CTX_new(algorithm.as_ptr()) }) {
                Some(context) => context,
                None => {
                    // SAFETY: all handles are live and are released in dependency order.
                    unsafe {
                        openssl_sys::EVP_MAC_free(algorithm.as_ptr());
                        openssl_sys::OSSL_PROVIDER_unload(provider.as_ptr());
                        openssl_sys::OSSL_LIB_CTX_free(library_context.as_ptr());
                    }
                    drain_error_queue();
                    return Err(KmacError::ProviderUnavailable);
                }
            };

        Ok(Self {
            library_context,
            provider,
            algorithm,
            mac_context,
        })
    }
}

impl Drop for ProviderHandles {
    fn drop(&mut self) {
        // SAFETY: the four non-null handles are owned by this object and are
        // freed exactly once in dependency order. EVP_MAC_CTX_free triggers
        // the reviewed provider key/Keccak cleanup before the provider unload.
        unsafe {
            openssl_sys::EVP_MAC_CTX_free(self.mac_context.as_ptr());
            openssl_sys::EVP_MAC_free(self.algorithm.as_ptr());
            let _ = openssl_sys::OSSL_PROVIDER_unload(self.provider.as_ptr());
            openssl_sys::OSSL_LIB_CTX_free(self.library_context.as_ptr());
        }
    }
}

struct KmacParams {
    builder: NonNull<OSSL_PARAM_BLD>,
    params: NonNull<OSSL_PARAM>,
}

impl KmacParams {
    fn new(output_len: usize, customization: &[u8]) -> Result<Self, KmacError> {
        clear_error_queue();
        // SAFETY: this constructor has no arguments or preconditions.
        let builder = match NonNull::new(unsafe { openssl_sys::OSSL_PARAM_BLD_new() }) {
            Some(builder) => builder,
            None => {
                drain_error_queue();
                return Err(KmacError::ParameterConstructionFailed);
            }
        };
        let custom_ptr = if customization.is_empty() {
            ptr::null()
        } else {
            customization.as_ptr().cast()
        };
        // SAFETY: `builder` is live; key names are NUL-terminated; the custom
        // buffer remains live through BLD_to_param; scalar values are copied.
        let built = unsafe {
            openssl_sys::OSSL_PARAM_BLD_push_octet_string(
                builder.as_ptr(),
                PARAM_CUSTOM.as_ptr().cast(),
                custom_ptr,
                customization.len(),
            ) == 1
                && openssl_sys::OSSL_PARAM_BLD_push_size_t(
                    builder.as_ptr(),
                    PARAM_SIZE.as_ptr().cast(),
                    output_len,
                ) == 1
                && openssl_sys::OSSL_PARAM_BLD_push_int(
                    builder.as_ptr(),
                    PARAM_XOF.as_ptr().cast(),
                    0,
                ) == 1
        };
        if !built {
            // SAFETY: `builder` is live and owned locally.
            unsafe { openssl_sys::OSSL_PARAM_BLD_free(builder.as_ptr()) };
            drain_error_queue();
            return Err(KmacError::ParameterConstructionFailed);
        }
        // SAFETY: `builder` is live and all borrowed inputs above remain live.
        let params =
            match NonNull::new(unsafe { openssl_sys::OSSL_PARAM_BLD_to_param(builder.as_ptr()) }) {
                Some(params) => params,
                None => {
                    // SAFETY: `builder` is live and owned locally.
                    unsafe { openssl_sys::OSSL_PARAM_BLD_free(builder.as_ptr()) };
                    drain_error_queue();
                    return Err(KmacError::ParameterConstructionFailed);
                }
            };
        Ok(Self { builder, params })
    }

    fn as_ptr(&self) -> *const OSSL_PARAM {
        self.params.as_ptr()
    }
}

impl Drop for KmacParams {
    fn drop(&mut self) {
        // SAFETY: both allocations are locally owned and freed exactly once.
        unsafe {
            openssl_sys::OSSL_PARAM_free(self.params.as_ptr());
            openssl_sys::OSSL_PARAM_BLD_free(self.builder.as_ptr());
        }
    }
}

fn clear_error_queue() {
    // SAFETY: the OpenSSL error queue is thread-local and takes no arguments.
    unsafe { openssl_sys::ERR_clear_error() };
}

fn drain_error_queue() {
    // SAFETY: the OpenSSL error queue is thread-local and `ERR_get_error`
    // returns zero when empty. Draining prevents stale provider errors from
    // contaminating later independent operations on the same thread.
    unsafe { while openssl_sys::ERR_get_error() != 0 {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ramp(len: usize) -> Vec<u8> {
        (0..len).map(|index| index as u8).collect()
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        let (pairs, _) = value.as_bytes().as_chunks::<2>();
        pairs
            .iter()
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid test hex"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn build_configuration_and_runtime_match_reviewed_openssl() {
        assert_eq!(reviewed_source_sha256(), EXPECTED_OPENSSL_SOURCE_SHA256);
        assert!(openssl::version::version()
            .starts_with(&format!("OpenSSL {EXPECTED_OPENSSL_RELEASE} ")));
        assert_eq!(
            configured_openssl_version_number(),
            EXPECTED_OPENSSL_BUILD_VERSION_NUMBER
        );
        assert_eq!(runtime_version_number(), EXPECTED_OPENSSL_RUNTIME_VERSION);
        assert!(runtime_version_number() >= MINIMUM_OPENSSL_RUNTIME_VERSION);
    }

    #[test]
    fn nist_sp800_185_sample_4_matches() {
        let key = ramp(0x20)
            .into_iter()
            .map(|byte| byte.wrapping_add(0x40))
            .collect::<Vec<_>>();
        let actual = kmac256(&key, &[0, 1, 2, 3], 64, b"My Tagged Application").unwrap();
        let expected = decode_hex(concat!(
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7",
            "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
        ));
        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    #[test]
    fn rate_boundary_chunks_match_nist_sp800_185_sample_6() {
        let key = ramp(0x20)
            .into_iter()
            .map(|byte| byte.wrapping_add(0x40))
            .collect::<Vec<_>>();
        let message = ramp(200);
        let expected = decode_hex(concat!(
            "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9",
            "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965"
        ));

        for chunk_size in [
            1,
            KMAC256_RATE_BYTES - 1,
            KMAC256_RATE_BYTES,
            KMAC256_RATE_BYTES + 1,
        ] {
            let mut context = Kmac256::new(&key, 64, b"My Tagged Application").unwrap();
            for chunk in message.chunks(chunk_size) {
                context.update(chunk).unwrap();
            }
            assert_eq!(
                context.finalize().unwrap().as_slice(),
                expected.as_slice(),
                "chunk size {chunk_size}"
            );
        }
    }

    #[test]
    fn input_bounds_fail_before_provider_use() {
        assert_eq!(
            kmac256(&[0; 3], b"", 32, b"").unwrap_err(),
            KmacError::InvalidKeyLength
        );
        assert_eq!(
            kmac256(&[0; 513], b"", 32, b"").unwrap_err(),
            KmacError::InvalidKeyLength
        );
        assert_eq!(
            kmac256(&[0; 32], b"", 0, b"").unwrap_err(),
            KmacError::InvalidOutputLength
        );
        assert_eq!(
            kmac256(&[0; 32], b"", 65, b"").unwrap_err(),
            KmacError::InvalidOutputLength
        );
        assert_eq!(
            kmac256(&[0; 32], b"", 32, &[0; 513]).unwrap_err(),
            KmacError::InvalidCustomizationLength
        );
    }

    #[test]
    fn rfc3394_section_4_6_and_nist_kw_kat_matches() {
        let kek: [u8; 32] = decode_hex(concat!(
            "000102030405060708090a0b0c0d0e0f",
            "101112131415161718191a1b1c1d1e1f"
        ))
        .try_into()
        .unwrap();
        let wrapped: [u8; 40] = decode_hex(concat!(
            "28c9f404c4b810f4cbccb35cfb87f826",
            "3f5786e2d80ed326cbc7f0e71a99f43b",
            "fb988b9b7a02dd21"
        ))
        .try_into()
        .unwrap();
        let expected = decode_hex(concat!(
            "00112233445566778899aabbccddeeff",
            "000102030405060708090a0b0c0d0e0f"
        ));

        assert_eq!(
            aes256_kw_unwrap_32(&kek, &wrapped).unwrap().as_slice(),
            expected
        );
        assert_eq!(
            aes256_kw_wrap_32(&kek, &expected.try_into().unwrap()).unwrap(),
            wrapped
        );
    }

    #[test]
    fn kw_provider_faults_never_signal_integrity_failure() {
        let kek = [0x52; 32];
        let wrapped = aes256_kw_wrap_32(&kek, &[0x93; 32]).unwrap();
        for (stage, expected) in [
            ("allocate", AesKwError::ProviderUnavailable),
            ("fetch", AesKwError::ProviderUnavailable),
            ("decrypt-init", AesKwError::ProviderOperationFailed),
            ("update", AesKwError::ProviderOperationFailed),
            ("final", AesKwError::ProviderOperationFailed),
        ] {
            KW_FAILURE.set(Some(stage));
            let result = aes256_kw_unwrap_32(&kek, &wrapped);
            assert_eq!(KW_FAILURE.get(), None, "{stage}");
            assert_eq!(result.err(), Some(expected), "{stage}");
        }
        assert!(aes256_kw_unwrap_32(&kek, &wrapped).is_ok());
    }

    #[test]
    fn unfamiliar_wrap_update_errors_are_terminal() {
        for errors in [
            vec![],
            vec![(6, 189)],
            vec![(57, 102)],
            vec![(57, 106), (6, 189)],
            vec![(6, 189), (57, 102)],
            vec![(57, 102), (6, 189), (6, 189)],
        ] {
            assert_eq!(
                classify_unwrap_update(errors.into_iter()),
                AesKwError::ProviderOperationFailed
            );
        }
    }

    #[test]
    fn aes_kw_integrity_failure_releases_no_output() {
        let kek = [0x5a_u8; 32];
        let mut wrapped = [0xa5_u8; 40];
        assert_eq!(
            aes256_kw_unwrap_32(&kek, &wrapped).unwrap_err(),
            AesKwError::IntegrityCheckFailed
        );

        // Also exercise a one-bit substitution of a valid RFC 3394 value.
        wrapped.copy_from_slice(&decode_hex(concat!(
            "28c9f404c4b810f4cbccb35cfb87f826",
            "3f5786e2d80ed326cbc7f0e71a99f43b",
            "fb988b9b7a02dd21"
        )));
        wrapped[39] ^= 1;
        assert_eq!(
            aes256_kw_unwrap_32(
                &decode_hex(concat!(
                    "000102030405060708090a0b0c0d0e0f",
                    "101112131415161718191a1b1c1d1e1f"
                ))
                .try_into()
                .unwrap(),
                &wrapped
            )
            .unwrap_err(),
            AesKwError::IntegrityCheckFailed
        );
    }
}
