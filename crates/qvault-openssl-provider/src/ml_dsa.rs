//! ML-DSA-87 signing for the V3 personal reshare continuity receipt: pure FIPS 204
//! signing with a context string, through OpenSSL's EVP digest-sign interface with
//! no digest. The key is an RFC 9881 `PrivateKeyInfo` in any of its three forms;
//! its public key must encode as the ML-DSA-87 `SubjectPublicKeyInfo`. Callers verify
//! every signature independently before relying on it.
use core::fmt;
use std::env;

use openssl::md_ctx::MdCtx;
use openssl::pkey::{PKey, Private, Public};

use crate::pkcs8_backup::check_environment;
use crate::{clear_error_queue, Pkcs8BackupError};

pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;
/// The id-ml-dsa-87 `SubjectPublicKeyInfo` prefix (RFC 9881), before the raw public key.
pub const ML_DSA_87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaError {
    /// The linked OpenSSL is not the exact reviewed runtime.
    UnsupportedRuntime,
    /// `OPENSSL_CONF` or `OPENSSL_CONF_INCLUDE` is set.
    AmbientConfiguration,
    /// Not one complete DER `PrivateKeyInfo` of an ML-DSA-87 key.
    UnexpectedKey,
    /// OpenSSL refused the signing operation.
    SignFailed,
}

impl fmt::Display for MlDsaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedRuntime => "OpenSSL runtime is not the reviewed version",
            Self::AmbientConfiguration => {
                "OPENSSL_CONF or OPENSSL_CONF_INCLUDE is set; refusing ambient configuration"
            }
            Self::UnexpectedKey => "signing key is not one ML-DSA-87 PKCS#8 private key",
            Self::SignFailed => "ML-DSA-87 signing failed",
        })
    }
}

impl std::error::Error for MlDsaError {}

/// One DER SEQUENCE whose length octets account for every input byte: OpenSSL's
/// parser alone would accept trailing bytes.
fn one_sequence(der: &[u8]) -> bool {
    let (Some(&0x30), Some(&first)) = (der.first(), der.get(1)) else {
        return false;
    };
    let (header, length) = match first {
        0..=0x7f => (2, usize::from(first)),
        0x81 => match der.get(2) {
            Some(&length) if length >= 0x80 => (3, usize::from(length)),
            _ => return false,
        },
        0x82 => match (der.get(2), der.get(3)) {
            (Some(&high), Some(&low)) if high != 0 => {
                (4, usize::from(high) << 8 | usize::from(low))
            }
            _ => return false,
        },
        _ => return false,
    };
    header + length == der.len()
}

/// An ML-DSA-87 private key held by OpenSSL, which clears it when freed. No `Debug`.
pub struct MlDsa87SigningKey {
    key: PKey<Private>,
    public_key: Box<[u8; ML_DSA_87_PUBLIC_KEY_BYTES]>,
}

impl MlDsa87SigningKey {
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, MlDsaError> {
        Self::from_pkcs8_der_with_environment(der, &|name| env::var_os(name).is_some())
    }

    fn from_pkcs8_der_with_environment(
        der: &[u8],
        is_set: &dyn Fn(&str) -> bool,
    ) -> Result<Self, MlDsaError> {
        if !one_sequence(der) {
            return Err(MlDsaError::UnexpectedKey);
        }
        check_environment(is_set).map_err(|error| match error {
            Pkcs8BackupError::AmbientConfiguration => MlDsaError::AmbientConfiguration,
            _ => MlDsaError::UnsupportedRuntime,
        })?;
        let unexpected = |_| {
            clear_error_queue();
            MlDsaError::UnexpectedKey
        };
        let key = PKey::private_key_from_pkcs8(der).map_err(unexpected)?;
        let spki = key.public_key_to_der().map_err(unexpected)?;
        if spki.len() != ML_DSA_87_SPKI_PREFIX.len() + ML_DSA_87_PUBLIC_KEY_BYTES
            || spki[..ML_DSA_87_SPKI_PREFIX.len()] != ML_DSA_87_SPKI_PREFIX
        {
            return Err(MlDsaError::UnexpectedKey);
        }
        let mut public_key = Box::new([0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]);
        public_key.copy_from_slice(&spki[ML_DSA_87_SPKI_PREFIX.len()..]);
        Ok(Self { key, public_key })
    }

    pub fn raw_public_key(&self) -> &[u8; ML_DSA_87_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub fn public_key_spki(&self) -> Vec<u8> {
        [ML_DSA_87_SPKI_PREFIX.as_slice(), self.public_key.as_slice()].concat()
    }

    /// Pure ML-DSA-87 over `message` with the FIPS 204 context string `context`.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, MlDsaError> {
        let failed = |_| {
            clear_error_queue();
            MlDsaError::SignFailed
        };
        if context.len() > 255 {
            return Err(MlDsaError::SignFailed);
        }
        let mut digest_context = MdCtx::new().map_err(failed)?;
        digest_context
            .digest_sign_init(None, &self.key)
            .map_err(failed)?
            .set_context_string(context)
            .map_err(failed)?;
        let mut signature = Vec::with_capacity(ML_DSA_87_SIGNATURE_BYTES);
        digest_context
            .digest_sign_to_vec(message, &mut signature)
            .map_err(failed)?;
        if signature.len() != ML_DSA_87_SIGNATURE_BYTES {
            return Err(MlDsaError::SignFailed);
        }
        Ok(signature)
    }
}

/// Verify an ML-DSA-87 signature under its context string. The public key is the exact
/// 2,614-byte SubjectPublicKeyInfo, which OpenSSL must re-encode identically; any other key is
/// `UnexpectedKey`. A signature that does not verify, including one of another length, is
/// `Ok(false)`.
pub fn verify_ml_dsa_87(
    spki: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, MlDsaError> {
    verify_with_environment(spki, context, message, signature, &|name| {
        env::var_os(name).is_some()
    })
}

fn verify_with_environment(
    spki: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
    is_set: &dyn Fn(&str) -> bool,
) -> Result<bool, MlDsaError> {
    if spki.len() != ML_DSA_87_SPKI_PREFIX.len() + ML_DSA_87_PUBLIC_KEY_BYTES
        || spki[..ML_DSA_87_SPKI_PREFIX.len()] != ML_DSA_87_SPKI_PREFIX
    {
        return Err(MlDsaError::UnexpectedKey);
    }
    check_environment(is_set).map_err(|error| match error {
        Pkcs8BackupError::AmbientConfiguration => MlDsaError::AmbientConfiguration,
        _ => MlDsaError::UnsupportedRuntime,
    })?;
    let key: PKey<Public> = PKey::public_key_from_der(spki).map_err(|_| {
        clear_error_queue();
        MlDsaError::UnexpectedKey
    })?;
    if key.public_key_to_der().ok().as_deref() != Some(spki) {
        clear_error_queue();
        return Err(MlDsaError::UnexpectedKey);
    }
    if signature.len() != ML_DSA_87_SIGNATURE_BYTES || context.len() > 255 {
        return Ok(false);
    }
    let verified = (|| {
        let mut digest_context = MdCtx::new()?;
        digest_context
            .digest_verify_init(None, &key)?
            .set_context_string(context)?;
        digest_context.digest_verify(message, signature)
    })();
    clear_error_queue();
    Ok(verified.unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen, SerDes, Verifier};

    // RFC 9881 seed-only PrivateKeyInfo of id-ml-dsa-87, before the 32-byte seed.
    const SEED_KEY_PREFIX: [u8; 22] = [
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, 0x13, 0x04, 0x22, 0x80, 0x20,
    ];

    fn seed_key(seed: &[u8; 32]) -> Vec<u8> {
        [SEED_KEY_PREFIX.as_slice(), seed].concat()
    }

    #[test]
    fn verification_takes_the_exact_key_context_and_message() {
        let key = MlDsa87SigningKey::from_pkcs8_der(&seed_key(&[9_u8; 32])).expect("key");
        let other = MlDsa87SigningKey::from_pkcs8_der(&seed_key(&[8_u8; 32])).expect("key");
        let context = b"QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1";
        let signature = key.sign(context, b"record").expect("sign");
        let spki = key.public_key_spki();
        assert_eq!(
            verify_ml_dsa_87(&spki, context, b"record", &signature),
            Ok(true)
        );
        assert_eq!(
            verify_ml_dsa_87(&spki, b"other", b"record", &signature),
            Ok(false)
        );
        assert_eq!(
            verify_ml_dsa_87(&spki, context, b"recorD", &signature),
            Ok(false)
        );
        assert_eq!(
            verify_ml_dsa_87(&spki, context, b"record", &signature[1..]),
            Ok(false)
        );
        let mut flipped = signature.clone();
        flipped[100] ^= 1;
        assert_eq!(
            verify_ml_dsa_87(&spki, context, b"record", &flipped),
            Ok(false)
        );
        assert_eq!(
            verify_ml_dsa_87(&other.public_key_spki(), context, b"record", &signature),
            Ok(false)
        );
        assert_eq!(
            verify_ml_dsa_87(&spki[..spki.len() - 1], context, b"record", &signature),
            Err(MlDsaError::UnexpectedKey)
        );
        let mut trailing = spki.clone();
        trailing.push(0);
        assert_eq!(
            verify_ml_dsa_87(&trailing, context, b"record", &signature),
            Err(MlDsaError::UnexpectedKey)
        );
        assert_eq!(
            verify_with_environment(&spki, context, b"record", &signature, &|name| name
                == "OPENSSL_CONF"),
            Err(MlDsaError::AmbientConfiguration)
        );
    }

    #[test]
    fn openssl_signatures_verify_under_fips204_with_their_context_only() {
        let seed = [7_u8; 32];
        let key = MlDsa87SigningKey::from_pkcs8_der(&seed_key(&seed)).expect("seed-only key");
        let (public, _) = ml_dsa_87::KG::keygen_from_seed(&seed);
        assert_eq!(key.raw_public_key(), &public.clone().into_bytes());
        let spki = key.public_key_spki();
        assert_eq!(spki.len(), 2_614);
        let message = b"canonical continuity record";
        let context = b"QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1";
        let first = key.sign(context, message).expect("sign");
        let second = key.sign(context, message).expect("sign");
        let signature: [u8; ML_DSA_87_SIGNATURE_BYTES] = first.as_slice().try_into().unwrap();
        assert!(public.verify(message, &signature, context));
        assert!(!public.verify(message, &signature, b"another context"));
        assert!(!public.verify(b"another record", &signature, context));
        // Hedged signing: the same record signs differently each time.
        assert_ne!(first, second);
        assert!(public.verify(message, &second.as_slice().try_into().unwrap(), context));
    }

    #[test]
    fn only_one_complete_ml_dsa_87_key_is_admitted() {
        let der = seed_key(&[9_u8; 32]);
        let refused = |bytes: &[u8]| MlDsa87SigningKey::from_pkcs8_der(bytes).err();
        assert_eq!(
            refused(&[der.clone(), vec![0]].concat()),
            Some(MlDsaError::UnexpectedKey)
        );
        assert_eq!(
            refused(&der[..der.len() - 1]),
            Some(MlDsaError::UnexpectedKey)
        );
        assert_eq!(refused(&[]), Some(MlDsaError::UnexpectedKey));
        // id-ml-dsa-65 (…03 12) with a 32-byte seed is a valid key of another parameter set.
        let mut other = der.clone();
        other[17] = 0x12;
        assert_eq!(refused(&other), Some(MlDsaError::UnexpectedKey));
        // An ML-KEM-1024 seed key is not a signing key.
        let mut kem = vec![
            0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x04, 0x03, 0x04, 0x42, 0x80, 0x40,
        ];
        kem.extend_from_slice(&[1_u8; 64]);
        assert_eq!(refused(&kem), Some(MlDsaError::UnexpectedKey));
        let set = |name: &str| name == "OPENSSL_CONF";
        assert_eq!(
            MlDsa87SigningKey::from_pkcs8_der_with_environment(&der, &set).err(),
            Some(MlDsaError::AmbientConfiguration)
        );
        assert!(MlDsa87SigningKey::from_pkcs8_der(&der).is_ok());
    }
}
