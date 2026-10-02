//! Opens the V3 protected recipient-key backup: a standard RFC 5958
//! `EncryptedPrivateKeyInfo` using RFC 8018 PBES2 (PBKDF2-HMAC-SHA256, 16-byte
//! salt, 2,048 iterations, AES-256-CBC) over the 86-byte seed-only RFC 9935
//! ML-KEM-1024 private key, exactly 198 bytes. OpenSSL does all cryptography;
//! nothing of PBES2 is reimplemented here. The closed profile is checked before
//! any decryption, and only the 64-byte seed leaves this module, taken from the
//! transient RFC 9935 `both` re-export after an exact length and prefix check.
use core::fmt;
use std::env;

use openssl::pkey::PKey;
use zeroize::Zeroizing;

use crate::{clear_error_queue, runtime_version_number, EXPECTED_OPENSSL_RUNTIME_VERSION};

/// The only accepted encoding length.
pub const PKCS8_BACKUP_BYTES: usize = 198;
/// The backup secret: 64 lowercase hexadecimal characters (a generated 256-bit value).
pub const PKCS8_BACKUP_SECRET_BYTES: usize = 64;

const PREFIX: [u8; 35] = [
    0x30, 0x81, 0xc3, 0x30, 0x5f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d,
    0x30, 0x52, 0x30, 0x31, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30,
    0x24, 0x04, 0x10,
];
const SALT_BYTES: usize = 16;
const MIDDLE: [u8; 33] = [
    0x02, 0x02, 0x08, 0x00, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09,
    0x05, 0x00, 0x30, 0x1d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a, 0x04,
    0x10,
];
const SALT_END: usize = PREFIX.len() + SALT_BYTES;
const IV_START: usize = SALT_END + MIDDLE.len();
const CIPHERTEXT_TAG: usize = IV_START + 16;
const CIPHERTEXT_BYTES: usize = 96;

// RFC 9935 `both` export of an imported ML-KEM-1024 seed-only key: prefix (which
// carries the algorithm identifier), 64-byte seed, expanded-key header, 3,168-byte key.
const BOTH_PREFIX: [u8; 30] = [
    0x30, 0x82, 0x0c, 0xbe, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
    0x03, 0x04, 0x04, 0x03, 0x04, 0x82, 0x0c, 0xaa, 0x30, 0x82, 0x0c, 0xa6, 0x04, 0x40,
];
const SEED_BYTES: usize = 64;
const EXPANDED_KEY_HEADER: [u8; 4] = [0x04, 0x82, 0x0c, 0x60];
const EXPANDED_KEY_BYTES: usize = 3_168;
const BOTH_BYTES: usize =
    BOTH_PREFIX.len() + SEED_BYTES + EXPANDED_KEY_HEADER.len() + EXPANDED_KEY_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pkcs8BackupError {
    /// The linked OpenSSL is not the exact reviewed runtime.
    UnsupportedRuntime,
    /// `OPENSSL_CONF` or `OPENSSL_CONF_INCLUDE` is set: the default library
    /// context would read operator configuration that could change providers.
    AmbientConfiguration,
    /// The bytes are not the closed 198-byte container profile.
    UnsupportedProfile,
    /// A wrong secret, damage or an unusable container: one coarse class.
    DecryptionFailed,
    /// A valid container for something other than an ML-KEM-1024 seed-only key.
    UnexpectedKey,
}

impl fmt::Display for Pkcs8BackupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedRuntime => "OpenSSL runtime is not the reviewed version",
            Self::AmbientConfiguration => {
                "OPENSSL_CONF or OPENSSL_CONF_INCLUDE is set; refusing ambient configuration"
            }
            Self::UnsupportedProfile => "unsupported key-backup container profile",
            Self::DecryptionFailed => "key backup could not be opened",
            Self::UnexpectedKey => "key backup does not hold an ML-KEM-1024 seed-only key",
        })
    }
}

impl std::error::Error for Pkcs8BackupError {}

/// Byte-for-byte profile check; no decryption work precedes it. Salt and IV are
/// the only free header bytes.
fn validate_profile(backup: &[u8]) -> Result<(), Pkcs8BackupError> {
    let fixed = backup.len() == PKCS8_BACKUP_BYTES
        && backup[..PREFIX.len()] == PREFIX
        && backup[SALT_END..IV_START] == MIDDLE
        && backup[CIPHERTEXT_TAG] == 0x04
        && usize::from(backup[CIPHERTEXT_TAG + 1]) == CIPHERTEXT_BYTES;
    if fixed {
        Ok(())
    } else {
        Err(Pkcs8BackupError::UnsupportedProfile)
    }
}

/// Decrypt the backup under the secret and return the 64-byte FIPS 203 seed
/// (`d || z`). The caller admits it through the unchanged seed-expansion and
/// reference checks. The `PKey` and OpenSSL's own copies cannot be wiped; every
/// buffer owned here is.
///
/// This uses OpenSSL's default library context, which has no PKCS#8 decoder
/// variant that takes a private one, so it must be the first OpenSSL use of the
/// process and refuses ambient configuration.
pub fn open_ml_kem_1024_seed_backup(
    backup: &[u8],
    secret: &[u8; PKCS8_BACKUP_SECRET_BYTES],
) -> Result<Zeroizing<[u8; SEED_BYTES]>, Pkcs8BackupError> {
    open_with_environment(backup, secret, &|name| env::var_os(name).is_some())
}

fn open_with_environment(
    backup: &[u8],
    secret: &[u8; PKCS8_BACKUP_SECRET_BYTES],
    is_set: &dyn Fn(&str) -> bool,
) -> Result<Zeroizing<[u8; SEED_BYTES]>, Pkcs8BackupError> {
    validate_profile(backup)?;
    if is_set("OPENSSL_CONF") || is_set("OPENSSL_CONF_INCLUDE") {
        return Err(Pkcs8BackupError::AmbientConfiguration);
    }
    openssl::init();
    if runtime_version_number() != EXPECTED_OPENSSL_RUNTIME_VERSION {
        return Err(Pkcs8BackupError::UnsupportedRuntime);
    }
    clear_error_queue();
    let key = PKey::private_key_from_pkcs8_passphrase(backup, secret).map_err(|_| {
        clear_error_queue();
        Pkcs8BackupError::DecryptionFailed
    })?;
    let both = Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| {
        clear_error_queue();
        Pkcs8BackupError::UnexpectedKey
    })?);
    let seed_end = BOTH_PREFIX.len() + SEED_BYTES;
    if both.len() != BOTH_BYTES
        || both[..BOTH_PREFIX.len()] != BOTH_PREFIX
        || both[seed_end..seed_end + EXPANDED_KEY_HEADER.len()] != EXPANDED_KEY_HEADER
    {
        return Err(Pkcs8BackupError::UnexpectedKey);
    }
    let mut seed = Zeroizing::new([0_u8; SEED_BYTES]);
    seed.copy_from_slice(&both[BOTH_PREFIX.len()..seed_end]);
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8; 64] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // Public synthetic vectors exported by the V3 JavaScript key-backup path.
    const FIXTURE: &str = include_str!("../tests/data/pkcs8-backup-fixture.hex");
    const PROVISIONED: &str = include_str!("../tests/data/pkcs8-backup-provisioned.hex");
    const PROVISIONED_SEED: &str = include_str!("../tests/data/pkcs8-backup-provisioned-seed.hex");
    const ML_KEM_512: &str = include_str!("../tests/data/pkcs8-backup-ml-kem-512.hex");
    const ML_KEM_768: &str = include_str!("../tests/data/pkcs8-backup-ml-kem-768.hex");

    fn hex(value: &str) -> Vec<u8> {
        let digits: Vec<u8> = value.trim().bytes().collect();
        assert!(digits.len().is_multiple_of(2));
        let (pairs, _) = digits.as_chunks::<2>();
        pairs
            .iter()
            .map(|pair| {
                let nibble = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("test vector is lowercase hexadecimal"),
                };
                (nibble(pair[0]) << 4) | nibble(pair[1])
            })
            .collect()
    }

    #[test]
    fn the_committed_vectors_open_to_their_seeds() {
        let fixture = open_ml_kem_1024_seed_backup(&hex(FIXTURE), SECRET).expect("fixture");
        let expected: Vec<u8> = (1..=64).collect();
        assert_eq!(fixture.as_slice(), expected.as_slice());
        let provisioned =
            open_ml_kem_1024_seed_backup(&hex(PROVISIONED), SECRET).expect("provisioned");
        assert_eq!(provisioned.as_slice(), hex(PROVISIONED_SEED).as_slice());
        assert_ne!(provisioned.as_slice(), fixture.as_slice());
    }

    #[test]
    fn a_wrong_secret_or_damaged_ciphertext_never_returns_the_original_seed() {
        let backup = hex(FIXTURE);
        let original = open_ml_kem_1024_seed_backup(&backup, SECRET).expect("fixture");
        let mut wrong = *SECRET;
        wrong[0] = b'f';
        assert_eq!(
            open_ml_kem_1024_seed_backup(&backup, &wrong).unwrap_err(),
            Pkcs8BackupError::DecryptionFailed
        );
        // CBC is not authenticated: damage inside the key bytes may decrypt to a
        // different seed, which the caller's public-reference check then refuses;
        // damage to the padding block is refused here. Neither returns the original.
        let mut refused = 0;
        for index in [
            IV_START + 16,
            130,
            150,
            180,
            PKCS8_BACKUP_BYTES - 2,
            PKCS8_BACKUP_BYTES - 1,
        ] {
            let mut damaged = backup.clone();
            damaged[index] ^= 1;
            match open_ml_kem_1024_seed_backup(&damaged, SECRET) {
                Err(_) => refused += 1,
                Ok(seed) => assert_ne!(seed.as_slice(), original.as_slice(), "{index}"),
            }
        }
        assert!(
            refused > 0,
            "padding damage is detected by the container itself"
        );
    }

    #[test]
    fn only_the_closed_profile_is_admitted_before_any_decryption() {
        let backup = hex(FIXTURE);
        // Every fixed octet: header and OIDs, PRF, iteration count, cipher OID, tag.
        let fixed: Vec<usize> = (0..PREFIX.len())
            .chain(SALT_END..IV_START)
            .chain([CIPHERTEXT_TAG, CIPHERTEXT_TAG + 1])
            .collect();
        assert_eq!(fixed.len(), 70);
        for index in fixed {
            let mut mutated = backup.clone();
            mutated[index] ^= 1;
            assert_eq!(
                open_ml_kem_1024_seed_backup(&mutated, SECRET).unwrap_err(),
                Pkcs8BackupError::UnsupportedProfile,
                "octet {index}"
            );
        }
        // The withdrawn 199-byte profile (1,000,000 iterations), truncation, extension and filler.
        let mut old = vec![
            0x30, 0x81, 0xc4, 0x30, 0x60, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        ];
        old.extend_from_slice(&[
            0x0d, 0x01, 0x05, 0x0d, 0x30, 0x53, 0x30, 0x32, 0x06, 0x09, 0x2a,
        ]);
        old.resize(199, 0);
        for bad in [
            old,
            backup[..PKCS8_BACKUP_BYTES - 1].to_vec(),
            [backup.clone(), vec![0]].concat(),
            vec![0; PKCS8_BACKUP_BYTES],
            Vec::new(),
        ] {
            assert_eq!(
                open_ml_kem_1024_seed_backup(&bad, SECRET).unwrap_err(),
                Pkcs8BackupError::UnsupportedProfile
            );
        }
    }

    #[test]
    fn another_ml_kem_parameter_set_in_the_same_profile_is_refused_after_decryption() {
        for vector in [ML_KEM_512, ML_KEM_768] {
            let backup = hex(vector);
            assert!(
                validate_profile(&backup).is_ok(),
                "the profile alone cannot tell"
            );
            assert_eq!(
                open_ml_kem_1024_seed_backup(&backup, SECRET).unwrap_err(),
                Pkcs8BackupError::UnexpectedKey
            );
        }
    }

    #[test]
    fn ambient_openssl_configuration_is_refused_before_any_openssl_work() {
        let backup = hex(FIXTURE);
        for name in ["OPENSSL_CONF", "OPENSSL_CONF_INCLUDE"] {
            let set = |queried: &str| queried == name;
            assert_eq!(
                open_with_environment(&backup, SECRET, &set).unwrap_err(),
                Pkcs8BackupError::AmbientConfiguration,
                "{name}"
            );
            // The profile is checked first, so a bad container never reaches the environment.
            assert_eq!(
                open_with_environment(&backup[..10], SECRET, &set).unwrap_err(),
                Pkcs8BackupError::UnsupportedProfile
            );
        }
        let none = |_: &str| false;
        assert!(open_with_environment(&backup, SECRET, &none).is_ok());
    }
}
