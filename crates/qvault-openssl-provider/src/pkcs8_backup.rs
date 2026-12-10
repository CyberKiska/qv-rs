//! Writes and opens the V3 protected recipient-key backup: a standard RFC 5958
//! `EncryptedPrivateKeyInfo` using RFC 8018 PBES2 (PBKDF2-HMAC-SHA256, 16-byte
//! salt, 2,048 iterations, AES-256-CBC) over the 86-byte seed-only RFC 9935
//! ML-KEM-1024 private key, exactly 198 bytes. OpenSSL's `PKCS8_encrypt` and
//! `PKCS8_decrypt` do all cryptography; nothing of PBES2 is reimplemented here.
//! Both directions handle the `PrivateKeyInfo` itself, never a key object, so
//! neither depends on which form OpenSSL would export a key in. The closed profile
//! is checked before any decryption, and only the 64-byte seed leaves the opener.
use core::fmt;
use std::env;
use std::os::raw::{c_char, c_int, c_long, c_uchar};
use std::ptr;

use openssl_sys::{EVP_CIPHER, PKCS8_PRIV_KEY_INFO};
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

// RFC 9935 seed-only PrivateKeyInfo of ML-KEM-1024: version 0, id-alg-ml-kem-1024 with
// absent parameters, and the private key [0] IMPLICIT OCTET STRING (SIZE (64)).
const SEED_KEY_PREFIX: [u8; 22] = [
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x03, 0x04, 0x42, 0x80, 0x40,
];
const SEED_BYTES: usize = 64;
const SEED_KEY_BYTES: usize = SEED_KEY_PREFIX.len() + SEED_BYTES;
const PBKDF2_ITERATIONS: c_int = 2_048;

#[allow(non_camel_case_types)]
enum X509_SIG {}

// libcrypto symbols that openssl-sys does not bind. The library is the reviewed static build.
extern "C" {
    fn PKCS8_encrypt(
        pbe_nid: c_int,
        cipher: *const EVP_CIPHER,
        pass: *const c_char,
        passlen: c_int,
        salt: *const c_uchar,
        saltlen: c_int,
        iter: c_int,
        p8inf: *mut PKCS8_PRIV_KEY_INFO,
    ) -> *mut X509_SIG;
    fn PKCS8_decrypt(
        p8: *const X509_SIG,
        pass: *const c_char,
        passlen: c_int,
    ) -> *mut PKCS8_PRIV_KEY_INFO;
    fn d2i_X509_SIG(
        a: *mut *mut X509_SIG,
        pp: *mut *const c_uchar,
        length: c_long,
    ) -> *mut X509_SIG;
    fn i2d_X509_SIG(a: *const X509_SIG, pp: *mut *mut c_uchar) -> c_int;
    fn X509_SIG_free(a: *mut X509_SIG);
    fn i2d_PKCS8_PRIV_KEY_INFO(a: *const PKCS8_PRIV_KEY_INFO, pp: *mut *mut c_uchar) -> c_int;
}

/// An owned `EncryptedPrivateKeyInfo`.
struct EncryptedInfo(*mut X509_SIG);

impl Drop for EncryptedInfo {
    fn drop(&mut self) {
        // SAFETY: the pointer came from OpenSSL, is non-null and is owned here alone.
        unsafe { X509_SIG_free(self.0) }
    }
}

/// An owned `PrivateKeyInfo`; OpenSSL clears its private-key octets when it is freed.
struct PrivateKeyInfo(*mut PKCS8_PRIV_KEY_INFO);

impl Drop for PrivateKeyInfo {
    fn drop(&mut self) {
        // SAFETY: the pointer came from OpenSSL, is non-null and is owned here alone.
        unsafe { openssl_sys::PKCS8_PRIV_KEY_INFO_free(self.0) }
    }
}

impl PrivateKeyInfo {
    fn parse(der: &[u8]) -> Option<Self> {
        let mut cursor = der.as_ptr();
        // SAFETY: `cursor` spans `der`, whose length bounds the parse.
        let info = unsafe {
            openssl_sys::d2i_PKCS8_PRIV_KEY_INFO(ptr::null_mut(), &mut cursor, der.len() as c_long)
        };
        let info = (!info.is_null()).then_some(Self(info))?;
        (cursor as usize - der.as_ptr() as usize == der.len()).then_some(info)
    }

    /// The DER encoding, into a buffer wiped on drop. Only a seed-only key of this length fits.
    fn encode(&self) -> Option<Zeroizing<[u8; SEED_KEY_BYTES]>> {
        // SAFETY: a null output pointer asks only for the encoded length.
        let length = unsafe { i2d_PKCS8_PRIV_KEY_INFO(self.0, ptr::null_mut()) };
        if usize::try_from(length).ok()? != SEED_KEY_BYTES {
            return None;
        }
        let mut output = Zeroizing::new([0_u8; SEED_KEY_BYTES]);
        let mut cursor = output.as_mut_ptr();
        // SAFETY: the buffer holds exactly the length OpenSSL just reported.
        let written = unsafe { i2d_PKCS8_PRIV_KEY_INFO(self.0, &mut cursor) };
        (usize::try_from(written).ok()? == SEED_KEY_BYTES).then_some(output)
    }
}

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
    /// The secret to seal under is not 64 lowercase hexadecimal characters.
    InvalidSecret,
    /// OpenSSL could not seal the key, or the sealed bytes did not reopen to it.
    SealFailed,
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
            Self::InvalidSecret => "key-backup secret is not 64 lowercase hexadecimal characters",
            Self::SealFailed => "key backup could not be written",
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

/// The default library context must not read operator configuration, and the linked
/// library must be the reviewed release.
pub(crate) fn check_environment(is_set: &dyn Fn(&str) -> bool) -> Result<(), Pkcs8BackupError> {
    if is_set("OPENSSL_CONF") || is_set("OPENSSL_CONF_INCLUDE") {
        return Err(Pkcs8BackupError::AmbientConfiguration);
    }
    openssl::init();
    if runtime_version_number() != EXPECTED_OPENSSL_RUNTIME_VERSION {
        return Err(Pkcs8BackupError::UnsupportedRuntime);
    }
    clear_error_queue();
    Ok(())
}

/// Decrypt the backup under the secret and return the 64-byte FIPS 203 seed
/// (`d || z`). The caller admits it through the unchanged seed-expansion and
/// reference checks. Every buffer owned here is wiped; OpenSSL clears its own.
///
/// This uses OpenSSL's default library context, which has no PKCS#8 decoder
/// variant that takes a private one, so it refuses ambient configuration.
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
    check_environment(is_set)?;
    let failed = |error| {
        clear_error_queue();
        error
    };
    let mut cursor = backup.as_ptr();
    // SAFETY: `cursor` spans the 198 checked bytes, whose length bounds the parse.
    let encrypted = unsafe { d2i_X509_SIG(ptr::null_mut(), &mut cursor, backup.len() as c_long) };
    if encrypted.is_null() {
        return Err(failed(Pkcs8BackupError::UnsupportedProfile));
    }
    let encrypted = EncryptedInfo(encrypted);
    if cursor as usize - backup.as_ptr() as usize != backup.len() {
        return Err(failed(Pkcs8BackupError::UnsupportedProfile));
    }
    // SAFETY: the container is live and the secret is 64 bytes.
    let info = unsafe {
        PKCS8_decrypt(
            encrypted.0,
            secret.as_ptr().cast(),
            PKCS8_BACKUP_SECRET_BYTES as c_int,
        )
    };
    if info.is_null() {
        return Err(failed(Pkcs8BackupError::DecryptionFailed));
    }
    let encoded = PrivateKeyInfo(info)
        .encode()
        .ok_or_else(|| failed(Pkcs8BackupError::UnexpectedKey))?;
    if encoded[..SEED_KEY_PREFIX.len()] != SEED_KEY_PREFIX {
        return Err(Pkcs8BackupError::UnexpectedKey);
    }
    let mut seed = Zeroizing::new([0_u8; SEED_BYTES]);
    seed.copy_from_slice(&encoded[SEED_KEY_PREFIX.len()..]);
    Ok(seed)
}

/// Seal a 64-byte FIPS 203 seed (`d || z`) under a generated secret of 64 lowercase
/// hexadecimal characters, as the closed 198-byte profile. The salt and IV come from
/// OpenSSL's DRBG. The result is reopened under the same secret and must give back the
/// same seed before it is returned.
pub fn seal_ml_kem_1024_seed_backup(
    seed: &[u8; SEED_BYTES],
    secret: &[u8; PKCS8_BACKUP_SECRET_BYTES],
) -> Result<Vec<u8>, Pkcs8BackupError> {
    seal_with_environment(seed, secret, &|name| env::var_os(name).is_some())
}

fn seal_with_environment(
    seed: &[u8; SEED_BYTES],
    secret: &[u8; PKCS8_BACKUP_SECRET_BYTES],
    is_set: &dyn Fn(&str) -> bool,
) -> Result<Vec<u8>, Pkcs8BackupError> {
    if !secret
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(Pkcs8BackupError::InvalidSecret);
    }
    check_environment(is_set)?;
    let failed = || {
        clear_error_queue();
        Pkcs8BackupError::SealFailed
    };
    let mut plain = Zeroizing::new([0_u8; SEED_KEY_BYTES]);
    plain[..SEED_KEY_PREFIX.len()].copy_from_slice(&SEED_KEY_PREFIX);
    plain[SEED_KEY_PREFIX.len()..].copy_from_slice(seed);
    let info = PrivateKeyInfo::parse(plain.as_slice()).ok_or_else(failed)?;
    // SAFETY: the cipher is static, the secret is 64 bytes, a null salt asks OpenSSL for
    // 16 random bytes, and `info` is live. -1 selects PBES2 with its default PRF,
    // HMAC-SHA256, which the profile check below pins.
    let encrypted = unsafe {
        PKCS8_encrypt(
            -1,
            openssl_sys::EVP_aes_256_cbc(),
            secret.as_ptr().cast(),
            PKCS8_BACKUP_SECRET_BYTES as c_int,
            ptr::null(),
            SALT_BYTES as c_int,
            PBKDF2_ITERATIONS,
            info.0,
        )
    };
    if encrypted.is_null() {
        return Err(failed());
    }
    let encrypted = EncryptedInfo(encrypted);
    // SAFETY: a null output pointer asks only for the encoded length.
    let length = unsafe { i2d_X509_SIG(encrypted.0, ptr::null_mut()) };
    if usize::try_from(length).ok() != Some(PKCS8_BACKUP_BYTES) {
        return Err(failed());
    }
    let mut backup = vec![0_u8; PKCS8_BACKUP_BYTES];
    let mut cursor = backup.as_mut_ptr();
    // SAFETY: the buffer holds exactly the length OpenSSL just reported.
    let written = unsafe { i2d_X509_SIG(encrypted.0, &mut cursor) };
    if usize::try_from(written).ok() != Some(PKCS8_BACKUP_BYTES) {
        return Err(failed());
    }
    validate_profile(&backup).map_err(|_| Pkcs8BackupError::SealFailed)?;
    match open_with_environment(&backup, secret, is_set) {
        Ok(reopened) if reopened.as_slice() == seed.as_slice() => Ok(backup),
        _ => Err(Pkcs8BackupError::SealFailed),
    }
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
    fn a_sealed_seed_is_the_closed_profile_and_reopens_to_it() {
        let seed: [u8; 64] = core::array::from_fn(|index| index as u8 + 1);
        let first = seal_ml_kem_1024_seed_backup(&seed, SECRET).expect("seal");
        assert_eq!(first.len(), PKCS8_BACKUP_BYTES);
        assert!(validate_profile(&first).is_ok());
        let reopened = open_ml_kem_1024_seed_backup(&first, SECRET).expect("open");
        assert_eq!(reopened.as_slice(), seed.as_slice());
        // The JavaScript fixture seals the same seed; only the salt, IV and ciphertext differ.
        let fixture = hex(FIXTURE);
        assert_eq!(first[..PREFIX.len()], fixture[..PREFIX.len()]);
        assert_eq!(first[SALT_END..IV_START], fixture[SALT_END..IV_START]);
        let second = seal_ml_kem_1024_seed_backup(&seed, SECRET).expect("seal");
        assert_ne!(
            first[PREFIX.len()..SALT_END],
            second[PREFIX.len()..SALT_END]
        );
        assert_ne!(
            first[IV_START..CIPHERTEXT_TAG],
            second[IV_START..CIPHERTEXT_TAG]
        );
        let mut wrong = *SECRET;
        wrong[63] = b'0';
        if let Ok(other) = open_ml_kem_1024_seed_backup(&first, &wrong) {
            assert_ne!(other.as_slice(), seed.as_slice());
        }
    }

    #[test]
    fn sealing_refuses_a_secret_outside_the_profile_and_ambient_configuration() {
        let seed = [3_u8; 64];
        for bad in [b'A', b'g', b' ', b'\n', 0] {
            let mut secret = *SECRET;
            secret[5] = bad;
            assert_eq!(
                seal_ml_kem_1024_seed_backup(&seed, &secret).unwrap_err(),
                Pkcs8BackupError::InvalidSecret
            );
        }
        let set = |name: &str| name == "OPENSSL_CONF_INCLUDE";
        assert_eq!(
            seal_with_environment(&seed, SECRET, &set).unwrap_err(),
            Pkcs8BackupError::AmbientConfiguration
        );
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
