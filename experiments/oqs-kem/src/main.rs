use std::{
    ffi::{c_char, c_int, c_void, CStr},
    ptr::NonNull,
};

extern "C" {
    fn OQS_version() -> *const c_char;
    fn OQS_KEM_new(name: *const c_char) -> *mut c_void;
    fn OQS_KEM_free(kem: *mut c_void);
    fn OQS_KEM_keypair(kem: *const c_void, public: *mut u8, secret: *mut u8) -> c_int;
    fn OQS_KEM_encaps(kem: *const c_void, ct: *mut u8, shared: *mut u8, public: *const u8)
        -> c_int;
    fn OQS_KEM_decaps(
        kem: *const c_void,
        shared: *mut u8,
        ct: *const u8,
        secret: *const u8,
    ) -> c_int;
    fn OQS_MEM_secure_bcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int;
    fn OQS_MEM_cleanse(ptr: *mut c_void, len: usize);
    fn qv_oqs_sizes(kem: *const c_void, sizes: *mut usize);
}

fn profile(name: &str) -> Option<(&'static CStr, [usize; 4])> {
    match name {
        "HQC-5" => Some((c"HQC-5", [7237, 14421, 32, 32])),
        "FrodoKEM-1344-AES" => Some((c"FrodoKEM-1344-AES", [21520, 21696, 43088, 32])),
        "FrodoKEM-1344-SHAKE" => Some((c"FrodoKEM-1344-SHAKE", [21520, 21696, 43088, 32])),
        _ => None,
    }
}

struct Kem(NonNull<c_void>);

impl Drop for Kem {
    fn drop(&mut self) {
        // SAFETY: this object owns one allocation returned by OQS_KEM_new.
        unsafe { OQS_KEM_free(self.0.as_ptr()) }
    }
}

struct Secret(Vec<u8>);

impl Secret {
    fn matches(&self, other: &Self) -> bool {
        // SAFETY: both slices are live and have equal checked length.
        self.0.len() == other.0.len()
            && unsafe {
                OQS_MEM_secure_bcmp(
                    self.0.as_ptr().cast(),
                    other.0.as_ptr().cast(),
                    self.0.len(),
                ) == 0
            }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: the vector is live and uniquely borrowed for exactly its current length.
        unsafe { OQS_MEM_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}

fn probe(name: &str) -> Result<[usize; 4], &'static str> {
    let (id, expected) = profile(name).ok_or("unsupported parameter set")?;
    // SAFETY: OQS_version returns a static C string and id has static storage.
    let kem = unsafe {
        if CStr::from_ptr(OQS_version()) != c"0.17.0" {
            return Err("unexpected liboqs version");
        }
        Kem(NonNull::new(OQS_KEM_new(id.as_ptr())).ok_or("provider unavailable")?)
    };
    let ctx = kem.0.as_ptr();
    let mut sizes = [0usize; 4];
    // SAFETY: the C helper reads a live OQS_KEM and initializes exactly four size_t fields.
    unsafe { qv_oqs_sizes(ctx, sizes.as_mut_ptr()) };
    if sizes != expected {
        return Err("unexpected provider layout");
    }
    let [pk_len, ct_len, sk_len, ss_len] = sizes;
    let mut public = vec![0u8; pk_len];
    let mut ct = vec![0u8; ct_len];
    let mut secret = Secret(vec![0u8; sk_len]);
    let mut shared = Secret(vec![0u8; ss_len]);
    let mut opened = Secret(vec![0u8; ss_len]);
    let mut rejected = Secret(vec![0u8; ss_len]);
    // SAFETY: each input and output is a distinct live allocation with the size just
    // obtained from this provider. No reference or pointer escapes the producing call.
    unsafe {
        if OQS_KEM_keypair(ctx, public.as_mut_ptr(), secret.0.as_mut_ptr()) != 0 {
            return Err("key generation failed");
        }
        if OQS_KEM_encaps(ctx, ct.as_mut_ptr(), shared.0.as_mut_ptr(), public.as_ptr()) != 0 {
            return Err("encapsulation failed");
        }
        let decaps = |output: &mut Secret, ciphertext: &[u8]| {
            OQS_KEM_decaps(
                ctx,
                output.0.as_mut_ptr(),
                ciphertext.as_ptr(),
                secret.0.as_ptr(),
            ) == 0
        };
        if !decaps(&mut opened, &ct) || !opened.matches(&shared) {
            return Err("decapsulation failed");
        }
        ct[0] ^= 1;
        if !decaps(&mut rejected, &ct)
            || !decaps(&mut opened, &ct)
            || rejected.matches(&shared)
            || !rejected.matches(&opened)
        {
            return Err("implicit rejection failed");
        }
    }
    Ok(sizes)
}

fn main() -> Result<(), &'static str> {
    let mut args = std::env::args().skip(1);
    let name = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or("supply one exact parameter set")?;
    let [pk, ct, sk, ss] = probe(&name)?;
    println!("{name} pk={pk} ct={ct} sk={sk} ss={ss} roundtrip=pass implicit-rejection=pass");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_names_and_layouts() {
        assert!(profile("HQC-5").is_some());
        assert_eq!(profile("FrodoKEM-1344-SHAKE").unwrap().1[2], 43088);
        for name in ["", "hqc-5", "HQC-5-v5.0", "eFrodoKEM-1344-SHAKE", "auto"] {
            assert_eq!(probe(name), Err("unsupported parameter set"));
        }
    }

    #[test]
    fn all_admitted_profiles_roundtrip_and_implicitly_reject() {
        for name in ["HQC-5", "FrodoKEM-1344-SHAKE", "FrodoKEM-1344-AES"] {
            assert_eq!(probe(name).unwrap(), profile(name).unwrap().1);
        }
    }
}
