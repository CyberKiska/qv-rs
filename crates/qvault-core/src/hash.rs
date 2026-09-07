use sha2::{Digest, Sha256};
use sha3::{Sha3_256, Sha3_512};
use zeroize::ZeroizeOnDrop;

const _: fn() = || {
    fn require_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    require_zeroize_on_drop::<Sha3_256>();
    require_zeroize_on_drop::<Sha3_512>();
};

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

pub fn sha3_256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn sha3_512(bytes: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn sha3_512_hex(bytes: &[u8]) -> String {
    hex::encode(sha3_512(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_provider_matches_fips_202_examples() {
        assert_eq!(
            hex::encode(sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex::encode(sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn sha3_512_rate_boundaries_and_chunking_match_pinned_kats() {
        const KATS: &[(usize, &str)] = &[
            (71, "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c"),
            (72, "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07"),
            (73, "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465ae55ec527257d5d5e1cfdbf5d6799bea1004b6186f5108c74e3b92fe924166558"),
            (143, "eb9748309c6b70ffe82820052ad26ea99f43968d2af359adc804b2a76741a62ea8d710f018ea113c2259d0bd6687e3838602ae6c1dff727ae985f059141c7217"),
            (144, "e1951b8bcb58ca75a34af80a7a2b765cad4257fe383a79b55bf21f180b75f6e5b08f09598851eeea7d13486387618d6c6bf88cf23c0088a3f783f59a06d60493"),
            (145, "1abec62dce93a6775cd2ec0098d7264676a21e644c7c1b80580c305cfde31b7d5848c63af4d0e7cfeda2e5076a32dbd632665fbb1e7f06651b2ed4d7341ac844"),
        ];

        for &(length, expected) in KATS {
            let bytes: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            assert_eq!(hex::encode(sha3_512(&bytes)), expected);

            for chunk_bytes in [1, 7, 71, 72, 73] {
                let mut hasher = Sha3_512::new();
                for chunk in bytes.chunks(chunk_bytes) {
                    hasher.update(chunk);
                }
                let output: [u8; 64] = hasher.finalize().into();
                assert_eq!(hex::encode(output), expected);
            }
        }
    }
}
