// Offline comparison of synthetic public KAT vectors from the pinned liboqs tool.
#include <botan/frodokem.h>
#include <botan/hex.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>
#include <oqs/oqs.h>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

static void expect(std::istream& input, const std::string& token) {
    for (char c : token) {
        if (input.get() != c) throw std::runtime_error("invalid KAT field");
    }
}

static std::vector<uint8_t> read_hex(std::istream& input, const char* field, size_t bytes) {
    expect(input, std::string(field) + " = ");
    std::string hex(2 * bytes, '\0');
    if (!input.read(hex.data(), static_cast<std::streamsize>(hex.size()))) {
        throw std::runtime_error("truncated KAT");
    }
    expect(input, "\n");
    return Botan::hex_decode(hex, false);
}

int main(int argc, char** argv) try {
    if (argc != 2) return 2;
    const std::string name(argv[1]);
    if (name != "FrodoKEM-1344-AES" && name != "FrodoKEM-1344-SHAKE") return 2;
    const Botan::FrodoKEMMode mode(name);
    const std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> kem(OQS_KEM_new(name.c_str()), OQS_KEM_free);
    if (!kem || kem->length_public_key != 21520 || kem->length_ciphertext != 21696 ||
        kem->length_secret_key != 43088 || kem->length_shared_secret != 32) return 3;
    std::ifstream input("/dev/fd/3");
    for (size_t i = 0; i < 100; ++i) {
        if (i) expect(input, "\n");
        expect(input, "count = " + std::to_string(i) + "\n");
        read_hex(input, "seed", 48);
        const auto public_key = read_hex(input, "pk", kem->length_public_key);
        const auto secret_key = read_hex(input, "sk", kem->length_secret_key);
        auto ct = read_hex(input, "ct", kem->length_ciphertext);
        const auto expected = read_hex(input, "ss", kem->length_shared_secret);

        Botan::FrodoKEM_PrivateKey priv(secret_key, mode);
        if (priv.raw_public_key_bits() != public_key) return 4;
        Botan::PK_KEM_Decryptor opener(priv, Botan::system_rng(), "Raw");
        if (!std::ranges::equal(opener.decrypt(ct, 0), expected)) return 5;

        Botan::PK_KEM_Encryptor creator(priv, "Raw");
        auto fresh = creator.encrypt(Botan::system_rng(), 0);
        std::vector<uint8_t> check(kem->length_shared_secret);
        if (fresh.encapsulated_shared_key().size() != kem->length_ciphertext ||
            OQS_KEM_decaps(kem.get(), check.data(), fresh.encapsulated_shared_key().data(), secret_key.data()) != OQS_SUCCESS ||
            !std::ranges::equal(check, fresh.shared_key())) return 6;

        ct[0] ^= 1;
        auto rejected = opener.decrypt(ct, 0);
        if (OQS_KEM_decaps(kem.get(), check.data(), ct.data(), secret_key.data()) != OQS_SUCCESS ||
            !std::ranges::equal(check, rejected) || std::ranges::equal(rejected, expected)) return 7;
    }
    if (input.peek() != std::char_traits<char>::eof()) return 8;
    std::cout << name << " 100 KAT public key+decapsulation comparisons, 100 reverse encapsulations and 100 rejection-key comparisons passed\n";
    return 0;
} catch (const std::exception&) {
    std::cerr << "Invalid synthetic transcript or provider failure\n";
    return 1;
}
