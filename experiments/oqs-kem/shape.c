#include <oqs/oqs.h>

/* Keep the Rust side opaque. These public fields come from the headers of the
 * same pinned static library used for the calls below. */
void qv_oqs_sizes(const OQS_KEM *kem, size_t out[4]) {
    out[0] = kem->length_public_key;
    out[1] = kem->length_ciphertext;
    out[2] = kem->length_secret_key;
    out[3] = kem->length_shared_secret;
}
