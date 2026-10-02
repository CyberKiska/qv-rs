# PKCS#8 key-backup vectors

Public synthetic test material, never a real key or secret. Each `.hex` file is lowercase hexadecimal.
The secret for every container is `0123456789abcdef` repeated four times (the required generated
format, in a public test value).

| File | Content |
| --- | --- |
| `pkcs8-backup-fixture.hex` | the recipient fixture's seed `01..40` (the key of the committed sealed-recovery corpus), exported by the V3 JavaScript key-backup path |
| `pkcs8-backup-provisioned.hex`, `pkcs8-backup-provisioned-seed.hex` | a freshly provisioned random key, and its 64-byte seed recorded from the JavaScript side |
| `pkcs8-backup-ml-kem-512.hex`, `pkcs8-backup-ml-kem-768.hex` | containers in the same 198-byte profile holding another ML-KEM parameter set, which must be refused after decryption |
