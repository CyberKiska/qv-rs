# Ordinary maximum recovery

Two public synthetic audit capsules and their independent pin exercise the ordinary reader at exactly 8,388,608 bytes of encoded QVRP. Their single entry contains 8,388,062 bytes of 0x5a. The remaining 546 bytes are representation framing and manifest.

The JavaScript interoperability generator in `tests/helpers/v3-m2-recovery-fixture.mjs` produces the vector with `buildV3M2RecoveryFixture({ qvrpByteLength: 8388608, archiveStateProfileId: V3_PERSONAL_INVENTORY_PROFILE_ID, listInventory: true })`. Wrap inner capsules 0 and 1 with the 16-byte QVCT header and the exact big-endian inner length. Export an independent audit intent for the resulting cohort. The Rust test needs only the packaged files.

| File | SHA-256 |
| --- | --- |
| capsule-0.qvct | 9ec9340f7c77b2504a2da5af50adc264ee11bfe7dec0239c696b60ad65e64c44 |
| capsule-1.qvct | 623427665d63cc15e49093343f615ac8b77eb263a22319e3ba3db57d8622f748 |
| pin.json | d0b43243a62de055591fbd07387f7df895b634cdbbc0ec10963d797dcb1429b3 |
