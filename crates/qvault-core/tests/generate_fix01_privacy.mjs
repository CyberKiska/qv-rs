// Public deterministic test material only. Run with the pinned fixture Node and
// QV_ORACLE_ROOT pointing at the separately preserved JS producer checkout.
import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

assert.equal(process.version, 'v24.20.0');
assert.equal(process.versions.openssl, '3.5.7');
assert(process.env.QV_ORACLE_ROOT);
const root = resolve(process.env.QV_ORACLE_ROOT);
const load = (path) => import(pathToFileURL(resolve(root, path)).href);
const { buildV3M2RecoveryFixture } = await load('tests/helpers/v3-m2-recovery-fixture.mjs');
const { ml_kem1024: kem } = await load('node_modules/@noble/post-quantum/ml-kem.js');
const { sha3_256 } = await load('node_modules/@noble/hashes/sha3.js');
const { createExploratoryV3Qvcs, createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations } = await load('src/core/crypto/v3/m2/qvcs.js');
const candidate = JSON.parse(await readFile(resolve(root,
  'docs/schema/corpus/v3/m2/qvcs-open/index.json'), 'utf8')).candidate;
const output = new URL('./data/fix01-privacy/', import.meta.url);
await mkdir(output, { recursive: true });
const guesses = ['authenticated recovery output\n', 'unrelated alternative content\n'];
assert.equal(Buffer.byteLength(guesses[0]), Buffer.byteLength(guesses[1]));
for (const [index, entryText] of guesses.entries()) {
  const fixture = await buildV3M2RecoveryFixture({ entryText, shareCount: 4, shareThreshold: 3 });
  const keys = kem.keygen(Uint8Array.from({ length: 64 }, (_, i) => i + 1));
  const probe = kem.keygen(new Uint8Array(64).fill(0x55));
  const pair = kem.encapsulate(probe.publicKey, new Uint8Array(32).fill(0x66));
  let coins = 0;
  const operations = defineExploratoryV3QvcsOperations({
    decryptRecord: fixture.payloadOperations.decryptRecord,
    encryptRecord: fixture.payloadOperations.encryptRecord,
    kmac256: fixture.payloadOperations.kmac256,
    unwrapDek: fixture.slotOperations.unwrapDek,
    decapsulate: ({ ciphertext, privateKey }) => Uint8Array.from(kem.decapsulate(ciphertext, privateKey)),
    encapsulate: ({ publicKey }) => {
      const result = kem.encapsulate(publicKey, new Uint8Array(32).fill(++coins));
      return { ciphertext: Uint8Array.from(result.cipherText), sharedSecret: Uint8Array.from(result.sharedSecret) };
    },
    seedExpand: ({ seed }) => {
      const result = kem.keygen(seed);
      return { publicKey: Uint8Array.from(result.publicKey), privateKey: Uint8Array.from(result.secretKey) };
    },
    sha3_256: ({ bytes }) => Uint8Array.from(sha3_256(bytes)),
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill(++coins),
    preflight: () => ({ publicKey: Uint8Array.from(probe.publicKey), privateKey: Uint8Array.from(probe.secretKey),
      ciphertext: Uint8Array.from(pair.cipherText), sharedSecret: Uint8Array.from(pair.sharedSecret) }),
  });
  const sealed = await createExploratoryV3Qvcs({
    authorizeCreation: async () => true,
    creationTransaction: createExploratoryV3QvcsCreationTransaction(),
    digestProvider: fixture.digestProvider, innerCapsuleBytes: fixture.capsules[0], operations,
    participantBindingKind: 0, participantId: new Uint8Array(32),
    participantSetReferenceDigest: new Uint8Array(64), recipientPublicKey: keys.publicKey,
    recipientPublicKeyRef: candidate.claimedPublicKeyRef,
  });
  await writeFile(new URL(`guess-${index}.qvic`, output), fixture.capsules[0]);
  await writeFile(new URL(`guess-${index}.qvcs`, output), sealed.bytes);
  keys.secretKey.fill(0); probe.secretKey.fill(0); pair.sharedSecret.fill(0);
}
console.log('Generated two public synthetic 3-of-4 one-capsule privacy pairs.');
