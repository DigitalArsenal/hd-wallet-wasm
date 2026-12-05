import { createHash, createPrivateKey } from 'node:crypto';

// PKCS#8 DER header for an ECDSA P-256 (prime256v1) private key with no embedded
// public point: PrivateKeyInfo { v0, id-ecPublicKey + prime256v1, ECPrivateKey { v1, d } }.
// OpenSSL derives the public point from d on import.
const P256_PKCS8_PREFIX = Buffer.from(
  '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420',
  'hex',
);
// Order n of the P-256 group; a valid scalar d satisfies 1 <= d < n.
const P256_ORDER = BigInt(
  '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
);

// Deterministic test-only P-256 key built at runtime from a label.
// The scalar is SHA-256(label); it protects no production identity or material.
export function testP256PrivateKey(label) {
  const d = createHash('sha256').update(`hd-wallet-wasm release test key: ${label}`).digest();
  const scalar = BigInt(`0x${d.toString('hex')}`);
  if (scalar === 0n || scalar >= P256_ORDER) {
    throw new Error(`test key label ${label} gives an out-of-range P-256 scalar`);
  }
  return createPrivateKey({
    key: Buffer.concat([P256_PKCS8_PREFIX, d]),
    format: 'der',
    type: 'pkcs8',
  });
}
