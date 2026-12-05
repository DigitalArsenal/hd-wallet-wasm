// Module-delivery key proof, statement version 2 (DigitalArsenal/spacedatanetwork-stack#1652).
//
// The secp256k1 account key signs, ECDSA-DER over sha256, five LF-terminated
// lines naming the session's 1,952-byte ML-DSA-65 public key:
//
//   sdn-module-delivery-key/2
//   ml-dsa-65:<3904 lowercase hex>
//   xpub:<account xpub>
//   origin:<page origin>
//   expires:<unix seconds>
//
// the statement the key server verifies (space-data-network-modules
// common/epm/epm_key_proof.cpp) and the console builds
// (spaceaware-ui src/orbital-console/data/modules/protectedDelivery.ts). This
// test rebuilds those bytes independently, checks the signature with the
// wallet's own secp256k1 verifier and with node:crypto, and checks that a
// 32-byte (classical) session key and protocol version 1 are refused.
// scripts/cross-verify-epm-key-proof.mjs runs the key server's verifier itself.
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import test from 'node:test';

import init from '../src/index.mjs';

export const ORIGIN = 'https://spaceaware.io';
export const EXPIRES_AT = 1800000000;
export const REGISTRY_ROW = 'spaceaware-module-delivery-key-v1';
const encoder = new TextEncoder();

const toHex = (bytes) => Buffer.from(bytes).toString('hex');

/** The statement as the key server and console define it, built here independently. */
export function expectedStatement({ sessionPublicKeyHex, accountXpub, origin, expiresAt }) {
  return `sdn-module-delivery-key/2\nml-dsa-65:${sessionPublicKeyHex}\nxpub:${accountXpub}\n` +
    `origin:${origin}\nexpires:${expiresAt}\n`;
}

/** Sign one v2 proof with a fixed identity and a fixed ML-DSA-65 session key. */
export async function signFixedProof() {
  const wallet = await init();
  const { handle, identity } = await wallet.sdn.derivePasswordIdentity({
    usernameUtf8: encoder.encode('alice_01'),
    passwordUtf8: encoder.encode('Correct Horse Battery Staple!'),
    accountIndex: 0,
  });
  const xi = Uint8Array.from({ length: 32 }, (_, i) => i);
  const sessionPublicKeyHex = toHex(wallet.pqc.mlDsa.keygen(65, xi));
  const request = { protocolVersion: 2, origin: ORIGIN, sessionPublicKeyHex, expiresAt: EXPIRES_AT };
  const proof = wallet.sdn.signModuleDeliveryKey(handle, request, REGISTRY_ROW);
  return { wallet, handle, identity, request, proof, sessionPublicKeyHex };
}

function secp256k1Spki(compressedHex) {
  // SubjectPublicKeyInfo: id-ecPublicKey, secp256k1, compressed point.
  return createPublicKey({
    format: 'der',
    type: 'spki',
    key: Buffer.concat([Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex'),
      Buffer.from(compressedHex, 'hex')]),
  });
}

function base58Decode(text) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let value = 0n;
  for (const c of text) {
    const digit = alphabet.indexOf(c);
    assert.ok(digit >= 0);
    value = value * 58n + BigInt(digit);
  }
  const hex = value.toString(16);
  const body = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  const zeros = text.match(/^1*/u)[0].length;
  return Buffer.concat([Buffer.alloc(zeros), body]);
}

function assertSdnError(fn, code) {
  assert.throws(fn, (error) => error?.name === 'SdnWalletError' && error.code === code);
}

test('module-delivery key proof v2 signs the key server statement for an ML-DSA-65 session key', async () => {
  const { wallet, handle, identity, request, proof, sessionPublicKeyHex } = await signFixedProof();
  try {
    assert.equal(sessionPublicKeyHex.length, 3904);
    assert.match(sessionPublicKeyHex, /^[0-9a-f]{3904}$/u);
    const statement = expectedStatement({ ...request, accountXpub: identity.accountXpub });
    assert.deepEqual(Object.keys(proof).sort(), ['accountXpub', 'algorithm', 'encoding', 'keyPath',
      'publicKeyHex', 'schemaVersion', 'signatureHex', 'signedPayloadHex'].sort());
    assert.equal(Buffer.from(proof.signedPayloadHex, 'hex').toString('utf8'), statement);
    assert.equal(proof.signedPayloadHex, Buffer.from(statement, 'utf8').toString('hex'));
    assert.equal(proof.accountXpub, identity.accountXpub);
    assert.equal(proof.keyPath, "m/44'/0'/0'");
    assert.equal(proof.algorithm, 'secp256k1');
    assert.equal(proof.encoding, 'der');

    // The key server reads the account key at bytes 45..77 of the xpub.
    const xpubBytes = base58Decode(proof.accountXpub);
    assert.equal(xpubBytes.length, 82);
    assert.equal(xpubBytes.subarray(45, 78).toString('hex'), proof.publicKeyHex);

    const message = Buffer.from(proof.signedPayloadHex, 'hex');
    const signature = Buffer.from(proof.signatureHex, 'hex');
    const accountKey = Buffer.from(proof.publicKeyHex, 'hex');
    assert.equal(wallet.curves.secp256k1.verify(message, signature, accountKey), true);
    assert.equal(verify('sha256', message, { key: secp256k1Spki(proof.publicKeyHex), dsaEncoding: 'der' },
      signature), true);
    const tampered = Buffer.from(message);
    tampered[tampered.length - 2] ^= 1;
    assert.equal(wallet.curves.secp256k1.verify(tampered, signature, accountKey), false);

    // RFC 6979: one request, one signature.
    assert.deepEqual(wallet.sdn.signModuleDeliveryKey(handle, request, REGISTRY_ROW), proof);

    // A 32-byte classical (Ed25519) session key is refused, as is version 1.
    const sign = (patch) => wallet.sdn.signModuleDeliveryKey(handle, { ...request, ...patch }, REGISTRY_ROW);
    assertSdnError(() => sign({ sessionPublicKeyHex: sessionPublicKeyHex.slice(0, 64) }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ protocolVersion: 1, sessionPublicKeyHex: sessionPublicKeyHex.slice(0, 64) }),
      'INVALID_REQUEST');
    assertSdnError(() => sign({ protocolVersion: 1 }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ sessionPublicKeyHex: sessionPublicKeyHex.toUpperCase() }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ sessionPublicKeyHex: `${sessionPublicKeyHex}00` }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ sessionPublicKeyHex: sessionPublicKeyHex.slice(2) }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ origin: 'http://spaceaware.io' }), 'INVALID_REQUEST');
    assertSdnError(() => sign({ expiresAt: 0 }), 'INVALID_REQUEST');
    assertSdnError(() => wallet.sdn.signModuleDeliveryKey(handle, request, 'spaceaware-publish-request-v1'),
      'INVALID_REQUEST');
  } finally {
    wallet.sdn.destroySdnIdentity(handle);
  }
});
