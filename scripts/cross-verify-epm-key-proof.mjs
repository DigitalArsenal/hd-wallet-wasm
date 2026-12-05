#!/usr/bin/env node
// Cross-verify a module-delivery key proof (statement v2) signed by this
// repository's hd-wallet-wasm against the key server's verifier,
// space-data-network-modules common/epm/epm_key_proof.cpp, compiled from that
// repository's source with its pinned Crypto++ 8.9.0
// (DigitalArsenal/spacedatanetwork-stack#1652).
//
// usage: node scripts/cross-verify-epm-key-proof.mjs --modules <modules-root>
//          [--cryptopp-lib <libcryptopp.a> --cryptopp-include <dir holding cryptopp/>]
//          [--console <spaceaware-ui root>]
//
// The Crypto++ library defaults to the one the modules repository's own EPM
// tests build (common/epm/tests/.build). With --console, the console's
// moduleDeliveryKeyStatement and isModuleDeliveryKeyProofV2
// (src/orbital-console/data/modules/protectedDelivery.ts, bundled with that
// repository's esbuild) must also produce and accept the same bytes.
// Needs a built wasm/dist (npm run build:release).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

import init from '../wasm/src/index.mjs';

const repository = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { values } = parseArgs({
  options: {
    modules: { type: 'string' },
    'cryptopp-lib': { type: 'string' },
    'cryptopp-include': { type: 'string' },
    console: { type: 'string' },
  },
  strict: true,
});
if (!values.modules) {
  console.error('usage: node scripts/cross-verify-epm-key-proof.mjs --modules <modules-root> [--console <ui-root>]');
  process.exit(2);
}
const modules = resolve(values.modules);
const epm = join(modules, 'common/epm');
const cryptoppInclude = resolve(values['cryptopp-include'] ?? join(epm, 'tests/.build'));
const cryptoppLib = resolve(values['cryptopp-lib'] ?? join(cryptoppInclude, 'cryptopp/libcryptopp.a'));
for (const path of [join(epm, 'epm_key_proof.cpp'), join(epm, 'epm_key_proof.h'), cryptoppLib,
  join(cryptoppInclude, 'cryptopp/eccrypto.h')]) {
  if (!existsSync(path)) {
    console.error(`missing ${path} (build the modules EPM tests first: common/epm/tests/run-native.sh)`);
    process.exit(2);
  }
}

const ORIGIN = 'https://spaceaware.io';
const EXPIRES_AT = 1800000000;
const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const encoder = new TextEncoder();

const wallet = await init();
const { handle, identity } = await wallet.sdn.derivePasswordIdentity({
  usernameUtf8: encoder.encode('alice_01'),
  passwordUtf8: encoder.encode('Correct Horse Battery Staple!'),
  accountIndex: 0,
});
let proof;
let sessionPublicKeyHex;
try {
  sessionPublicKeyHex = toHex(wallet.pqc.mlDsa.keygen(65, Uint8Array.from({ length: 32 }, (_, i) => i)));
  const request = { protocolVersion: 2, origin: ORIGIN, sessionPublicKeyHex, expiresAt: EXPIRES_AT };
  proof = wallet.sdn.signModuleDeliveryKey(handle, request, 'spaceaware-module-delivery-key-v1');
  let refused = null;
  try {
    wallet.sdn.signModuleDeliveryKey(handle, { ...request, sessionPublicKeyHex: sessionPublicKeyHex.slice(0, 64) },
      'spaceaware-module-delivery-key-v1');
  } catch (error) {
    refused = error?.code;
  }
  assert.equal(refused, 'INVALID_REQUEST', 'a 32-byte classical session key must be refused');
  console.log(`hd-wallet-wasm ${wallet.getVersion()}: signed a v2 proof (statement ` +
    `${proof.signedPayloadHex.length / 2} bytes, signature ${proof.signatureHex.length / 2} bytes); ` +
    `32-byte session key refused: ${refused}`);
} finally {
  wallet.sdn.destroySdnIdentity(handle);
}

const work = mkdtempSync(join(tmpdir(), 'hdw-epm-cross-'));
try {
  const binary = join(work, 'epm_key_proof_cross');
  const cxx = process.env.CXX || 'clang++';
  execFileSync(cxx, ['-std=c++17', '-O2', `-I${epm}`, `-I${cryptoppInclude}`,
    join(epm, 'epm_key_proof.cpp'), join(repository, 'test/epm-cross/epm_key_proof_cross.cpp'),
    cryptoppLib, '-o', binary], { stdio: 'inherit' });
  const input = join(work, 'proof.txt');
  writeFileSync(input, [proof.accountXpub, proof.keyPath, proof.publicKeyHex, proof.signedPayloadHex,
    proof.signatureHex, sessionPublicKeyHex, String(EXPIRES_AT), 'spaceaware.io'].join('\n') + '\n');
  execFileSync(binary, [input], { stdio: 'inherit' });

  if (values.console) {
    const ui = resolve(values.console);
    const source = join(ui, 'src/orbital-console/data/modules/protectedDelivery.ts');
    // Packages stay external and resolve from the console's own node_modules:
    // the bundle is written under its node_modules/.cache and removed after.
    mkdirSync(join(ui, 'node_modules/.cache'), { recursive: true });
    const cache = mkdtempSync(join(ui, 'node_modules/.cache/hdw-epm-cross-'));
    let consoleModule;
    try {
      const bundle = join(cache, 'protectedDelivery.mjs');
      execFileSync(join(ui, 'node_modules/.bin/esbuild'), [source, '--bundle', '--format=esm',
        '--platform=node', '--packages=external', '--log-level=error', `--outfile=${bundle}`],
      { stdio: 'inherit' });
      consoleModule = await import(pathToFileURL(bundle).href);
    } finally {
      rmSync(cache, { recursive: true, force: true });
    }
    const statement = consoleModule.moduleDeliveryKeyStatement({
      sessionPublicKeyHex, accountXpub: identity.accountXpub, origin: ORIGIN, expiresAt: EXPIRES_AT,
    });
    assert.equal(Buffer.from(statement, 'utf8').toString('hex'), proof.signedPayloadHex,
      'console statement bytes differ from the wallet statement');
    assert.equal(consoleModule.isModuleDeliveryKeyProofV2(proof, sessionPublicKeyHex), true,
      'console refuses the wallet proof');
    console.log('console protectedDelivery.ts: moduleDeliveryKeyStatement byte-identical; ' +
      'isModuleDeliveryKeyProofV2 accepts the proof');
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
