// One end-to-end check of the post-quantum layer (DigitalArsenal/spacedatanetwork-stack#1626).
//
//   node wasm/test/pqc.e2e.mjs
//
// 1. FIPS 203 / 204 / 205 known answers (test/fixtures/pqc-fips-kat-v1.txt, copied
//    from the OpenSSL 3.5.4 source archive) in native C++ (test_pqc), browser WASM
//    (dist/hd-wallet.js through src/index.mjs) and WASI (dist/hd-wallet-wasi.wasm).
// 2. sdn-pq-hd-purpose-v2: every frozen output in test/fixtures/pqc-sdn-v2-vectors-v1.json
//    is reproduced byte-for-byte by all three builds; slot seeds are re-derived
//    independently with node:crypto HKDF-SHA512.
// 3. Go 1.26 (crypto/mlkem, crypto/ecdh, crypto/sha3, crypto/hpke.MLKEM768X25519()):
//    the same 64-byte seed gives the same ML-KEM-768 public key; the X-Wing shared
//    secret is identical in both directions, through the combiner and through HPKE.
// 4. Hybrid ECIES-PQ and ML-DSA-65 / ML-DSA-87 / SLH-DSA round trips across
//    browser WASM and WASI, with tamper rejection.
//
// Fixture-only: no network. Fails closed when any build, Go 1.26 or a fixture is missing.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, hkdfSync } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { WASI } from 'node:wasi';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../..');
const KAT_PATH = join(root, 'test/fixtures/pqc-fips-kat-v1.txt');
const SDN_PATH = join(root, 'test/fixtures/pqc-sdn-v2-vectors-v1.json');
const WASI_PATH = join(root, 'wasm/dist/hd-wallet-wasi.wasm');
const BROWSER_PATH = join(root, 'wasm/dist/hd-wallet.js');
const NATIVE_DIR = join(root, 'build-native');
const GO_DIR = join(here, 'pqc-go');

let checks = 0;
const sections = [];
function ok(condition, name) {
  checks += 1;
  assert.ok(condition, name);
}
function eq(actual, expected, name) {
  checks += 1;
  assert.equal(actual, expected, name);
}
async function section(name, body) {
  const start = Date.now();
  const before = checks;
  await body();
  sections.push(`${name}: ${checks - before} checks, ${Date.now() - start} ms`);
  console.log(`PASS ${name} (${checks - before} checks)`);
}

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (text) => new Uint8Array(Buffer.from(text, 'hex'));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const utf8 = (text) => new TextEncoder().encode(text);
const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...options });
  if (result.error) throw new Error(`${command} could not start: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} exited ${result.status}\n${result.stdout}\n${result.stderr}`);
  }
  return result.stdout;
}

function readKats() {
  const records = [];
  for (const line of readFileSync(KAT_PATH, 'utf8').split('\n')) {
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('[')) records.push({ name: line.slice(1, -1) });
    else {
      const at = line.indexOf(' = ');
      records.at(-1)[line.slice(0, at)] = line.slice(at + 3);
    }
  }
  return records;
}

// ---------------------------------------------------------------------------
// The WASI build through its raw C ABI, with the browser API's method shapes.
// ---------------------------------------------------------------------------
async function loadWasi() {
  const wasi = new WASI({ version: 'preview1', args: [], env: {} });
  const module = await WebAssembly.compile(readFileSync(WASI_PATH));
  const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
  if (instance.exports._initialize) wasi.initialize(instance);
  const x = instance.exports;
  const heap = () => new Uint8Array(x.memory.buffer);

  function call(inputs, outputs, invoke) {
    const ins = inputs.map((data) => {
      if (data === null) return { ptr: 0, len: 0 };
      const ptr = x.hd_alloc(Math.max(data.length, 1));
      assert.ok(ptr, 'WASI allocation');
      heap().set(data, ptr);
      return { ptr, len: data.length };
    });
    const outs = outputs.map((size) => x.hd_alloc(size));
    try {
      const result = invoke(ins, outs);
      return { result, out: outs.map((ptr, i) => heap().slice(ptr, ptr + outputs[i])) };
    } finally {
      ins.forEach(({ ptr, len }) => { if (ptr) { x.hd_secure_wipe(ptr, len); x.hd_dealloc(ptr); } });
      outs.forEach((ptr, i) => { x.hd_secure_wipe(ptr, outputs[i]); x.hd_dealloc(ptr); });
    }
  }
  const expect = (r, n, what) => { if (r !== n) throw new Error(`WASI ${what} returned ${r}`); };
  const pkSize = { 768: 1184, 1024: 1568 };
  const ctSize = { 768: 1088, 1024: 1568 };
  const dsaPk = { 65: 1952, 87: 2592 };
  const dsaSig = { 65: 3309, 87: 4627 };

  return {
    mlKem: {
      keygen(level, seed) {
        const { result, out } = call([seed], [pkSize[level]],
          (i, o) => x.hd_pq_mlkem_keygen(level, i[0].ptr, o[0], pkSize[level]));
        expect(result, pkSize[level], 'mlkem_keygen');
        return out[0];
      },
      encapsulate(level, pk, m = null) {
        const { result, out } = call([pk, m], [ctSize[level], 32],
          (i, o) => x.hd_pq_mlkem_encaps(level, i[0].ptr, i[0].len, i[1].ptr, o[0], ctSize[level], o[1]));
        expect(result, ctSize[level], 'mlkem_encaps');
        return { ciphertext: out[0], sharedSecret: out[1] };
      },
      decapsulate(level, seed, ct) {
        const { result, out } = call([seed, ct], [32],
          (i, o) => x.hd_pq_mlkem_decaps(level, i[0].ptr, i[1].ptr, i[1].len, o[0]));
        expect(result, 32, 'mlkem_decaps');
        return out[0];
      },
    },
    hybrid: {
      keygen(seed) {
        const { result, out } = call([seed], [1216], (i, o) => x.hd_pq_hybrid_keygen(i[0].ptr, o[0], 1216));
        expect(result, 1216, 'hybrid_keygen');
        return out[0];
      },
      encapsulate(pk, eseed = null) {
        const { result, out } = call([pk, eseed], [1120, 32],
          (i, o) => x.hd_pq_hybrid_encaps(i[0].ptr, i[0].len, i[1].ptr, o[0], 1120, o[1]));
        expect(result, 1120, 'hybrid_encaps');
        return { ciphertext: out[0], sharedSecret: out[1] };
      },
      decapsulate(seed, ct) {
        const { result, out } = call([seed, ct], [32],
          (i, o) => x.hd_pq_hybrid_decaps(i[0].ptr, i[1].ptr, i[1].len, o[0]));
        expect(result, 32, 'hybrid_decaps');
        return out[0];
      },
    },
    eciesPq: {
      encrypt(pk, pt, { aad = new Uint8Array(0), kdf = 'hkdf-sha256' } = {}) {
        const size = pt.length + 1148;
        const { result, out } = call([pk, aad, pt], [size],
          (i, o) => x.hd_pq_ecies_encrypt(i[0].ptr, i[0].len, kdf === 'hkdf-sha384' ? 384 : 256,
            i[1].ptr, i[1].len, i[2].ptr, i[2].len, o[0], size));
        expect(result, size, 'ecies_encrypt');
        return out[0];
      },
      decrypt(seed, env, { aad = new Uint8Array(0), kdf = 'hkdf-sha256' } = {}) {
        const size = Math.max(env.length - 1148, 1);
        const { result, out } = call([seed, aad, env], [size],
          (i, o) => x.hd_pq_ecies_decrypt(i[0].ptr, kdf === 'hkdf-sha384' ? 384 : 256, i[1].ptr,
            i[1].len, i[2].ptr, i[2].len, o[0], size));
        if (result < 0) throw new Error(`WASI ecies_decrypt returned ${result}`);
        return out[0].slice(0, result);
      },
    },
    mlDsa: {
      keygen(level, seed) {
        const { result, out } = call([seed], [dsaPk[level]],
          (i, o) => x.hd_pq_mldsa_keygen(level, i[0].ptr, o[0], dsaPk[level]));
        expect(result, dsaPk[level], 'mldsa_keygen');
        return out[0];
      },
      sign(level, seed, msg, { deterministic = false } = {}) {
        const { result, out } = call([seed, msg], [dsaSig[level]],
          (i, o) => x.hd_pq_mldsa_sign(level, i[0].ptr, i[1].ptr, i[1].len, deterministic ? 1 : 0, o[0], dsaSig[level]));
        expect(result, dsaSig[level], 'mldsa_sign');
        return out[0];
      },
      verify(level, pk, msg, sig) {
        return call([pk, msg, sig], [],
          (i) => x.hd_pq_mldsa_verify(level, i[0].ptr, i[0].len, i[1].ptr, i[1].len, i[2].ptr, i[2].len)).result === 1;
      },
    },
    slhDsa: {
      keygen(seed) {
        const { result, out } = call([seed], [64], (i, o) => x.hd_pq_slhdsa_keygen(i[0].ptr, o[0], 64));
        expect(result, 64, 'slhdsa_keygen');
        return out[0];
      },
      sign(seed, msg, { deterministic = false } = {}) {
        const { result, out } = call([seed, msg], [29792],
          (i, o) => x.hd_pq_slhdsa_sign(i[0].ptr, i[1].ptr, i[1].len, deterministic ? 1 : 0, o[0], 29792));
        expect(result, 29792, 'slhdsa_sign');
        return out[0];
      },
      verify(pk, msg, sig) {
        return call([pk, msg, sig], [],
          (i) => x.hd_pq_slhdsa_verify(i[0].ptr, i[0].len, i[1].ptr, i[1].len, i[2].ptr, i[2].len)).result === 1;
      },
    },
    sdnV2: {
      deriveSeed(master, account, purpose) {
        const size = purpose === 1 ? 96 : 32;
        const { result, out } = call([master], [size],
          (i, o) => x.hd_pq_sdn_v2_derive_seed(i[0].ptr, account, purpose, o[0], size));
        expect(result, size, 'sdn_v2_derive_seed');
        return out[0];
      },
      publicIdentity(master, account) {
        const { result, out } = call([master], [1952, 1216, 1952],
          (i, o) => x.hd_pq_sdn_v2_public_identity(i[0].ptr, account, o[0], o[1], o[2]));
        expect(result, 0, 'sdn_v2_public_identity');
        return {
          authentication: { publicKey: out[0] },
          encryption: { publicKey: out[1] },
          publication: { publicKey: out[2] },
        };
      },
    },
  };
}

// RFC 9180 key schedule, base mode, for the HPKE cross-check.
function hpkeExport(sharedSecret, kemId, info, exporterContext, length) {
  const suite = concat(utf8('HPKE'), [kemId >> 8, kemId & 255, 0, 1, 0xff, 0xff]);
  const extract = (salt, ikm) => createHmac('sha256', salt.length ? salt : new Uint8Array(32)).update(ikm).digest();
  const expand = (prk, infoBytes, len) => {
    let t = Buffer.alloc(0);
    const out = [];
    for (let i = 1; Buffer.concat(out).length < len; i += 1) {
      t = createHmac('sha256', prk).update(Buffer.concat([t, Buffer.from(infoBytes), Buffer.from([i])])).digest();
      out.push(t);
    }
    return Buffer.concat(out).subarray(0, len);
  };
  const labeledExtract = (salt, label, ikm) => extract(salt, concat(utf8('HPKE-v1'), suite, utf8(label), ikm));
  const labeledExpand = (prk, label, infoBytes, len) =>
    expand(prk, concat([len >> 8, len & 255], utf8('HPKE-v1'), suite, utf8(label), infoBytes), len);
  const pskIdHash = labeledExtract(new Uint8Array(0), 'psk_id_hash', new Uint8Array(0));
  const infoHash = labeledExtract(new Uint8Array(0), 'info_hash', utf8(info));
  const context = concat([0], pskIdHash, infoHash);
  const secret = labeledExtract(sharedSecret, 'secret', new Uint8Array(0));
  const exporterSecret = labeledExpand(secret, 'exp', context, 32);
  return hex(labeledExpand(exporterSecret, 'sec', utf8(exporterContext), length));
}

// ---------------------------------------------------------------------------

for (const [path, what] of [[KAT_PATH, 'FIPS KAT fixture'], [SDN_PATH, 'SDN vector fixture'],
  [WASI_PATH, 'WASI build (npm --workspace hd-wallet-wasm run build)'],
  [BROWSER_PATH, 'browser build (npm --workspace hd-wallet-wasm run build)']]) {
  if (!existsSync(path)) throw new Error(`missing ${what}: ${path}`);
}
const kats = readKats();
const sdn = JSON.parse(readFileSync(SDN_PATH, 'utf8'));
const master = unhex(sdn.masterSeed);
const message = utf8(sdn.message);
const eseed = Uint8Array.from({ length: 64 }, (_, i) => i);
const slhSeed = Uint8Array.from({ length: 96 }, (_, i) => 0xa0 ^ i);

// Native C++: build test_pqc against the verified OpenSSL 3.5.4 when absent.
if (!existsSync(join(NATIVE_DIR, 'test_pqc'))) {
  run('cmake', ['-S', root, '-B', NATIVE_DIR, '-DHD_WALLET_BUILD_TESTS=ON', '-DCMAKE_BUILD_TYPE=Release'], { stdio: 'inherit' });
}
run('cmake', ['--build', NATIVE_DIR, '--target', 'test_pqc', '--parallel'], { stdio: 'inherit' });
const nativeBin = join(NATIVE_DIR, 'test_pqc');

const { default: init } = await import('../src/index.mjs');
const wallet = await init();
const browser = wallet.pqc;
const wasi = await loadWasi();
const builds = [['browser WASM', browser], ['WASI', wasi]];

await section('native C++ FIPS 203/204/205 KATs, round trips and tamper rejection', async () => {
  const out = run(nativeBin, [KAT_PATH]);
  ok(/test_pqc: \d+ checks, 0 failures/.test(out), `native test_pqc: ${out.trim()}`);
});

const nativeEmit = JSON.parse(run(nativeBin, [KAT_PATH, '--emit']));

await section('FIPS 203/204/205 KATs in browser WASM and WASI', async () => {
  eq(kats.length, 9, 'KAT record count');
  for (const [build, api] of builds) {
    const firstSeed = {};
    for (const r of kats) {
      const level = Number(r.name.match(/\d+/)?.[0]);
      if (r.name.endsWith('-keygen') && r.name.startsWith('ml-kem')) {
        firstSeed[level] ??= unhex(r.seed);
        eq(hex(api.mlKem.keygen(level, unhex(r.seed))), r.pub, `${build} FIPS 203 keygen ${r.source}`);
      } else if (r.name.endsWith('-encap')) {
        const { ciphertext, sharedSecret } = api.mlKem.encapsulate(level, unhex(r.pub), unhex(r.m));
        eq(hex(ciphertext), r.ct, `${build} FIPS 203 encaps ct ${r.source}`);
        eq(hex(sharedSecret), r.ss, `${build} FIPS 203 encaps ss ${r.source}`);
        eq(hex(api.mlKem.decapsulate(level, firstSeed[level], unhex(r.ct))), r.ss, `${build} FIPS 203 decaps ${r.source}`);
      } else if (r.name.startsWith('ml-dsa')) {
        eq(hex(api.mlDsa.keygen(level, unhex(r.seed))), r.pub, `${build} FIPS 204 keygen ${r.source}`);
      } else if (r.name.startsWith('slh-dsa')) {
        eq(hex(api.slhDsa.keygen(unhex(r.seed))), r.pub, `${build} FIPS 205 keygen ${r.source}`);
      } else {
        assert.fail(`unknown KAT record ${r.name}`);
      }
    }
  }
});

await section('sdn-pq-hd-purpose-v2 frozen vectors: native = browser WASM = WASI = fixture', async () => {
  eq(wallet.pqc.sdnV2.identityScheme, 'sdn-pq-hd-purpose-v2', 'identity scheme name');
  const algs = ['ml-dsa-65', 'x25519-ml-kem-768', 'ml-dsa-65'];
  for (const expected of sdn.accounts) {
    const a = expected.account;
    const native = nativeEmit.accounts.find((n) => n.account === a);
    for (const [key, value] of Object.entries(expected)) eq(native[key], value, `native account ${a} ${key}`);
    const independent = [0, 1, 2].map((p) => hex(new Uint8Array(hkdfSync('sha512', master, 'sdn-pq-hd-v2',
      `account/${a}/purpose/${p}/alg/${algs[p]}/index/0`, p === 1 ? 96 : 32))));
    eq(independent[0], expected.authSeed, `node:crypto HKDF-SHA512 authentication seed, account ${a}`);
    eq(independent[1], expected.encryptionSeed, `node:crypto HKDF-SHA512 encryption seed, account ${a}`);
    eq(independent[2], expected.publicationSeed, `node:crypto HKDF-SHA512 publication seed, account ${a}`);
    for (const [build, api] of builds) {
      const [auth, enc, pub] = [0, 1, 2].map((p) => api.sdnV2.deriveSeed(master, a, p));
      eq(hex(auth), expected.authSeed, `${build} authentication seed, account ${a}`);
      eq(hex(enc), expected.encryptionSeed, `${build} encryption seed, account ${a}`);
      eq(hex(pub), expected.publicationSeed, `${build} publication seed, account ${a}`);
      const identity = api.sdnV2.publicIdentity(master, a);
      eq(identity.authentication.publicKey.length, 1952, `${build} ML-DSA-65 public key is 1952 B`);
      eq(identity.encryption.publicKey.length, 1216, `${build} hybrid public key is 1216 B`);
      eq(sha256(identity.authentication.publicKey), expected.authPublicKeySha256, `${build} authentication key, account ${a}`);
      eq(hex(identity.encryption.publicKey), expected.encryptionPublicKey, `${build} encryption key, account ${a}`);
      eq(sha256(identity.publication.publicKey), expected.publicationPublicKeySha256, `${build} publication key, account ${a}`);
      eq(hex(api.hybrid.keygen(enc)), expected.encryptionPublicKey, `${build} hybrid keygen from the 96 B seed`);
      eq(hex(api.mlDsa.keygen(65, auth)), hex(identity.authentication.publicKey), `${build} ML-DSA-65 keygen from xi`);
      const { ciphertext, sharedSecret } = api.hybrid.encapsulate(identity.encryption.publicKey, eseed);
      eq(ciphertext.length, 1120, `${build} hybrid ciphertext is 1120 B`);
      eq(sha256(ciphertext), expected.hybridCiphertextSha256, `${build} hybrid ciphertext, account ${a}`);
      eq(hex(sharedSecret), expected.hybridSharedSecret, `${build} hybrid shared secret, account ${a}`);
      eq(hex(api.hybrid.decapsulate(enc, ciphertext)), expected.hybridSharedSecret, `${build} hybrid decapsulation`);
      const authSig = api.mlDsa.sign(65, auth, message, { deterministic: true });
      eq(authSig.length, 3309, `${build} ML-DSA-65 signature is 3309 B`);
      eq(sha256(authSig), expected.authSignatureSha256, `${build} deterministic authentication signature`);
      eq(sha256(api.mlDsa.sign(65, pub, message, { deterministic: true })), expected.publicationSignatureSha256,
        `${build} deterministic publication signature`);
    }
  }
  const auth0 = unhex(sdn.accounts[0].authSeed);
  for (const [build, api] of builds) {
    eq(sha256(api.mlDsa.keygen(87, auth0)), sdn.mlDsa87PublicKeySha256, `${build} ML-DSA-87 key`);
    eq(sha256(api.mlDsa.sign(87, auth0, message, { deterministic: true })), sdn.mlDsa87SignatureSha256, `${build} ML-DSA-87 signature`);
    eq(hex(api.slhDsa.keygen(slhSeed)), sdn.slhDsaPublicKey, `${build} SLH-DSA-SHA2-256s key`);
    eq(sha256(api.slhDsa.sign(slhSeed, message, { deterministic: true })), sdn.slhDsaSignatureSha256, `${build} SLH-DSA signature`);
  }
  for (const key of ['mlDsa87PublicKeySha256', 'mlDsa87SignatureSha256', 'slhDsaPublicKey', 'slhDsaSignatureSha256']) {
    eq(nativeEmit[key], sdn[key], `native ${key}`);
  }
});

let goVersion = '';
await section('Go 1.26 crypto/mlkem + crypto/hpke.MLKEM768X25519() byte-for-byte', async () => {
  const version = run('go', ['env', 'GOVERSION'], { cwd: GO_DIR, env: { ...process.env, GOTOOLCHAIN: 'local' } }).trim();
  ok(/^go1\.(2[6-9]|[3-9]\d)(\.|$)/.test(version), `Go 1.26 or newer is required, found ${version}`);
  const goEnv = { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', GOPROXY: 'off', GOWORK: 'off' };
  const goBin = join(NATIVE_DIR, 'pqc-go-check');
  run('go', ['build', '-o', goBin, '.'], { cwd: GO_DIR, env: goEnv });
  const info = 'sdn-pq-hd-purpose-v2 hpke cross-check';
  const exportContext = 'hd-wallet-wasm e2e';
  for (const account of sdn.accounts) {
    const seed = unhex(account.encryptionSeed);
    const x25519 = seed.slice(0, 32);
    const mlkemSeed = seed.slice(32);
    const sdsPk = unhex(account.encryptionPublicKey);
    for (const [build, api] of builds) {
      // Our encapsulation (SDS order: X25519 eph || ML-KEM ct) -> Go order (ML-KEM ct || X25519 eph).
      const { ciphertext, sharedSecret } = api.hybrid.encapsulate(sdsPk);
      const goCt = concat(ciphertext.slice(32), ciphertext.slice(0, 32));
      const answer = JSON.parse(run(goBin, [], {
        input: JSON.stringify({ mlKemSeed: hex(mlkemSeed), x25519Private: hex(x25519), hybridCiphertext: hex(goCt), hpkeInfo: info, exportContext }),
      }));
      goVersion = answer.goVersion;
      ok(/^go1\.(2[6-9]|[3-9]\d)/.test(answer.goVersion), `Go runtime ${answer.goVersion}`);
      eq(answer.mlKemPublicKey, hex(api.mlKem.keygen(768, mlkemSeed)),
        `${build}: ML-KEM-768 public key from the same 64 B seed = Go mlkem.NewDecapsulationKey768`);
      eq(answer.mlKemPublicKey, hex(sdsPk.slice(32)), `${build}: SDS hybrid key bytes 32..1216 are the Go ML-KEM key`);
      eq(answer.hybridPublicKey, hex(concat(sdsPk.slice(32), sdsPk.slice(0, 32))),
        `${build}: hybrid public key = Go hpke.NewHybridPrivateKey(...).PublicKey().Bytes() (reordered)`);
      eq(answer.xwingSharedSecret, hex(sharedSecret), `${build}: X-Wing shared secret = Go SHA3-256 combiner`);
      eq(answer.recipientExport, hpkeExport(sharedSecret, 0x647a, info, exportContext, 32),
        `${build}: Go hpke.NewRecipient(MLKEM768X25519) derives the same shared secret`);
      ok(answer.senderRecipientMatch, `${build}: Go sender and recipient agree`);
      // Go's encapsulation (Go order) -> SDS order -> our decapsulation.
      const goEnc = unhex(answer.senderEnc);
      const sdsEnc = concat(goEnc.slice(1088), goEnc.slice(0, 1088));
      const ours = api.hybrid.decapsulate(seed, sdsEnc);
      eq(hpkeExport(ours, 0x647a, info, exportContext, 32), answer.senderExport,
        `${build}: decapsulating Go hpke.NewSender's encapsulation gives Go's shared secret`);
    }
  }
});

await section('ECIES-PQ, ML-DSA and SLH-DSA round trips across builds, tamper rejection', async () => {
  const enc = unhex(sdn.accounts[0].encryptionSeed);
  const encPk = unhex(sdn.accounts[0].encryptionPublicKey);
  const auth = unhex(sdn.accounts[0].authSeed);
  const plaintext = utf8('field key: 7f3a... sealed to sdn-pq-hd-purpose-v2 account 0');
  const aad = utf8('sdn-field:v2|record-42');
  for (const kdf of ['hkdf-sha256', 'hkdf-sha384']) {
    for (const [from, a] of builds) {
      for (const [to, b] of builds) {
        const env = a.eciesPq.encrypt(encPk, plaintext, { aad, kdf });
        eq(env.length, plaintext.length + 1148, `${from} ECIES-PQ envelope size (${kdf})`);
        eq(hex(b.eciesPq.decrypt(enc, env, { aad, kdf })), hex(plaintext), `${from} -> ${to} ECIES-PQ ${kdf}`);
        for (const at of [0, 40, 1119, 1125, 1140, env.length - 1]) {
          const bad = env.slice();
          bad[at] ^= 0x01;
          assert.throws(() => b.eciesPq.decrypt(enc, bad, { aad, kdf }), `tampered byte ${at}`);
          checks += 1;
        }
        assert.throws(() => b.eciesPq.decrypt(enc, env, { aad: utf8('other'), kdf }), 'different AAD');
        assert.throws(() => b.eciesPq.decrypt(enc, env, { aad, kdf: kdf === 'hkdf-sha256' ? 'hkdf-sha384' : 'hkdf-sha256' }), 'other KDF');
        const otherSeed = unhex(sdn.accounts[1].encryptionSeed);
        assert.throws(() => b.eciesPq.decrypt(otherSeed, env, { aad, kdf }), 'other recipient');
        checks += 3;
      }
    }
  }
  for (const level of [65, 87]) {
    const pk = browser.mlDsa.keygen(level, auth);
    for (const [from, a] of builds) {
      for (const [to, b] of builds) {
        const sig = a.mlDsa.sign(level, auth, message);
        ok(b.mlDsa.verify(level, pk, message, sig), `${from} hedged ML-DSA-${level} signature verifies in ${to}`);
        const badSig = sig.slice();
        badSig[100] ^= 0x01;
        ok(!b.mlDsa.verify(level, pk, message, badSig), `${to} rejects a tampered ML-DSA-${level} signature`);
        ok(!b.mlDsa.verify(level, pk, utf8('sdn-pq-hd-purpose-v2 e2e vectoR'), sig), `${to} rejects a different message`);
        const otherPk = b.mlDsa.keygen(level, unhex(sdn.accounts[1].authSeed));
        ok(!b.mlDsa.verify(level, otherPk, message, sig), `${to} rejects another account's key`);
      }
    }
    ok(hex(browser.mlDsa.sign(level, auth, message)) !== hex(browser.mlDsa.sign(level, auth, message)),
      `ML-DSA-${level} default signing is hedged (fresh randomness)`);
  }
  const slhPk = wasi.slhDsa.keygen(slhSeed);
  const slhSig = browser.slhDsa.sign(slhSeed, message);
  ok(wasi.slhDsa.verify(slhPk, message, slhSig), 'browser SLH-DSA signature verifies in WASI');
  const slhBad = slhSig.slice();
  slhBad[5000] ^= 0x01;
  ok(!browser.slhDsa.verify(slhPk, message, slhBad), 'browser rejects a tampered SLH-DSA signature');
  ok(!wasi.slhDsa.verify(slhPk, message, slhBad), 'WASI rejects a tampered SLH-DSA signature');
  assert.throws(() => browser.mlKem.keygen(512, new Uint8Array(64)), /Unsupported ML-KEM level/u);
  assert.throws(() => browser.sdnV2.deriveSeed(master, 0x80000000, 0), /account/u);
  assert.throws(() => browser.sdnV2.deriveSeed(master, 0, 3), /purpose/u);
  checks += 3;
});

console.log(`\n${sections.join('\n')}`);
console.log(`Go: ${goVersion}`);
console.log(`PQC E2E PASSED: ${checks} checks`);
