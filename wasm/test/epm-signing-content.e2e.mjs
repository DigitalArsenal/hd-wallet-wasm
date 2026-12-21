#!/usr/bin/env node
// EPM 1.0.13 signing content (DigitalArsenal/spacedatanetwork-stack#3255, part of #3227).
//
// buildEPMSigningContent projects an EPM as spacedatastandards.org v1.353.0
// schema/EPM/CANONICAL_SERIALIZATION.md states: rule 5 (ENTITY_TYPE by name, Organization
// included, an ordinal with no name refused) and rule 8 (ORGANIZATION_ID, WEBSITE,
// EXTERNAL_IDENTIFIERS, ORGANIZATION_ROLES, PARENT_ORGANIZATION_ID, ORGANIZATION_STATUS,
// LOGO_PROVENANCE and CONTACT_POINTS, each inside the preimage).
//
// The two conformance vectors are SDS's own, copied byte for byte from
// spacedatastandards.org 802c1a639 scripts/e2e/fixtures/epm-organization/ into
// test/fixtures/sds-epm-*.json (pinned by test/fixtures/fixture-integrity.json). Records are
// decoded by the SDS 1.353.0 JS bindings, as the console decodes them. This proves:
//   1. the 1.0.12 vector: the content is its preimage and its signature verifies;
//   2. the organization vector: the content is its preimage and its signature verifies;
//   3. changing any one organization field, leaf by leaf, breaks verification;
//   4. an ENTITY_TYPE, role, status or contact-kind ordinal with no name is refused;
//   5. the shipped wallet (v2.4.0, whose epm-attestation.mjs origin/main carried unchanged)
//      rejects the organization vector and accepts the 1.0.12 one: this test can fail;
//   6. a record that sets none of the 1.0.13 fields projects byte for byte as v2.4.0 did
//      (seeded random records, through the bindings and as plain objects).
// Signatures are checked by node:crypto (RFC 8032) and by verifyEPMSignature with a wallet
// native module, one of two:
//   --native released (the default): the released hd-wallet-wasm 2.4.0 package's module; this
//     asserts no native source differs from v2.4.0 but the version number, so that module is
//     this tree's native code;
//   --native built: this tree's own wasm/dist, from npm run build:release; this asserts the
//     module reports this tree's version (include/hd_wallet/config.h = wasm/package.json).
//
// usage: node wasm/test/epm-signing-content.e2e.mjs --deps <dir> [--native released|built]
//   <dir>/node_modules holds spacedatastandards.org 1.353.0 (this reads its package.json and
//   lib/js/EPM), flatbuffers and, for --native released, hd-wallet-wasm 2.4.0, put there
//   beforehand: either npm install --ignore-scripts spacedatastandards.org@1.353.0
//   hd-wallet-wasm@2.4.0, or, to keep the 349 MB package off a full disk, npm pack each of them
//   and extract package/package.json and package/lib/js/EPM of the SDS tarball only.
//   This test reads them and fetches nothing. It is not part of npm test: the release installs
//   from the exact lock only, and the lock's spacedatastandards.org predates EPM 1.0.13.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

import { buildEPMSigningContent, signEPMContent, verifyEPMSignature } from '../src/epm-attestation.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const { values: args } = parseArgs({ options: { deps: { type: 'string' }, native: { type: 'string', default: 'released' } } });
if (!args.deps || !['released', 'built'].includes(args.native)) {
  throw new Error('usage: node wasm/test/epm-signing-content.e2e.mjs --deps <dir with node_modules> [--native released|built]');
}
const modules = path.resolve(args.deps, 'node_modules');
const SHIPPED = 'v2.4.0';
const SDS_VERSION = '1.364.0';
const ORG_FIELDS = ['ORGANIZATION_ID', 'WEBSITE', 'EXTERNAL_IDENTIFIERS', 'ORGANIZATION_ROLES', 'PARENT_ORGANIZATION_ID',
  'ORGANIZATION_STATUS', 'LOGO_PROVENANCE', 'CONTACT_POINTS'];
const git = (...a) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' });
const version = (name) => JSON.parse(fs.readFileSync(path.join(modules, name, 'package.json'), 'utf8')).version;
const load = (file) => import(pathToFileURL(file).href);
const text = (bytes) => Buffer.from(bytes).toString('utf8');
const fixture = (name) => JSON.parse(fs.readFileSync(path.join(repo, 'test/fixtures', name), 'utf8'));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hdw-epm-1013-'));
try {
  // ---- Inputs: the bindings, the released native module, the shipped projection.
  assert.equal(version('spacedatastandards.org'), SDS_VERSION, `spacedatastandards.org ${SDS_VERSION} in ${modules}`);
  let runtime;
  let nativeLabel;
  if (args.native === 'released') {
    assert.equal(version('hd-wallet-wasm'), '2.4.0', `hd-wallet-wasm 2.4.0 in ${modules}`);
    // A release bumps the version number in CMakeLists.txt and config.h; nothing else may differ.
    const nativeSources = ['src', 'include', 'wasi', 'cmake', 'CMakeLists.txt', 'openssl-fips'];
    const changed = git('diff', '-U0', SHIPPED, '--', ...nativeSources).split('\n')
      .filter((line) => /^[-+](?![-+]{2} )/.test(line));
    assert.deepEqual(changed.filter((line) => !/^[-+](set\(|#define )HD_WALLET_VERSION_(MAJOR|MINOR|PATCH|STRING)\b/.test(line)), [],
      `no native source differs from ${SHIPPED} but its version number: the 2.4.0 module is this tree's native code`);
    runtime = path.join(modules, 'hd-wallet-wasm/dist/runtime/index.mjs');
    nativeLabel = `hd-wallet-wasm ${version('hd-wallet-wasm')} = ${SHIPPED} sources`;
  } else {
    runtime = path.join(repo, 'wasm/dist/runtime/index.mjs');
    assert.ok(fs.existsSync(runtime), `${runtime}: run npm run build:release first`);
    nativeLabel = `this tree's build, wasm/dist`;
  }
  const fb = await load(path.join(modules, 'flatbuffers/js/flatbuffers.js'));
  const E = await load(path.join(modules, 'spacedatastandards.org/lib/js/EPM/main.js'));
  assert.equal(E.EntityType.Organization, 2, 'the bindings are EPM 1.0.13');
  const { default: init } = await load(runtime);
  const wallet = await init();
  if (args.native === 'built') {
    const treeVersion = JSON.parse(fs.readFileSync(path.join(repo, 'wasm/package.json'), 'utf8')).version;
    assert.equal(wallet.getVersion(), treeVersion, `the built module is this tree's ${treeVersion}`);
    nativeLabel += ` ${wallet.getVersion()}`;
  }
  const shippedFile = path.join(tmp, 'epm-attestation-v2.4.0.mjs');
  fs.writeFileSync(shippedFile, git('show', `${SHIPPED}:wasm/src/epm-attestation.mjs`));
  const shipped = await load(shippedFile);

  const decode = (bytes) => {
    const bb = new fb.ByteBuffer(new Uint8Array(bytes));
    assert.ok(E.EPM.bufferHasIdentifier(bb), 'an $EPM buffer');
    return E.EPM.getRootAsEPM(bb).unpack();
  };
  const encode = (record) => {
    const b = new fb.Builder(4096);
    E.EPM.finishEPMBuffer(b, record.pack(b));
    return Buffer.from(b.asUint8Array());
  };
  const edKey = (hex) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
  const nodeVerifies = (content, record, keyHex) => crypto.verify(null, Buffer.from(content), edKey(keyHex), Buffer.from(record.SIGNATURE, 'hex'));
  const walletVerifies = (verify, record, keyHex) => verify(wallet, record, new Uint8Array(Buffer.from(keyHex, 'hex')));
  const signingKey = (record) => record.KEYS.find((k) => k.KEY_TYPE === E.KeyType.Signing).PUBLIC_KEY;

  // ---- 1 and 2. The two vectors verify.
  const v12 = fixture('sds-epm-1.0.12-signed.json');
  const v13 = fixture('sds-epm-1.0.13-organization-signed.json');
  const legacyBytes = Buffer.from(v12.record_base64, 'base64');
  const orgBytes = Buffer.from(v13.record_base64, 'base64');
  for (const [name, v, bytes] of [['1.0.12 vector', v12, legacyBytes], ['organization vector', v13, orgBytes]]) {
    const record = decode(bytes);
    assert.equal(v.algorithm, 'ed25519');
    assert.equal(record.SIGNATURE, v.signature_hex, `${name}: the record carries the vector's signature`);
    assert.equal(signingKey(record), v.public_key_hex, `${name}: and the vector's signing key`);
    const content = buildEPMSigningContent(record);
    assert.equal(text(content), v.preimage, `${name}: the wallet's content is the vector's preimage`);
    assert.ok(nodeVerifies(content, record, v.public_key_hex), `${name}: node:crypto verifies the signature over it`);
    assert.ok(walletVerifies(verifyEPMSignature, record, v.public_key_hex), `${name}: verifyEPMSignature accepts it`);
  }
  const legacy = decode(legacyBytes);
  assert.equal(legacy.ORGANIZATION_STATUS, 0, '1.0.13 bindings read an absent status as UNSPECIFIED');
  const legacyAs1012 = Object.fromEntries(Object.entries(legacy).filter(([k]) => !ORG_FIELDS.includes(k)));
  assert.equal(text(buildEPMSigningContent(legacyAs1012)), v12.preimage, '1.0.12 vector read without the 1.0.13 keys: same preimage');
  const org = decode(orgBytes);
  assert.equal(org.ENTITY_TYPE, E.EntityType.Organization, 'the organization vector is an Organization');
  const projected = JSON.parse(v13.preimage);
  assert.equal(projected.ENTITY_TYPE, 'Organization', 'ENTITY_TYPE projects by name');
  for (const f of ORG_FIELDS) assert.ok(f in projected, `${f} is inside the preimage`);

  // Enum labels project as their ordinals do.
  const labelled = JSON.parse(JSON.stringify(org, (k, v) => (typeof v === 'bigint' ? Number(v) : v)));
  labelled.ENTITY_TYPE = 'Organization';
  labelled.ORGANIZATION_ROLES = org.ORGANIZATION_ROLES.map((r) => E.epmOrganizationRole[r]);
  labelled.ORGANIZATION_STATUS = E.epmOrganizationStatus[org.ORGANIZATION_STATUS];
  labelled.CONTACT_POINTS.forEach((c, i) => { c.KIND = E.epmContactKind[org.CONTACT_POINTS[i].KIND]; });
  assert.equal(text(buildEPMSigningContent(labelled)), v13.preimage, 'enum labels project as the ordinals do');

  // A producer signs the new fields: signEPMContent with the wallet, then both verifiers.
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const testKeyHex = Buffer.from(wallet.curves.ed25519.publicKeyFromSeed(seed)).toString('hex');
  const unsigned = decode(orgBytes);
  unsigned.SIGNATURE = null;
  const { signature, timestamp } = signEPMContent(wallet, unsigned, seed);
  const resigned = decode(encode(Object.assign(decode(orgBytes), { SIGNATURE: signature, SIGNATURE_TIMESTAMP: BigInt(timestamp) })));
  assert.ok(walletVerifies(verifyEPMSignature, resigned, testKeyHex), 'signEPMContent over an organization: verifyEPMSignature accepts it');
  assert.ok(nodeVerifies(buildEPMSigningContent(resigned), resigned, testKeyHex), 'and node:crypto verifies it');
  resigned.WEBSITE = 'https://example.net';
  assert.equal(walletVerifies(verifyEPMSignature, resigned, testKeyHex), false, 'and its WEBSITE is signed');

  // ---- 3. Every organization field is signed: change one leaf, through the bindings, and it fails.
  const tampers = [];
  const add = (name, change) => tampers.push([name, change]);
  const bump = (s) => `${s}x`;
  for (const k of ['ORGANIZATION_ID', 'WEBSITE', 'PARENT_ORGANIZATION_ID']) {
    add(`${k} changed`, (o) => { o[k] = bump(o[k]); });
    add(`${k} removed`, (o) => { o[k] = null; });
  }
  org.EXTERNAL_IDENTIFIERS.forEach((_, i) => {
    for (const k of ['REGISTRY', 'RECORD_ID', 'URL']) {
      add(`EXTERNAL_IDENTIFIERS[${i}].${k} changed`, (o) => { o.EXTERNAL_IDENTIFIERS[i][k] = bump(o.EXTERNAL_IDENTIFIERS[i][k]); });
      add(`EXTERNAL_IDENTIFIERS[${i}].${k} removed`, (o) => { o.EXTERNAL_IDENTIFIERS[i][k] = null; });
    }
    add(`EXTERNAL_IDENTIFIERS[${i}] removed`, (o) => { o.EXTERNAL_IDENTIFIERS.splice(i, 1); });
  });
  add('EXTERNAL_IDENTIFIERS reordered', (o) => { o.EXTERNAL_IDENTIFIERS.reverse(); });
  add('EXTERNAL_IDENTIFIERS element added', (o) => {
    o.EXTERNAL_IDENTIFIERS.push(new E.EPMExternalIdentifierT('sam-uei', 'X0X0X0X0X0X0', 'https://sam.example.net'));
  });
  const otherRole = (r) => (r % (E.epmOrganizationRole.AGENCY)) + 1;
  org.ORGANIZATION_ROLES.forEach((r, i) => {
    add(`ORGANIZATION_ROLES[${i}] changed`, (o) => { o.ORGANIZATION_ROLES[i] = otherRole(r); });
    add(`ORGANIZATION_ROLES[${i}] removed`, (o) => { o.ORGANIZATION_ROLES.splice(i, 1); });
  });
  add('ORGANIZATION_ROLES reordered', (o) => { o.ORGANIZATION_ROLES.reverse(); });
  add('ORGANIZATION_ROLES role added', (o) => { o.ORGANIZATION_ROLES.push(E.epmOrganizationRole.DEFENSE_PRIME); });
  add('ORGANIZATION_ROLES UNSPECIFIED added', (o) => { o.ORGANIZATION_ROLES.push(E.epmOrganizationRole.UNSPECIFIED); });
  for (const s of Object.values(E.epmOrganizationStatus).filter((x) => typeof x === 'number' && x !== org.ORGANIZATION_STATUS)) {
    add(`ORGANIZATION_STATUS -> ${E.epmOrganizationStatus[s]}`, (o) => { o.ORGANIZATION_STATUS = s; });
  }
  for (const k of ['SOURCE_URL', 'RETRIEVED_AT', 'SOURCE_SHA256', 'LICENSE', 'TRADEMARK_NOTE', 'ATTRIBUTION']) {
    add(`LOGO_PROVENANCE.${k} changed`, (o) => { o.LOGO_PROVENANCE[k] = bump(o.LOGO_PROVENANCE[k]); });
    add(`LOGO_PROVENANCE.${k} removed`, (o) => { o.LOGO_PROVENANCE[k] = null; });
  }
  add('LOGO_PROVENANCE removed', (o) => { o.LOGO_PROVENANCE = null; });
  const ADDRESS_KEYS = ['COUNTRY', 'REGION', 'LOCALITY', 'POSTAL_CODE', 'STREET', 'POST_OFFICE_BOX_NUMBER'];
  org.CONTACT_POINTS.forEach((c, i) => {
    for (const kind of Object.values(E.epmContactKind).filter((x) => typeof x === 'number' && x !== c.KIND)) {
      add(`CONTACT_POINTS[${i}].KIND -> ${E.epmContactKind[kind]}`, (o) => { o.CONTACT_POINTS[i].KIND = kind; });
    }
    for (const k of ['LABEL', 'EMAIL', 'TELEPHONE', 'URL', 'LANGUAGE', 'SOURCE_URL']) {
      if (c[k] === null) add(`CONTACT_POINTS[${i}].${k} added`, (o) => { o.CONTACT_POINTS[i][k] = 'added@example.net'; });
      else {
        add(`CONTACT_POINTS[${i}].${k} changed`, (o) => { o.CONTACT_POINTS[i][k] = bump(o.CONTACT_POINTS[i][k]); });
        add(`CONTACT_POINTS[${i}].${k} removed`, (o) => { o.CONTACT_POINTS[i][k] = null; });
      }
    }
    if (c.ADDRESS) {
      for (const k of ADDRESS_KEYS) {
        if (c.ADDRESS[k] === null) add(`CONTACT_POINTS[${i}].ADDRESS.${k} added`, (o) => { o.CONTACT_POINTS[i].ADDRESS[k] = 'PO 1'; });
        else {
          add(`CONTACT_POINTS[${i}].ADDRESS.${k} changed`, (o) => { o.CONTACT_POINTS[i].ADDRESS[k] = bump(o.CONTACT_POINTS[i].ADDRESS[k]); });
          add(`CONTACT_POINTS[${i}].ADDRESS.${k} removed`, (o) => { o.CONTACT_POINTS[i].ADDRESS[k] = null; });
        }
      }
      add(`CONTACT_POINTS[${i}].ADDRESS removed`, (o) => { o.CONTACT_POINTS[i].ADDRESS = null; });
    } else {
      add(`CONTACT_POINTS[${i}].ADDRESS added`, (o) => { o.CONTACT_POINTS[i].ADDRESS = new E.AddressT('US'); });
    }
    add(`CONTACT_POINTS[${i}] removed`, (o) => { o.CONTACT_POINTS.splice(i, 1); });
  });
  add('CONTACT_POINTS reordered', (o) => { o.CONTACT_POINTS.reverse(); });
  add('CONTACT_POINTS element added', (o) => { o.CONTACT_POINTS.push(new E.EPMContactPointT(E.epmContactKind.SECURITY, null, 'security@example.net')); });
  add('ENTITY_TYPE -> Node', (o) => { o.ENTITY_TYPE = E.EntityType.Node; });
  add('ENTITY_TYPE -> User', (o) => { o.ENTITY_TYPE = E.EntityType.User; });
  const orgEncoded = encode(decode(orgBytes));
  for (const [name, change] of tampers) {
    const o = decode(orgBytes);
    change(o);
    const bytes = encode(o);
    assert.notDeepEqual(bytes, orgEncoded, `${name}: the change reaches the record bytes`);
    const record = decode(bytes);
    assert.equal(nodeVerifies(buildEPMSigningContent(record), record, v13.public_key_hex), false, `${name}: node:crypto rejects it`);
    assert.equal(walletVerifies(verifyEPMSignature, record, v13.public_key_hex), false, `${name}: verifyEPMSignature rejects it`);
  }

  // Rule 8's omissions and rule 2's trim on cases the vectors do not carry: the expected content is
  // the organization vector's preimage edited as the annex states.
  const ws = ' \t\n';
  const CONTACT_STRINGS = ['LABEL', 'EMAIL', 'TELEPHONE', 'URL', 'LANGUAGE', 'SOURCE_URL'];
  const omissions = [
    ['CONTACT_POINTS[].KIND UNSPECIFIED is omitted', (o) => { o.CONTACT_POINTS[0].KIND = E.epmContactKind.UNSPECIFIED; },
      (p) => { delete p.CONTACT_POINTS[0].KIND; }],
    ['a contact point empty after projection is dropped', (o) => {
      const c = o.CONTACT_POINTS[1];
      c.KIND = E.epmContactKind.UNSPECIFIED;
      for (const k of CONTACT_STRINGS) c[k] = ws;
      c.ADDRESS = new E.AddressT(ws);
    }, (p) => { p.CONTACT_POINTS.splice(1, 1); }],
    ['CONTACT_POINTS empty after projection is omitted', (o) => { o.CONTACT_POINTS = [new E.EPMContactPointT(E.epmContactKind.UNSPECIFIED, ws)]; },
      (p) => { delete p.CONTACT_POINTS; }],
    ['an identifier empty after projection is dropped', (o) => { o.EXTERNAL_IDENTIFIERS[0] = new E.EPMExternalIdentifierT(ws, '', ws); },
      (p) => { p.EXTERNAL_IDENTIFIERS.splice(0, 1); }],
    ['EXTERNAL_IDENTIFIERS empty is omitted', (o) => { o.EXTERNAL_IDENTIFIERS = []; }, (p) => { delete p.EXTERNAL_IDENTIFIERS; }],
    ['LOGO_PROVENANCE empty after projection is omitted', (o) => { o.LOGO_PROVENANCE = new E.EPMLogoProvenanceT(ws, ws); },
      (p) => { delete p.LOGO_PROVENANCE; }],
    ['ORGANIZATION_ROLES empty is omitted', (o) => { o.ORGANIZATION_ROLES = []; }, (p) => { delete p.ORGANIZATION_ROLES; }],
    ['ORGANIZATION_STATUS UNSPECIFIED is omitted', (o) => { o.ORGANIZATION_STATUS = E.epmOrganizationStatus.UNSPECIFIED; },
      (p) => { delete p.ORGANIZATION_STATUS; }],
    ['the organization strings are trimmed', (o) => {
      o.ORGANIZATION_ID = ` ${o.ORGANIZATION_ID}\t`;
      o.WEBSITE = `\n${o.WEBSITE} `;
      o.PARENT_ORGANIZATION_ID = ` ${o.PARENT_ORGANIZATION_ID}`;
      o.EXTERNAL_IDENTIFIERS[0].URL = `${o.EXTERNAL_IDENTIFIERS[0].URL}\t`;
      o.LOGO_PROVENANCE.LICENSE = ` ${o.LOGO_PROVENANCE.LICENSE}`;
      o.CONTACT_POINTS[0].EMAIL = ` ${o.CONTACT_POINTS[0].EMAIL} `;
      o.CONTACT_POINTS[0].ADDRESS.STREET = `${o.CONTACT_POINTS[0].ADDRESS.STREET}\n`;
    }, () => {}],
  ];
  for (const [name, change, edit] of omissions) {
    const o = decode(orgBytes);
    change(o);
    const record = decode(encode(o));
    const expected = JSON.parse(v13.preimage);
    edit(expected);
    assert.equal(text(buildEPMSigningContent(record)), JSON.stringify(expected), name);
  }
  const padded = decode(orgBytes);
  omissions.at(-1)[1](padded);
  assert.ok(walletVerifies(verifyEPMSignature, decode(encode(padded)), v13.public_key_hex), 'whitespace around the organization strings is not signed content');

  // ---- 4. An ordinal with no name is refused, never projected under another name.
  const refused = /has no name in EPM 1\.0\.15: a record from a later schema is refused/;
  const unknown = [
    ['ENTITY_TYPE 3', (o) => { o.ENTITY_TYPE = 3; }], ['ENTITY_TYPE -1', (o) => { o.ENTITY_TYPE = -1; }],
    ['ORGANIZATION_ROLES element 13', (o) => { o.ORGANIZATION_ROLES.push(13); }], ['ORGANIZATION_ROLES element 127', (o) => { o.ORGANIZATION_ROLES[0] = 127; }],
    ['ORGANIZATION_STATUS 4', (o) => { o.ORGANIZATION_STATUS = 4; }], ['ORGANIZATION_STATUS -128', (o) => { o.ORGANIZATION_STATUS = -128; }],
    ['CONTACT_POINTS[].KIND 8', (o) => { o.CONTACT_POINTS[1].KIND = 8; }], ['CONTACT_POINTS[].KIND -2', (o) => { o.CONTACT_POINTS[0].KIND = -2; }],
  ];
  for (const [name, change] of unknown) {
    const o = decode(orgBytes);
    change(o);
    const record = decode(encode(o));
    assert.throws(() => buildEPMSigningContent(record), (e) => e instanceof RangeError && refused.test(e.message), `${name}: buildEPMSigningContent refuses it`);
    assert.equal(walletVerifies(verifyEPMSignature, record, v13.public_key_hex), false, `${name}: verifyEPMSignature refuses it (false)`);
    assert.throws(() => signEPMContent(wallet, record, seed), RangeError, `${name}: signEPMContent refuses it`);
  }
  for (const [name, record] of [
    ['status label', { ORGANIZATION_STATUS: 'MERGED' }],
    ['role label', { ORGANIZATION_ROLES: ['OPERATOR', 'SPACEPORT'] }],
    ['contact kind label', { CONTACT_POINTS: [{ KIND: 'BILLING', EMAIL: 'a@example.com' }] }],
  ]) assert.throws(() => buildEPMSigningContent(record), RangeError, `${name} with no name is refused`);
  const legacyUnknown = decode(legacyBytes);
  legacyUnknown.ENTITY_TYPE = 3;
  assert.match(text(shipped.buildEPMSigningContent(legacyUnknown)), /"ENTITY_TYPE":"User"/, `${SHIPPED} projected an unknown ENTITY_TYPE as User`);
  assert.throws(() => buildEPMSigningContent(legacyUnknown), refused, 'this one refuses it');

  // ---- 5. The shipped wallet: rejects the organization vector, accepts the 1.0.12 one.
  assert.equal(text(shipped.buildEPMSigningContent(decode(legacyBytes))), v12.preimage, `${SHIPPED}: the 1.0.12 vector's preimage`);
  assert.ok(walletVerifies(shipped.verifyEPMSignature, decode(legacyBytes), v12.public_key_hex), `${SHIPPED}: accepts the 1.0.12 vector`);
  const shippedOrg = text(shipped.buildEPMSigningContent(decode(orgBytes)));
  assert.notEqual(shippedOrg, v13.preimage, `${SHIPPED}: another preimage for the organization`);
  assert.match(shippedOrg, /"ENTITY_TYPE":"User"/, `${SHIPPED}: projects Organization as User`);
  assert.equal(walletVerifies(shipped.verifyEPMSignature, decode(orgBytes), v13.public_key_hex), false, `${SHIPPED}: rejects the organization vector`);
  assert.equal(nodeVerifies(Buffer.from(shippedOrg), decode(orgBytes), v13.public_key_hex), false, `${SHIPPED}: node:crypto agrees`);

  // ---- 6. A record with none of the 1.0.13 fields projects byte for byte as the shipped wallet did.
  let state = 0x3255;
  const rand = (n) => { state = (Math.imul(state ^ (state >>> 15), 0x2c1b3c6d) + 0x297a2d39) >>> 0; return state % n; };
  const pick = (list) => list[rand(list.length)];
  const STRINGS = ['', ' ', '\t\n', 'Example', '  padded  ', 'Acme & Co <Ltd> "q" \\', 'é ü 日本 🚀', '\u00a0nbsp\u00a0', 'line\u2028sep',
    '\x0bvt\f', 'https://www.example.com/a?b=c&d=<e>', '+1 555 0100', '0'];
  const maybe = (f) => (rand(3) === 0 ? null : f());
  const str = () => maybe(() => pick(STRINGS));
  const strs = () => Array.from({ length: rand(4) }, () => pick(STRINGS));
  const randomRecord = () => {
    const r = new E.EPMT();
    for (const k of ['DN', 'LEGAL_NAME', 'FAMILY_NAME', 'GIVEN_NAME', 'ADDITIONAL_NAME', 'HONORIFIC_PREFIX', 'HONORIFIC_SUFFIX', 'JOB_TITLE',
      'OCCUPATION', 'EMAIL', 'TELEPHONE', 'PHOTO', 'SIGNATURE']) r[k] = str();
    r.ADDRESS = maybe(() => new E.AddressT(str(), str(), str(), str(), str(), str()));
    r.ALTERNATE_NAMES = strs();
    r.MULTIFORMAT_ADDRESS = strs();
    r.KEYS = Array.from({ length: rand(3) }, () => new E.CryptoKeyT(str(), str(), str(), str(), str(), str(), rand(2), str(), str(), str()));
    r.CHAIN_PROOFS = Array.from({ length: rand(3) }, () => new E.ChainProofT(str(), str(), str(), str(), str(), str(), str(), str()));
    r.SIGNATURE_TIMESTAMP = BigInt(pick([0, 1, 1797724800, 2 ** 40]));
    r.ENTITY_TYPE = rand(2);
    return r;
  };
  const plainCopy = (record) => {
    const o = JSON.parse(JSON.stringify(record, (k, v) => (typeof v === 'bigint' ? Number(v) : v)));
    for (const f of ORG_FIELDS) delete o[f];
    if (rand(2)) o.ENTITY_TYPE = pick(['User', 'Node', 'Individual']);
    if (rand(4) === 0) { o.legal_name = o.LEGAL_NAME; delete o.LEGAL_NAME; }
    return o;
  };
  const RANDOM = 2000;
  for (let i = 0; i < RANDOM; i++) {
    const record = decode(encode(randomRecord()));
    for (const f of ORG_FIELDS) assert.ok(f in record, 'the 1.0.13 bindings carry every new key, at its default');
    assert.equal(text(buildEPMSigningContent(record)), text(shipped.buildEPMSigningContent(record)), `random record ${i}: as ${SHIPPED}`);
    const plain = plainCopy(record);
    assert.equal(text(buildEPMSigningContent(plain)), text(shipped.buildEPMSigningContent(plain)), `random record ${i} as a plain object: as ${SHIPPED}`);
  }

  // ---- 7. EPM 1.0.14 Rule 9 (#3234 / #3356): SIGNATURE_ALGORITHM, DOMAIN_PROOFS,
  // KEYS[].KEY_ROLE, REVISION_SEQ, PREVIOUS_EPM_CID, EXPIRES_AT_MS, REVOKED,
  // TRANSPORT_BINDING_SIGNATURE, PHOTO_CID are signed when non-default, tamper-sensitive,
  // and refuse unknown KEY_ROLE ordinals/labels.
  const rule9Base = {
    DN: 'Rule 9 Backbone Node',
    ENTITY_TYPE: 'Node',
    SIGNATURE_ALGORITHM: 'ed25519',
    REVISION_SEQ: 4,
    PREVIOUS_EPM_CID: 'bafkreiprevious0003',
    EXPIRES_AT_MS: 1800000000000,
    REVOKED: true,
    TRANSPORT_BINDING_SIGNATURE: Uint8Array.from([0xde, 0xad, 0xbe, 0xef]),
    PHOTO_CID: 'bafkreiphoto0004',
    KEYS: [
      { PUBLIC_KEY: testKeyHex, KEY_TYPE: 'Signing', KEY_ROLE: 'IDENTITY_SIGNING', ALGORITHM: 'ed25519' },
      { PUBLIC_KEY: '00112233', KEY_TYPE: 'Signing', KEY_ROLE: 1, ALGORITHM: 'ed25519' },
    ],
    DOMAIN_PROOFS: [
      {
        DNS_DOMAIN: 'ignored.example.com',
        DOMAINS: ['sdn.example.com', 'ops.example.com'],
        PUBLIC_KEY: testKeyHex,
        SIGNATURE: 'abcd',
        SIGNED_PAYLOAD: '1234',
        ALGORITHM: 'ed25519',
        ENCODING: 'raw-ed25519',
      },
    ],
  };
  const r9Sig = signEPMContent(wallet, rule9Base, seed);
  const r9Signed = { ...rule9Base, SIGNATURE: r9Sig.signature, SIGNATURE_TIMESTAMP: r9Sig.timestamp };
  const r9Projected = JSON.parse(text(buildEPMSigningContent(r9Signed)));
  assert.equal(r9Projected.SIGNATURE_ALGORITHM, 'ed25519');
  assert.equal(r9Projected.REVISION_SEQ, 4);
  assert.equal(r9Projected.PREVIOUS_EPM_CID, 'bafkreiprevious0003');
  assert.equal(r9Projected.EXPIRES_AT_MS, 1800000000000);
  assert.equal(r9Projected.REVOKED, true);
  assert.equal(r9Projected.TRANSPORT_BINDING_SIGNATURE, 'deadbeef');
  assert.equal(r9Projected.PHOTO_CID, 'bafkreiphoto0004');
  assert.equal(r9Projected.KEYS[0].KEY_ROLE, 'IDENTITY_SIGNING');
  assert.equal(r9Projected.KEYS[1].KEY_ROLE, 'TRANSPORT_PEER_ID');
  assert.deepEqual(r9Projected.DOMAIN_PROOFS[0].DOMAINS, ['sdn.example.com', 'ops.example.com']);
  assert.equal('DNS_DOMAIN' in r9Projected.DOMAIN_PROOFS[0], false, 'deprecated DNS_DOMAIN must never be projected');
  assert.ok(walletVerifies(verifyEPMSignature, r9Signed, testKeyHex), 'Rule 9 signed EPM verifies');
  assert.ok(nodeVerifies(buildEPMSigningContent(r9Signed), r9Signed, testKeyHex), 'Rule 9 signed EPM verifies in node:crypto');

  const rule9Tampers = [
    ['SIGNATURE_ALGORITHM', (o) => { o.SIGNATURE_ALGORITHM = 'ml-dsa-65'; }],
    ['REVISION_SEQ', (o) => { o.REVISION_SEQ = 5; }],
    ['PREVIOUS_EPM_CID', (o) => { o.PREVIOUS_EPM_CID = 'bafkreitampered'; }],
    ['EXPIRES_AT_MS', (o) => { o.EXPIRES_AT_MS = 1800000000001; }],
    ['REVOKED', (o) => { o.REVOKED = false; }],
    ['TRANSPORT_BINDING_SIGNATURE', (o) => { o.TRANSPORT_BINDING_SIGNATURE = Uint8Array.from([0xde, 0xad, 0xbe, 0xee]); }],
    ['PHOTO_CID', (o) => { o.PHOTO_CID = 'bafkreiphototampered'; }],
    ['KEYS[0].KEY_ROLE', (o) => { o.KEYS = o.KEYS.map((k, idx) => (idx === 0 ? { ...k, KEY_ROLE: 'PUBLICATION_SIGNING' } : k)); }],
    ['DOMAIN_PROOFS[0].DOMAINS', (o) => { o.DOMAIN_PROOFS = [{ ...o.DOMAIN_PROOFS[0], DOMAINS: ['evil.example.com'] }]; }],
  ];
  for (const [field, mutate] of rule9Tampers) {
    const mutated = structuredClone(r9Signed);
    mutate(mutated);
    assert.equal(walletVerifies(verifyEPMSignature, mutated, testKeyHex), false, `Rule 9 tamper ${field} rejected`);
  }
  assert.throws(
    () => buildEPMSigningContent({ ENTITY_TYPE: 'Node', KEYS: [{ PUBLIC_KEY: 'aa', KEY_TYPE: 'Signing', KEY_ROLE: 99 }] }),
    (e) => e instanceof RangeError && refused.test(e.message),
    'Rule 9 unknown KEY_ROLE ordinal refused',
  );
  assert.equal(
    walletVerifies(verifyEPMSignature, { ...r9Signed, KEYS: [{ PUBLIC_KEY: testKeyHex, KEY_TYPE: 'Signing', KEY_ROLE: 'UNKNOWN_ROLE' }] }, testKeyHex),
    false,
    'Rule 9 unknown KEY_ROLE label returns false in verifyEPMSignature',
  );

  // ---- 8. EPM 1.0.15 Rule 10 (#3233 / #1959): ORGANIZATION_SIZE and FOUNDING decoded
  // through real SDS 1.364.0 FlatBuffer bindings are signed when present/non-empty,
  // omit cleanly when empty/default, fail verification on tampering any of the 11
  // subfields, and refuse unknown epmSizeTier / epmSizeBasis ordinals and labels.
  const r10Base = decode(orgBytes);
  r10Base.SIGNATURE = null;
  r10Base.ORGANIZATION_SIZE = Object.assign(new E.EPMOrganizationSizeT(), {
    TIER: E.epmSizeTier.SMALL,
    BASIS: E.epmSizeBasis.EMPLOYEES,
    BASIS_VALUE: 420n,
    STATED_VALUE: '420 employees',
    AS_OF: '2026-06-30',
    SOURCE_URL: 'https://example.com/about/facts',
    RETRIEVED_AT: '2026-12-21T05:00:00Z',
  });
  r10Base.FOUNDING = Object.assign(new E.EPMFoundingT(), {
    YEAR: 2018,
    STATED_VALUE: '2018-04-12',
    SOURCE_URL: 'https://example.com/registry/entity-420',
    RETRIEVED_AT: '2026-12-21T05:00:00Z',
  });
  const r10Sig = signEPMContent(wallet, r10Base, seed);
  r10Base.SIGNATURE = r10Sig.signature;
  r10Base.SIGNATURE_TIMESTAMP = BigInt(r10Sig.timestamp);
  const r10Bytes = encode(r10Base);
  const r10Record = decode(r10Bytes);
  const r10Projected = JSON.parse(text(buildEPMSigningContent(r10Record)));
  assert.deepEqual(r10Projected.ORGANIZATION_SIZE, {
    AS_OF: '2026-06-30',
    BASIS: 'EMPLOYEES',
    BASIS_VALUE: 420,
    RETRIEVED_AT: '2026-12-21T05:00:00Z',
    SOURCE_URL: 'https://example.com/about/facts',
    STATED_VALUE: '420 employees',
    TIER: 'SMALL',
  });
  assert.deepEqual(r10Projected.FOUNDING, {
    RETRIEVED_AT: '2026-12-21T05:00:00Z',
    SOURCE_URL: 'https://example.com/registry/entity-420',
    STATED_VALUE: '2018-04-12',
    YEAR: 2018,
  });
  assert.ok(walletVerifies(verifyEPMSignature, r10Record, testKeyHex), 'Rule 10 signed EPM verifies');
  assert.ok(nodeVerifies(buildEPMSigningContent(r10Record), r10Record, testKeyHex), 'Rule 10 signed EPM verifies in node:crypto');

  // Empty/default ORGANIZATION_SIZE and FOUNDING tables omit cleanly without altering pre-1.0.15 preimage.
  const orgWithEmptyR10 = decode(orgBytes);
  orgWithEmptyR10.ORGANIZATION_SIZE = Object.assign(new E.EPMOrganizationSizeT(), {
    TIER: E.epmSizeTier.UNSPECIFIED,
    BASIS: E.epmSizeBasis.UNSPECIFIED,
    BASIS_VALUE: 0n,
    STATED_VALUE: '  ',
    AS_OF: '',
    SOURCE_URL: '\t',
    RETRIEVED_AT: '',
  });
  orgWithEmptyR10.FOUNDING = Object.assign(new E.EPMFoundingT(), {
    YEAR: 0,
    STATED_VALUE: ' ',
    SOURCE_URL: '',
    RETRIEVED_AT: '\n',
  });
  assert.equal(text(buildEPMSigningContent(decode(encode(orgWithEmptyR10)))), v13.preimage, 'empty/default Rule 10 tables omit cleanly');

  const rule10Tampers = [
    ['ORGANIZATION_SIZE.TIER', (o) => { o.ORGANIZATION_SIZE.TIER = E.epmSizeTier.PRIME; }],
    ['ORGANIZATION_SIZE.BASIS', (o) => { o.ORGANIZATION_SIZE.BASIS = E.epmSizeBasis.LAUNCHES; }],
    ['ORGANIZATION_SIZE.BASIS_VALUE', (o) => { o.ORGANIZATION_SIZE.BASIS_VALUE = 421n; }],
    ['ORGANIZATION_SIZE.STATED_VALUE', (o) => { o.ORGANIZATION_SIZE.STATED_VALUE = '4200 employees'; }],
    ['ORGANIZATION_SIZE.AS_OF', (o) => { o.ORGANIZATION_SIZE.AS_OF = '2026-07-01'; }],
    ['ORGANIZATION_SIZE.SOURCE_URL', (o) => { o.ORGANIZATION_SIZE.SOURCE_URL = 'https://evil.example.net/facts'; }],
    ['ORGANIZATION_SIZE.RETRIEVED_AT', (o) => { o.ORGANIZATION_SIZE.RETRIEVED_AT = '2026-12-21T06:00:00Z'; }],
    ['FOUNDING.YEAR', (o) => { o.FOUNDING.YEAR = 2019; }],
    ['FOUNDING.STATED_VALUE', (o) => { o.FOUNDING.STATED_VALUE = '2019-04-12'; }],
    ['FOUNDING.SOURCE_URL', (o) => { o.FOUNDING.SOURCE_URL = 'https://evil.example.net/registry'; }],
    ['FOUNDING.RETRIEVED_AT', (o) => { o.FOUNDING.RETRIEVED_AT = '2026-12-21T06:00:00Z'; }],
  ];
  for (const [field, mutate] of rule10Tampers) {
    const o = decode(r10Bytes);
    mutate(o);
    const mutated = decode(encode(o));
    assert.equal(walletVerifies(verifyEPMSignature, mutated, testKeyHex), false, `Rule 10 tamper ${field} rejected`);
    assert.equal(nodeVerifies(buildEPMSigningContent(mutated), mutated, testKeyHex), false, `Rule 10 tamper ${field} rejected by node:crypto`);
  }

  for (const [label, mutate] of [
    ['ORGANIZATION_SIZE.TIER 99', (o) => { o.ORGANIZATION_SIZE.TIER = 99; }],
    ['ORGANIZATION_SIZE.BASIS 99', (o) => { o.ORGANIZATION_SIZE.BASIS = 99; }],
  ]) {
    const o = decode(r10Bytes);
    mutate(o);
    const bad = decode(encode(o));
    assert.throws(() => buildEPMSigningContent(bad), (e) => e instanceof RangeError && refused.test(e.message), `Rule 10 ${label} refused`);
    assert.equal(walletVerifies(verifyEPMSignature, bad, testKeyHex), false, `Rule 10 ${label} returns false in verifyEPMSignature`);
  }
  assert.throws(
    () => buildEPMSigningContent({ ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { TIER: 'MEGA' } }),
    (e) => e instanceof RangeError && refused.test(e.message),
    'Rule 10 unknown TIER label refused',
  );
  assert.throws(
    () => buildEPMSigningContent({ ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { BASIS: 'PATENTS' } }),
    (e) => e instanceof RangeError && refused.test(e.message),
    'Rule 10 unknown BASIS label refused',
  );

  console.log(`PASS: wallet EPM signing content follows EPM 1.0.15 (rules 1–10, spacedatastandards.org ${version('spacedatastandards.org')} bindings, `
    + `native module ${nativeLabel}): the 1.0.12 and organization vectors are their `
    + `preimages and verify (node:crypto and verifyEPMSignature); signEPMContent signs the organization fields; ${tampers.length} single-field `
    + `changes each break verification; ${omissions.length} rule-8 omission and trim cases project as the annex states; ${unknown.length} unknown ordinals and 3 unknown labels refused (verify false, build and sign throw); `
    + `${SHIPPED} projects Organization as User, rejects the organization vector and accepts the 1.0.12 one; ${RANDOM} random 1.0.12-shaped `
    + `records project byte for byte as ${SHIPPED}, through the bindings and as plain objects`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
