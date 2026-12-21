/**
 * EPM Attestation - canonical signing content (JCS) tests.
 *
 * These vectors are byte-identical to the in-module C++ verifier
 * (space-data-network-modules common/epm BuildSigningContent + common/jcs).
 * If these drift, wallet-signed EPMs stop verifying on the SDN node / wasmedge.
 */

import { test, assertEqual } from './test_all.mjs';
import { buildEPMSigningContent } from '../src/epm-attestation.mjs';

const decode = (bytes) => new TextDecoder().decode(bytes);

// Vector 1 — machine identity (ENTITY_TYPE + one signing key + timestamp).
// Mirrors common/epm/tests/epm_content_test.cpp vector #1 exactly.
test('EPM JCS: machine-identity vector matches in-module C++', () => {
  const epm = {
    ENTITY_TYPE: 'Individual',
    SIGNATURE_TIMESTAMP: 1782470000,
    KEYS: [
      {
        PUBLIC_KEY: 'aabbcc',
        XPUB: 'xpubTEST',
        ADDRESS_TYPE: 'raw',
        KEY_TYPE: 'Signing',
        KEY_PATH: "m/44'/0'/0'/0'/0'",
        ALGORITHM: 'ed25519',
        ENCODING: 'raw-ed25519',
      },
    ],
    SIGNATURE: 'deadbeef', // must be excluded from signed content
  };
  const expect =
    '{"ENTITY_TYPE":"Individual","KEYS":[{"ADDRESS_TYPE":"raw","ALGORITHM":"ed25519",' +
    '"ENCODING":"raw-ed25519","KEY_PATH":"m/44\'/0\'/0\'/0\'/0\'","KEY_TYPE":"Signing",' +
    '"PUBLIC_KEY":"aabbcc","XPUB":"xpubTEST"}],"SIGNATURE_TIMESTAMP":1782470000}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'machine-identity canonical content');
});

// Pre-1.174 EPMs omitted the added CryptoKey fields. Their signed bytes remain
// unchanged: compatibility is omission-based, never synthesized defaults.
test('EPM JCS: legacy CryptoKey projection remains byte-compatible', () => {
  const epm = {
    ENTITY_TYPE: 'User',
    KEYS: [
      { PUBLIC_KEY: 'aa', XPUB: 'xpubLegacy', ADDRESS_TYPE: 'raw', KEY_TYPE: 'Signing' },
    ],
  };
  const expect =
    '{"ENTITY_TYPE":"User","KEYS":[{"ADDRESS_TYPE":"raw","KEY_TYPE":"Signing",' +
    '"PUBLIC_KEY":"aa","XPUB":"xpubLegacy"}]}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'legacy CryptoKey canonical content');
});

test('EPM JCS: CryptoKey normative fields trim, omit empty, and accept schema casing', () => {
  const epm = {
    ENTITY_TYPE: 'User',
    KEYS: [
      {
        PUBLIC_KEY: 'aa',
        KEY_PATH: "  m/44'/0'/0'/0/0  ",
        algorithm: '  secp256k1  ',
        encoding: '   ',
        KEY_TYPE: 'Signing',
      },
    ],
  };
  const expect =
    '{"ENTITY_TYPE":"User","KEYS":[{"ALGORITHM":"secp256k1",' +
    '"KEY_PATH":"m/44\'/0\'/0\'/0/0","KEY_TYPE":"Signing","PUBLIC_KEY":"aa"}]}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'new CryptoKey field rules');
});

// Vector 2 — trim whitespace, raw & < > (no HTML escaping), omit empties.
// Mirrors common/epm/tests/epm_content_test.cpp vector #2 exactly.
test('EPM JCS: trim + raw &<> + omit-empty matches in-module C++', () => {
  const epm = {
    ENTITY_TYPE: 'Organization',
    LEGAL_NAME: '  Acme & Co <Ltd>  ',
    DN: '',
    EMAIL: '   ',
  };
  const expect = '{"ENTITY_TYPE":"Organization","LEGAL_NAME":"Acme & Co <Ltd>"}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'trim/raw-&<>/omit-empty');
});

// Enum indices (as serialized in the FlatBuffer) must map to labels.
test('EPM JCS: ENTITY_TYPE/KEY_TYPE enum indices map to labels', () => {
  const node = decode(buildEPMSigningContent({ ENTITY_TYPE: 1 }));
  assertEqual(node, '{"ENTITY_TYPE":"Node"}', 'ENTITY_TYPE index 1 -> Node');

  const user = decode(buildEPMSigningContent({}));
  assertEqual(user, '{"ENTITY_TYPE":"User"}', 'missing ENTITY_TYPE -> User (FB default)');

  const keyByIndex = decode(
    buildEPMSigningContent({ ENTITY_TYPE: 0, KEYS: [{ PUBLIC_KEY: 'aa', KEY_TYPE: 1 }] }),
  );
  assertEqual(
    keyByIndex,
    '{"ENTITY_TYPE":"User","KEYS":[{"KEY_TYPE":"Encryption","PUBLIC_KEY":"aa"}]}',
    'KEY_TYPE index 1 -> Encryption',
  );
});

// JCS canonicalization properties: recursive key sort + no HTML escaping.
test('EPM JCS: recursive key sort + raw &<> in nested values', () => {
  const out = decode(
    buildEPMSigningContent({
      ENTITY_TYPE: 'User',
      ADDRESS: { STREET: 'b', COUNTRY: 'a', LOCALITY: 'c & <d>' },
    }),
  );
  // ADDRESS keys sorted COUNTRY < LOCALITY < STREET; & < > raw.
  assertEqual(
    out,
    '{"ADDRESS":{"COUNTRY":"a","LOCALITY":"c & <d>","STREET":"b"},"ENTITY_TYPE":"User"}',
    'nested sort + raw &<>',
  );
});

// SIGNATURE_TIMESTAMP is an integer and omitted when zero.
test('EPM JCS: SIGNATURE_TIMESTAMP integer, omitted when zero', () => {
  assertEqual(
    decode(buildEPMSigningContent({ ENTITY_TYPE: 'User', SIGNATURE_TIMESTAMP: 0 })),
    '{"ENTITY_TYPE":"User"}',
    'zero timestamp omitted',
  );
  assertEqual(
    decode(buildEPMSigningContent({ ENTITY_TYPE: 'User', SIGNATURE_TIMESTAMP: 1782470000 })),
    '{"ENTITY_TYPE":"User","SIGNATURE_TIMESTAMP":1782470000}',
    'integer timestamp included',
  );
});

// EPM 1.0.14 Rule 9 (#3234 / #3356): SIGNATURE_ALGORITHM, DOMAIN_PROOFS,
// KEYS[].KEY_ROLE, REVISION_SEQ, PREVIOUS_EPM_CID, EXPIRES_AT_MS, REVOKED,
// TRANSPORT_BINDING_SIGNATURE, PHOTO_CID are signed when non-default and
// omitted when default/empty/zero/false/UNSPECIFIED.
test('EPM JCS Rule 9: 1.0.14 fields project inside preimage and omit defaults', () => {
  const epm = {
    ENTITY_TYPE: 'Node',
    SIGNATURE_ALGORITHM: '  ml-dsa-65  ',
    SIGNATURE_TIMESTAMP: 1797772800,
    REVISION_SEQ: 7n,
    PREVIOUS_EPM_CID: 'bafkreiprev001',
    EXPIRES_AT_MS: 1800000000000n,
    REVOKED: true,
    TRANSPORT_BINDING_SIGNATURE: Uint8Array.from([0x0a, 0xbc, 0xff]),
    PHOTO_CID: 'bafkreiphoto001',
    KEYS: [
      {
        PUBLIC_KEY: 'aa11',
        KEY_TYPE: 'Signing',
        KEY_ROLE: 1, // TRANSPORT_PEER_ID
        ALGORITHM: 'ed25519',
      },
      {
        PUBLIC_KEY: 'bb22',
        KEY_TYPE: 'Encryption',
        KEY_ROLE: 0, // UNSPECIFIED -> omitted
        ALGORITHM: 'x25519',
      },
    ],
    DOMAIN_PROOFS: [
      {
        DNS_DOMAIN: 'deprecated.example.com', // MUST NEVER be projected
        DOMAINS: ['  sdn.example.com ', '', '  ops.example.com'],
        PUBLIC_KEY: 'aa11',
        SIGNATURE: 'cafe',
        SIGNED_PAYLOAD: 'beef',
        ALGORITHM: 'ed25519',
        ENCODING: 'raw-ed25519',
      },
      {
        DNS_DOMAIN: 'only-deprecated.example.com', // empty after projection -> dropped
        DOMAINS: ['   '],
      },
    ],
    SIGNATURE: 'should-be-excluded',
  };
  const expect =
    '{"DOMAIN_PROOFS":[{"ALGORITHM":"ed25519","DOMAINS":["sdn.example.com","ops.example.com"],' +
    '"ENCODING":"raw-ed25519","PUBLIC_KEY":"aa11","SIGNATURE":"cafe","SIGNED_PAYLOAD":"beef"}],' +
    '"ENTITY_TYPE":"Node","EXPIRES_AT_MS":1800000000000,' +
    '"KEYS":[{"ALGORITHM":"ed25519","KEY_ROLE":"TRANSPORT_PEER_ID","KEY_TYPE":"Signing","PUBLIC_KEY":"aa11"},' +
    '{"ALGORITHM":"x25519","KEY_TYPE":"Encryption","PUBLIC_KEY":"bb22"}],' +
    '"PHOTO_CID":"bafkreiphoto001","PREVIOUS_EPM_CID":"bafkreiprev001","REVISION_SEQ":7,' +
    '"REVOKED":true,"SIGNATURE_ALGORITHM":"ml-dsa-65","SIGNATURE_TIMESTAMP":1797772800,' +
    '"TRANSPORT_BINDING_SIGNATURE":"0abcff"}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'Rule 9 canonical JCS projection');

  // Defaults/zeros/false/UNSPECIFIED omit cleanly so pre-1.0.14 records keep identical preimages.
  const defaultsOnly = {
    ENTITY_TYPE: 'User',
    SIGNATURE_ALGORITHM: '   ',
    REVISION_SEQ: 0,
    PREVIOUS_EPM_CID: '',
    EXPIRES_AT_MS: 0n,
    REVOKED: false,
    TRANSPORT_BINDING_SIGNATURE: new Uint8Array(0),
    PHOTO_CID: ' ',
    DOMAIN_PROOFS: [],
    KEYS: [{ PUBLIC_KEY: 'aa', KEY_TYPE: 'Signing', KEY_ROLE: 'UNSPECIFIED' }],
  };
  assertEqual(
    decode(buildEPMSigningContent(defaultsOnly)),
    '{"ENTITY_TYPE":"User","KEYS":[{"KEY_TYPE":"Signing","PUBLIC_KEY":"aa"}]}',
    'Rule 9 defaults omitted',
  );

  // Unknown KEY_ROLE ordinal must throw RangeError
  let threw = false;
  try {
    buildEPMSigningContent({
      ENTITY_TYPE: 'User',
      KEYS: [{ PUBLIC_KEY: 'aa', KEY_TYPE: 'Signing', KEY_ROLE: 99 }],
    });
  } catch (err) {
    threw = err instanceof RangeError && /EPM 1\.0\.15/.test(err.message);
  }
  assertEqual(threw, true, 'unknown KEYS[].KEY_ROLE ordinal refused');
});

// EPM 1.0.15 Rule 10 (#3233 / #1959): ORGANIZATION_SIZE and FOUNDING are signed
// when present/non-empty and omitted when absent/empty/default so pre-1.0.15
// records keep byte-identical preimages.
test('EPM JCS Rule 10: 1.0.15 ORGANIZATION_SIZE and FOUNDING project inside preimage and omit defaults', () => {
  const epm = {
    ENTITY_TYPE: 'Organization',
    ORGANIZATION_ID: 'org-example-01',
    ORGANIZATION_SIZE: {
      TIER: 3, // SMALL
      BASIS: 1, // EMPLOYEES
      BASIS_VALUE: 420n,
      STATED_VALUE: '  420 employees  ',
      AS_OF: ' 2026-06-30 ',
      SOURCE_URL: 'https://example.com/about',
      RETRIEVED_AT: '2026-12-21T05:00:00Z',
    },
    FOUNDING: {
      YEAR: 2018,
      STATED_VALUE: ' 2018-04-12 ',
      SOURCE_URL: 'https://example.com/registry',
      RETRIEVED_AT: '2026-12-21T05:00:00Z',
    },
  };
  const expect =
    '{"ENTITY_TYPE":"Organization",' +
    '"FOUNDING":{"RETRIEVED_AT":"2026-12-21T05:00:00Z","SOURCE_URL":"https://example.com/registry",' +
    '"STATED_VALUE":"2018-04-12","YEAR":2018},' +
    '"ORGANIZATION_ID":"org-example-01",' +
    '"ORGANIZATION_SIZE":{"AS_OF":"2026-06-30","BASIS":"EMPLOYEES","BASIS_VALUE":420,' +
    '"RETRIEVED_AT":"2026-12-21T05:00:00Z","SOURCE_URL":"https://example.com/about",' +
    '"STATED_VALUE":"420 employees","TIER":"SMALL"}}';
  assertEqual(decode(buildEPMSigningContent(epm)), expect, 'Rule 10 canonical JCS projection');

  // Enum labels project identically to ordinals.
  const labelled = {
    ...epm,
    ORGANIZATION_SIZE: { ...epm.ORGANIZATION_SIZE, TIER: 'SMALL', BASIS: 'EMPLOYEES' },
  };
  assertEqual(decode(buildEPMSigningContent(labelled)), expect, 'Rule 10 enum labels match ordinals');

  // Empty/default ORGANIZATION_SIZE and FOUNDING omit cleanly.
  const defaultsOnly = {
    ENTITY_TYPE: 'Organization',
    ORGANIZATION_ID: 'org-example-01',
    ORGANIZATION_SIZE: {
      TIER: 0,
      BASIS: 'UNSPECIFIED',
      BASIS_VALUE: 0n,
      STATED_VALUE: '  ',
      AS_OF: '',
      SOURCE_URL: '\t',
      RETRIEVED_AT: '',
    },
    FOUNDING: {
      YEAR: 0,
      STATED_VALUE: ' ',
      SOURCE_URL: '',
      RETRIEVED_AT: '\n',
    },
  };
  assertEqual(
    decode(buildEPMSigningContent(defaultsOnly)),
    '{"ENTITY_TYPE":"Organization","ORGANIZATION_ID":"org-example-01"}',
    'Rule 10 empty/default tables omitted',
  );

  for (const [label, bad] of [
    ['unknown TIER ordinal', { ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { TIER: 99 } }],
    ['unknown TIER label', { ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { TIER: 'MEGA' } }],
    ['unknown BASIS ordinal', { ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { BASIS: 99 } }],
    ['unknown BASIS label', { ENTITY_TYPE: 'Organization', ORGANIZATION_SIZE: { BASIS: 'PATENTS' } }],
  ]) {
    let refused = false;
    try {
      buildEPMSigningContent(bad);
    } catch (err) {
      refused = err instanceof RangeError && /EPM 1\.0\.15/.test(err.message);
    }
    assertEqual(refused, true, `${label} refused`);
  }
});
