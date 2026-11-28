import {
  buildAssetReviewAuthorityActivationResult,
  buildAssetReviewDecisionResult,
  buildSdnLoginV1Result,
  buildSdnLoginV2Result,
  buildSdnPublishResult,
  buildWalletAccountResult,
  buildWalletConnectResult,
  buildFieldOpenResult,
  buildKeyUnwrapResult,
  decodeBase64urlBytes,
  encodeBase64url,
  FIELD_OPEN_LIMITS,
  parseFieldOpenRequest,
  parseKeyUnwrapRequest,
  parseAssetReviewAuthorityActivationRequest,
  parseAssetReviewDecisionRequest,
  parseSdnLoginV1Request,
  parseSdnLoginV2Request,
  parseSdnPublishRequest,
  parseWalletAccountRequest,
  parseWalletConnectRequest,
} from '../client/wire.mjs';
import { readEncHeader, readKmfKeyBytes, SealedEnvelopeError } from './sealed-envelopes.mjs';
import { SESSION_MS } from './consent-memory.mjs';

const TRANSACTION_FIELDS = Object.freeze([
  'callbackUri',
  'clientDisplayName',
  'clientId',
  'expiresAt',
  'operation',
  'registryVersion',
  'request',
  'requestOrigin',
  'requestSha256',
  'resultToken',
  'schemaVersion',
  'state',
  'transactionId',
]);
const LOWER_HEX_32 = /^[0-9a-f]{64}$/u;
const BASE64URL_32 = /^[A-Za-z0-9_-]{43}$/u;
const RFC3339_MILLISECONDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;
const textEncoder = new TextEncoder();

const OPERATIONS = Object.freeze({
  'sdn.auth.publish-request.v1': Object.freeze({
    parseRequest: parseSdnPublishRequest,
    buildResult: buildSdnPublishResult,
    publish: true,
  }),
  'sdn.auth.jcs-envelope.v2': Object.freeze({
    parseRequest: parseSdnLoginV2Request,
    buildResult: buildSdnLoginV2Result,
    sign(capabilities, handle, request, binding) {
      return capabilities.signSdnLoginV2(handle, request, binding.registryRow);
    },
  }),
  'sdn.auth.raw-challenge.v1': Object.freeze({
    parseRequest: parseSdnLoginV1Request,
    buildResult: buildSdnLoginV1Result,
    sign(capabilities, handle, request) {
      return capabilities.signSdnLoginV1(handle, decodeBase64url32(request.challengeBase64url));
    },
  }),
  'sdn.asset-review.authority-activation.v1': Object.freeze({
    parseRequest: parseAssetReviewAuthorityActivationRequest,
    buildResult: buildAssetReviewAuthorityActivationResult,
    sign(capabilities, handle, request, binding) {
      return capabilities.signAssetReviewAuthorityActivation(handle, request, binding.registryRow);
    },
  }),
  'sdn.asset-review.decision.v1': Object.freeze({
    parseRequest: parseAssetReviewDecisionRequest,
    buildResult: buildAssetReviewDecisionResult,
    sign(capabilities, handle, request, binding) {
      return capabilities.signAssetReviewDecision(handle, request, binding.registryRow);
    },
  }),
  'sdn.wallet.account.v1': Object.freeze({
    parseRequest: parseWalletAccountRequest,
    buildResult: buildWalletAccountResult,
    connect: true,
  }),
  'sdn.wallet.connect.v1': Object.freeze({
    parseRequest: parseWalletConnectRequest,
    buildResult: buildWalletConnectResult,
    connect: true,
  }),  'sdn.wallet.field-open.v1': Object.freeze({
    parseRequest: parseFieldOpenRequest,
    buildResult: buildFieldOpenResult,
    bindRequest: (request, binding) => request.fields.map((field) => (
      sealedField(field.encBase64url, field.context, field.fieldId, field.ciphertextBase64url, binding))),
  }),
  'sdn.wallet.key-unwrap.v1': Object.freeze({
    parseRequest: parseKeyUnwrapRequest,
    buildResult: buildKeyUnwrapResult,
    bindRequest: (request, binding) => [sealedField(request.encBase64url, request.context,
      KMF_KEY_BYTES_FIELD_ID, request.kmfBase64url, binding, true)],
  }),
});

// $KMF KEY_BYTES is field 4 of the record: the field id its cipher uses.
const KMF_KEY_BYTES_FIELD_ID = 4;

/**
 * One envelope of a field-open or key-unwrap request, read and bound to the
 * requesting client's site: its $ENC CONTEXT must equal the declared context,
 * and that context must start with the registry row's audience
 * ("sdn-field-encryption/v1|<site>"), so a site opens only its own fields.
 * Native code checks the binding again before it decrypts.
 */
function sealedField(encBase64url, context, fieldId, payloadBase64url, binding, kmf = false) {
  let header;
  let ciphertext;
  try {
    header = readEncHeader(decodeBase64urlBytes(encBase64url, 1, FIELD_OPEN_LIMITS.envelopeBytes, 'enc'));
    const payload = decodeBase64urlBytes(payloadBase64url, 1,
      kmf ? FIELD_OPEN_LIMITS.envelopeBytes : FIELD_OPEN_LIMITS.fieldBytes, 'payload');
    ciphertext = kmf ? readKmfKeyBytes(payload) : payload;
  } catch (error) {
    if (error instanceof SealedEnvelopeError) fail('MALFORMED_ENVELOPE');
    fail('INVALID_TRANSACTION');
  }
  if (header.context !== context) fail('MALFORMED_ENVELOPE');
  if (typeof binding?.audience !== 'string' || !context.startsWith(`${binding.audience}|`)) {
    fail('FIELD_SITE_MISMATCH');
  }
  return Object.freeze({
    ciphertext,
    context,
    ephemeralPublic: header.ephemeralPublic,
    fieldId,
    recipientKeyId: header.recipientKeyId,
  });
}

function hexBytes(hex) {
  return Uint8Array.from(hex.match(/../gu), (pair) => Number.parseInt(pair, 16));
}

function bytesHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** Opens the bound envelopes natively; the result holds only reply ciphertext. */
function openSealed(capabilities, handle, request, binding, operation) {
  if (typeof capabilities.openSealedFields !== 'function') fail('OPERATION_NOT_ALLOWED');
  const fields = operation.bindRequest(request, binding);
  const reply = capabilities.openSealedFields(handle, {
    fields: fields.map((field) => ({ ...field })),
    replyPublic: hexBytes(request.replyPublicKeyHex),
  }, binding.registryRow);
  return operation.buildResult({
    fields: reply.fields.map((field) => (field.opened
      ? { ciphertextBase64url: encodeBase64url(field.ciphertext), status: 'opened' }
      : { reason: 'NOT_ADDRESSED_TO_ACCOUNT', status: 'refused' })),
    replyEphemeralPublicKeyHex: bytesHex(reply.ephemeralPublic),
    schemaVersion: 1,
  });
}

export class WalletOperationError extends Error {
  constructor(code) {
    super(code);
    this.name = 'WalletOperationError';
    this.code = code;
  }
}

function fail(code) {
  throw new WalletOperationError(code);
}

function isRecord(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactRecord(value, fields, code = 'INVALID_TRANSACTION') {
  if (!isRecord(value)) fail(code);
  let keys;
  try {
    keys = Reflect.ownKeys(value);
  } catch {
    fail(code);
  }
  if (keys.some((key) => typeof key !== 'string')) fail(code);
  const actual = [...keys].sort();
  const expected = [...fields].sort();
  if (actual.length !== expected.length
      || actual.some((field, index) => field !== expected[index])) fail(code);
  const output = Object.create(null);
  for (const field of actual) {
    let descriptor;
    try {
      descriptor = Object.getOwnPropertyDescriptor(value, field);
    } catch {
      fail(code);
    }
    if (!descriptor?.enumerable || !('value' in descriptor) || descriptor.value === undefined) fail(code);
    output[field] = descriptor.value;
  }
  return output;
}

function exactTimestamp(value, code = 'INVALID_TRANSACTION') {
  if (typeof value !== 'string' || !RFC3339_MILLISECONDS.test(value)) fail(code);
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) fail(code);
  return milliseconds;
}

function deepFreezeCopy(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(deepFreezeCopy));
  if (!isRecord(value)) return value;
  const copy = {};
  for (const key of Object.keys(value).sort()) copy[key] = deepFreezeCopy(value[key]);
  return Object.freeze(copy);
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('INVALID_TRANSACTION');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (!isRecord(value)) fail('INVALID_TRANSACTION');
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

async function nativeRequestHash(request, sha256) {
  if (typeof sha256 !== 'function') fail('CRYPTO_UNAVAILABLE');
  let digest;
  try {
    digest = await sha256(textEncoder.encode(canonicalJson(request)));
  } catch {
    fail('CRYPTO_UNAVAILABLE');
  }
  if (!(digest instanceof Uint8Array) || digest.byteLength !== 32) fail('CRYPTO_UNAVAILABLE');
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function constantTimeString(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const maximum = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;
  for (let index = 0; index < maximum; index += 1) {
    difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }
  return difference === 0;
}

function resolveBinding(registry, lookup) {
  try {
    if (typeof registry?.resolveRegistryBinding === 'function') {
      return registry.resolveRegistryBinding(lookup);
    }
    if (typeof registry?.resolve === 'function') return registry.resolve(lookup);
    if (typeof registry === 'function') return registry(lookup);
  } catch (error) {
    if (error instanceof WalletOperationError) throw error;
    fail('UNREGISTERED_TRANSACTION');
  }
  fail('UNREGISTERED_TRANSACTION');
}

export function assertWalletContext({ document, window }) {
  let topLevel = false;
  try {
    topLevel = window?.top === window;
  } catch {
    topLevel = false;
  }
  if (!topLevel || document?.visibilityState !== 'visible'
      || typeof document?.hasFocus !== 'function' || document.hasFocus() !== true) {
    fail('WALLET_CONTEXT_UNTRUSTED');
  }
}

export async function validateWalletTransaction(
  input,
  {
    registry,
    relay,
    sha256,
    window,
    now = () => Date.now(),
    expectedTransactionId = null,
  },
) {
  const value = exactRecord(input, TRANSACTION_FIELDS);
  if (value.schemaVersion !== 1
      || typeof value.clientDisplayName !== 'string' || value.clientDisplayName.length < 1
      || value.clientDisplayName.length > 80
      || !LOWER_HEX_32.test(value.transactionId)
      || !LOWER_HEX_32.test(value.state)
      || !LOWER_HEX_32.test(value.requestSha256)
      || !BASE64URL_32.test(value.resultToken)) {
    fail('INVALID_TRANSACTION');
  }
  if (expectedTransactionId !== null && value.transactionId !== expectedTransactionId) {
    fail('INVALID_TRANSACTION');
  }
  const operation = OPERATIONS[value.operation];
  if (!operation) fail('UNREGISTERED_TRANSACTION');
  const binding = resolveBinding(registry, {
    clientId: value.clientId,
    operation: value.operation,
    requestOrigin: value.requestOrigin,
  });
  if (binding.registryReleaseSha256 !== value.registryVersion
      || binding.callbackUri !== value.callbackUri
      || binding.clientDisplayName !== value.clientDisplayName
      || binding.clientId !== value.clientId
      || binding.operation !== value.operation
      || binding.requestOrigin !== value.requestOrigin) {
    fail('REGISTRY_BINDING_MISMATCH');
  }
  const currentTime = now();
  const expiresAt = exactTimestamp(value.expiresAt);
  if (!Number.isFinite(currentTime) || expiresAt <= currentTime
      || expiresAt - currentTime > (binding.maxLifetimeSeconds * 1000)) {
    fail('TRANSACTION_EXPIRED');
  }
  let request;
  try {
    request = operation.parseRequest(value.request);
  } catch {
    fail('INVALID_TRANSACTION');
  }
  // Before any credential is asked for: a page names only its own site.
  if (operation.bindRequest) operation.bindRequest(request, binding);
  let requestSha256;
  try {
    requestSha256 = await nativeRequestHash(request, sha256);
  } catch (error) {
    if (error instanceof WalletOperationError) throw error;
    fail('CRYPTO_UNAVAILABLE');
  }
  if (!constantTimeString(requestSha256, value.requestSha256)) fail('REQUEST_HASH_MISMATCH');
  const canonicalTransaction = { ...value, request };
  return Object.freeze({
    binding: deepFreezeCopy(binding),
    operation,
    request: deepFreezeCopy(request),
    transaction: deepFreezeCopy(canonicalTransaction),
  });
}

function decodeBase64url32(value) {
  if (!BASE64URL_32.test(value)) fail('INVALID_TRANSACTION');
  let binary;
  try {
    binary = globalThis.atob(`${value.replace(/-/gu, '+').replace(/_/gu, '/')}=`);
  } catch {
    fail('INVALID_TRANSACTION');
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytes.byteLength !== 32) fail('INVALID_TRANSACTION');
  return bytes;
}

function appendRow(document, container, label, value, title = '') {
  const row = document.createElement('div');
  row.className = 'wallet-confirmation-row';
  const labelNode = document.createElement('strong');
  labelNode.textContent = label;
  const valueNode = document.createElement('span');
  valueNode.textContent = value;
  if (title && title !== value) valueNode.title = title;
  row.append(labelNode, valueNode);
  container.append(row);
}

function hostOf(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return String(origin ?? '');
  }
}

function compactAddress(value) {
  const text = String(value ?? '').trim();
  if (text.length <= 20) return text;
  return `${text.slice(0, 8)}…${text.slice(-6)}`;
}

function walletAddressOf(identity) {
  if (!identity || typeof identity !== 'object') return '';
  const direct = [
    identity.solanaAddress,
    identity.ethereumAddress,
    identity.addresses?.solana,
    identity.addresses?.ethereum,
  ].find((value) => typeof value === 'string' && value.trim().length > 0);
  if (direct) return direct.trim();
  if (Array.isArray(identity.keys)) {
    const authKey = identity.keys.find((key) => key?.purpose === 'sdn-authentication') ?? identity.keys[0];
    const pub = String(authKey?.publicKeyHex ?? authKey?.keyId ?? '').trim();
    if (pub) return pub;
  }
  return String(identity.accountXpub ?? '').trim();
}

const SHARE_DETAIL = 'The site sees your public key and address. It cannot spend or sign anything without asking you.';

/**
 * What a person is about to confirm, in brief: origin, wallet address, and the
 * action buttons (owner 2026-10-07 & 2026-11-28: non-scrollable, no technical
 * metadata dump — just briefly show origin and wallet address, then buttons).
 */
export function describeTransaction(binding, request = {}, identity = null) {
  const origin = String(binding.requestOrigin ?? '').trim();
  const host = hostOf(origin);
  const name = String(binding.clientDisplayName ?? '').trim();
  const who = name || host;
  const fullWallet = walletAddressOf(identity);
  const baseFacts = [
    ...(origin ? [['Origin', origin, origin]] : []),
    ...(fullWallet ? [['Wallet', compactAddress(fullWallet), fullWallet]] : []),
  ];
  const about = (title, detail, action, extra = []) => ({
    title,
    detail,
    action,
    facts: [...baseFacts, ...extra].filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== ''),
  });
  switch (binding.operation) {
    case 'sdn.auth.raw-challenge.v1':
    case 'sdn.auth.jcs-envelope.v2':
      return about(`Sign in to ${who}`, '', 'Sign in');
    case 'sdn.wallet.connect.v1':
      return about(`Connect your wallet to ${who}`, SHARE_DETAIL, 'Connect');
    case 'sdn.wallet.account.v1':
      return about(`Share your account with ${who}`, SHARE_DETAIL, 'Share');
    case 'sdn.auth.publish-request.v1':
      return about(`Publish to ${hostOf(request.providerOrigin)}`, '', 'Publish', [
        ['Provider', request.providerOrigin],
        ['Data', request.entityName],
        ['Documents', request.documentCount],
      ]);
    case 'sdn.asset-review.authority-activation.v1':
      return about('Activate asset review', '', 'Activate');
    case 'sdn.asset-review.decision.v1': {
      const approve = request.decision !== 'disapprove';
      return about(approve ? 'Approve this model' : 'Disapprove this model', '', approve ? 'Approve' : 'Disapprove', [
        ['Model', String(request.candidateKey ?? '').replace(/^asset-review:/u, '').replace(/:[0-9a-f]{64}$/u, '')],
      ]);
    }
    case 'sdn.wallet.field-open.v1': {
      const count = Array.isArray(request.fields) ? request.fields.length : 0;
      return about(`Open ${count} encrypted ${count === 1 ? 'field' : 'fields'} for ${who}`, '', 'Open');
    }
    case 'sdn.wallet.key-unwrap.v1':
      return about(`Reopen a database for ${who}`, '', 'Reopen', [
        ['Database', String(request.context ?? '').split('|')[2]],
      ]);
    default:
      return about(`Confirm a request from ${who}`, '', 'Confirm');
  }
}

export function renderTransactionConfirmation(container, { binding, document, identity = null, request }) {
  const about = describeTransaction(binding, request ?? {}, identity);
  container.replaceChildren();
  const heading = document.createElement('h1');
  heading.id = 'wallet-confirmation-heading';
  heading.textContent = about.title;
  container.append(heading);
  if (about.detail) {
    const detail = document.createElement('p');
    detail.className = 'wallet-confirmation-detail';
    detail.textContent = about.detail;
    container.append(detail);
  }
  for (const [label, value, title] of about.facts) appendRow(document, container, label, String(value), title ?? '');
  return container;
}

async function signPublication({ assertCurrent, binding, capabilities, handle, identity, transaction }) {
  const request = parseSdnPublishRequest(transaction.request);
  if (binding.clientId !== 'spaceaware-web-v1' || binding.requestOrigin !== 'https://spaceaware.io'
      || binding.registryRow !== 'spaceaware-publish-request-v1'
      || typeof capabilities.signSdnPublishRequest !== 'function'
      || identity?.identityScheme !== 'sdn-bip32-slip10-purpose-v1' || identity?.seedProfile !== 'password-scrypt-v2') {
    fail('OPERATION_NOT_ALLOWED');
  }
  const keys = identity.keys?.filter(key => key?.purpose === 'sdn-authentication') ?? [];
  if (keys.length !== 1 || keys[0].identityScheme !== identity.identityScheme
      || keys[0].seedProfile !== identity.seedProfile || keys[0].curve !== 'ed25519'
      || !LOWER_HEX_32.test(keys[0].publicKeyHex) || !/^sha256:[0-9a-f]{64}$/u.test(keys[0].keyId)) fail('OPERATION_NOT_ALLOWED');
  const { publicKeyHex, keyId } = keys[0];
  const endpoint = `${request.providerOrigin}/api/auth/challenge`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  let challenge;
  try {
    assertCurrent();
    if (Date.now() >= exactTimestamp(transaction.expiresAt)) fail('TRANSACTION_EXPIRED');
    // executePrepared calls this only after its trusted confirmation and a
    // second registry/transaction check. The application never supplies a nonce.
    const response = await globalThis.fetch(endpoint, {
      method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ client_pubkey_hex: publicKeyHex, ts: Math.floor(Date.now() / 1000) }),
      signal: controller.signal,
    });
    assertCurrent();
    if (!response.ok || response.redirected || (response.url && response.url !== endpoint)) fail('PROVIDER_CHALLENGE_FAILED');
    const reader = response.body?.getReader();
    if (!reader) fail('PROVIDER_CHALLENGE_FAILED');
    const chunks = []; let length = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        assertCurrent();
        if (done) break;
        length += value.byteLength;
        if (length > 4096) fail('PROVIDER_CHALLENGE_FAILED');
        chunks.push(value);
      }
    } finally { await reader.cancel().catch(() => {}); }
    const bytes = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    challenge = exactRecord(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), ['challenge_id', 'challenge', 'expires_at'], 'PROVIDER_CHALLENGE_FAILED');
    if (!/^[0-9a-f]{32}$/u.test(challenge.challenge_id) || !/^[A-Za-z0-9+/]{43}$/u.test(challenge.challenge)
        || !Number.isSafeInteger(challenge.expires_at) || challenge.expires_at * 1000 <= Date.now()
        || challenge.expires_at * 1000 - Date.now() > 300000) fail('PROVIDER_CHALLENGE_FAILED');
    const binary = globalThis.atob(`${challenge.challenge}=`);
    if (binary.length !== 32 || globalThis.btoa(binary).replace(/=+$/u, '') !== challenge.challenge) fail('PROVIDER_CHALLENGE_FAILED');
  } catch (error) {
    assertCurrent();
    if (error instanceof WalletOperationError) throw error;
    fail('PROVIDER_CHALLENGE_FAILED');
  } finally { clearTimeout(timer); }
  const challengeBase64url = challenge.challenge.replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '');
  assertCurrent();
  if (Date.now() >= exactTimestamp(transaction.expiresAt) || challenge.expires_at * 1000 <= Date.now()) fail('TRANSACTION_EXPIRED');
  const raw = await capabilities.signSdnPublishRequest(handle, {
    ...request, challengeId: challenge.challenge_id, challengeBase64url,
  }, binding.registryRow);
  assertCurrent();
  if (Date.now() >= exactTimestamp(transaction.expiresAt) || challenge.expires_at * 1000 <= Date.now()) fail('TRANSACTION_EXPIRED');
  const signed = exactRecord(raw, ['schemaVersion', 'keyId', 'identityScheme', 'algorithm', 'encoding', 'signatureProfile', 'publicKeyHex', 'signatureHex', 'requestDigestSha256'], 'INVALID_WALLET_RESULT');
  if (signed.keyId !== keyId || signed.publicKeyHex !== publicKeyHex) fail('INVALID_WALLET_RESULT');
  return buildSdnPublishResult({ ...signed, challengeId: challenge.challenge_id, challengeBase64url });
}

export function requestTrustedConfirmation({ binding, document, identity = null, request, offerRemember = false }) {
  const previousFocus = document.activeElement ?? null;
  const root = document.createElement('section');
  root.className = 'wallet-confirmation';
  root.setAttribute?.('role', 'dialog');
  root.setAttribute?.('aria-modal', 'true');
  root.setAttribute?.('aria-labelledby', 'wallet-confirmation-heading');
  root.tabIndex = -1;
  renderTransactionConfirmation(root, { binding, document, identity, request });
  let remember = null;
  if (offerRemember) {
    const label = document.createElement('label');
    label.className = 'wallet-confirmation-remember';
    remember = document.createElement('input');
    remember.type = 'checkbox';
    remember.dataset.walletControl = 'remember-site';
    label.append(remember, ` Don't ask again for this site for ${Math.round(SESSION_MS / 60000)} minutes`);
    root.append(label);
  }
  const actions = document.createElement('div');
  actions.className = 'wallet-confirmation-actions';
  const confirm = document.createElement('button');
  confirm.type = 'button';
  confirm.dataset.walletAction = 'confirm';
  confirm.textContent = describeTransaction(binding, request ?? {}).action;
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.dataset.walletAction = 'cancel';
  cancel.textContent = 'Cancel';
  actions.append(confirm, cancel);
  root.append(actions);
  document.body.append(root);

  let settled = false;
  let resolvePromise;
  let rejectPromise;
  const promise = new Promise((resolve, reject) => {
    resolvePromise = resolve;
    rejectPromise = reject;
  });
  const finish = (accepted, event) => {
    if (settled || event?.isTrusted !== true) return;
    settled = true;
    confirm.disabled = true;
    cancel.disabled = true;
    if (accepted) resolvePromise(Object.freeze({ remember: remember?.checked === true }));
    else rejectPromise(new WalletOperationError('USER_CANCELLED'));
  };
  const onConfirm = (event) => finish(true, event);
  const onCancel = (event) => finish(false, event);
  const onKeydown = (event) => {
    if (event?.isTrusted !== true) return;
    if (event.key === 'Escape') {
      event.preventDefault?.();
      finish(false, event);
      return;
    }
    if (event.key !== 'Tab') return;
    event.preventDefault?.();
    const active = document.activeElement;
    if (event.shiftKey === true) {
      (active === confirm ? cancel : confirm).focus?.();
    } else {
      (active === cancel ? confirm : cancel).focus?.();
    }
  };
  const onFocusIn = (event) => {
    let contained = false;
    try { contained = root.contains?.(event?.target) === true; } catch { contained = false; }
    if (!contained) confirm.focus?.();
  };
  confirm.addEventListener('click', onConfirm);
  cancel.addEventListener('click', onCancel);
  root.addEventListener('keydown', onKeydown);
  document.addEventListener?.('focusin', onFocusIn);
  try { confirm.focus?.(); } catch { /* focus remains within the popup document */ }
  return Object.freeze({
    promise,
    cancel(reason = 'STALE_CONTROLLER') {
      if (settled) return;
      settled = true;
      rejectPromise(new WalletOperationError(reason));
    },
    destroy() {
      confirm.removeEventListener?.('click', onConfirm);
      cancel.removeEventListener?.('click', onCancel);
      root.removeEventListener?.('keydown', onKeydown);
      document.removeEventListener?.('focusin', onFocusIn);
      root.remove();
      try { previousFocus?.focus?.(); } catch { /* prior node may no longer exist */ }
    },
  });
}

export async function executeWalletOperation({
  assertCurrent = () => {},
  binding,
  handle,
  identity,
  transaction,
  wasm,
}) {
  const capabilities = wasm?.sdn ?? wasm;
  const operation = OPERATIONS[transaction.operation];
  if (!operation || !capabilities) fail('OPERATION_NOT_ALLOWED');
  if (operation.publish) return signPublication({ assertCurrent, binding, capabilities, handle, identity, transaction });
  if (operation.bindRequest) {
    let result;
    try {
      result = openSealed(capabilities, handle, transaction.request, binding, operation);
    } catch (error) {
      if (error instanceof WalletOperationError) throw error;
      fail(error?.code === 'OPERATION_NOT_ALLOWED' ? 'OPERATION_NOT_ALLOWED' : 'INVALID_WALLET_RESULT');
    }
    assertCurrent();
    return result;
  }
  if (operation.connect) {
    return operation.buildResult({
      connectionExpiresAt: transaction.expiresAt,
      event: 'connected',
      identity,
      schemaVersion: 1,
    });
  }
  let rawResult;
  try {
    rawResult = await operation.sign(capabilities, handle, transaction.request, binding);
  } catch (error) {
    throw error;
  }
  assertCurrent();
  try {
    return operation.buildResult(rawResult);
  } catch {
    fail('INVALID_WALLET_RESULT');
  }
}

export function disconnectedAccountResult() {
  return buildWalletAccountResult({
    connectionExpiresAt: null,
    event: 'disconnected',
    identity: null,
    schemaVersion: 1,
  });
}
