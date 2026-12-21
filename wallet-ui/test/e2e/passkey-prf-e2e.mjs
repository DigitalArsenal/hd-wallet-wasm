// E2E: WebAuthn PRF passkey setup and restore across Chromium CDP virtual CTAP2,
// WebAuthn Level 3 single-ceremony create-time PRF (Safari 18+/iOS 18+/Chrome 132+),
// real-browser extra extension keys (e.g. credProps), and bounded remember-status
// diagnostics (DigitalArsenal/spacedatanetwork-stack#1767).
//
//   node wallet-ui/test/e2e/passkey-prf-e2e.mjs
import http from 'node:http';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const uiRoot = fileURLToPath(new URL('../../', import.meta.url));
const requireFromUi = createRequire(new URL('../../package.json', import.meta.url));
const { chromium, webkit } = requireFromUi('playwright');

const checks = [];
function ok(label, detail) {
  checks.push(label);
  console.log(`  ok  ${label}${detail ? ` ${JSON.stringify(detail)}` : ''}`);
}
function fail(label, detail) {
  console.error(`passkey-prf E2E FAIL: ${label}${detail ? ` ${JSON.stringify(detail)}` : ''}`);
  process.exit(1);
}
function check(cond, label, detail) {
  if (cond) ok(label, detail);
  else fail(label, detail);
}

// Inline browser shim for the bare 'hd-wallet-wasm' specifier so the E2E exercises
// the real wallet-ui/origin-app/{app,controller,remember-wallet}.mjs + wallet-storage.js
// directly in Chromium headless shell with synchronous HKDF-SHA256 / HMAC-SHA256 sealing.
const wasmShimSource = `
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');

function derivePublicIdentity(usernameUtf8, passwordUtf8) {
  const seed = sha256(new Uint8Array([...enc.encode('sdn-e2e-v2|'), ...usernameUtf8, 0, ...passwordUtf8]));
  const pubFor = (tag) => toHex(sha256(new Uint8Array([...seed, tag])));
  const descriptor = (purpose, curve, path, signatureProfile, tag) => {
    const publicKeyHex = pubFor(tag);
    return {
      bip32Fingerprint: null,
      curve,
      derivation: 'slip10',
      encoding: 'raw',
      identityScheme: 'sdn-bip32-slip10-purpose-v1',
      keyId: 'sha256:' + toHex(sha256(enc.encode(publicKeyHex))),
      path,
      publicKeyHex,
      purpose,
      seedProfile: 'password-scrypt-v2',
      signatureProfile,
    };
  };
  const b58 = (b) => toHex(b).replace(/[^1-9a-f]/g, '1');
  const xpubBody = (b58(seed) + b58(sha256(seed))).slice(0, 107).padEnd(107, '1');
  return Object.freeze({
    accountFingerprint: toHex(seed).slice(0, 8),
    accountIndex: 0,
    accountLabel: null,
    accountPeerId: '16Uiu2H' + b58(sha256(new Uint8Array([...seed, 9]))).slice(0, 40).padEnd(40, '1'),
    accountXpub: 'xpub' + xpubBody,
    identityScheme: 'sdn-bip32-slip10-purpose-v1',
    keys: [
      descriptor('asset-review-approval', 'ed25519', "m/44'/0'/0'/2'/0'", 'ed25519-over-sha256-jcs-v1', 2),
      descriptor('contact-encryption', 'x25519', "m/44'/0'/0'/1'/0'", null, 3),
      descriptor('sdn-authentication', 'ed25519', "m/44'/0'/0'/0'/0'", 'ed25519-over-sha256-jcs-v1', 4),
    ],
    schemaVersion: 1,
    seedProfile: 'password-scrypt-v2',
  });
}

function xorStream(key, nonce, input) {
  const out = new Uint8Array(input.length);
  for (let off = 0; off < input.length; off += 32) {
    const block = hmac(sha256, key, new Uint8Array([...nonce, (off >> 8) & 255, off & 255]));
    const n = Math.min(32, input.length - off);
    for (let i = 0; i < n; i += 1) out[off + i] = input[off + i] ^ block[i];
  }
  return out;
}

const bindingsByWasm = new WeakMap();
export function getWalletOriginCapabilities(wasm) {
  if (bindingsByWasm.has(wasm)) return bindingsByWasm.get(wasm);
  const handles = new Map();
  let nextId = 1;
  const binding = {
    sdn: {
      async derivePasswordIdentity({ accountIndex, passwordUtf8, usernameUtf8 }) {
        if (accountIndex !== 0) throw new Error('INVALID_ACCOUNT');
        const uCopy = usernameUtf8.slice();
        const pCopy = passwordUtf8.slice();
        passwordUtf8.fill(0);
        const id = 'h-' + (nextId++);
        const identity = derivePublicIdentity(uCopy, pCopy);
        handles.set(id, { identity, usernameUtf8: uCopy });
        pCopy.fill(0);
        return { handle: id, identity };
      },
      destroySdnIdentity(handle) {
        handles.delete(handle);
      },
      sealRememberedIdentity(handle, { canonicalAad, hkdfSalt, nonce, passwordUtf8, prfOutput }) {
        if (!handles.has(handle)) throw new Error('INVALID_HANDLE');
        const key = hkdf(sha256, prfOutput, hkdfSalt, enc.encode(canonicalAad), 32);
        const ct = xorStream(key, nonce, passwordUtf8);
        const tag = hmac(sha256, key, new Uint8Array([...enc.encode(canonicalAad), ...nonce, ...ct])).slice(0, 16);
        passwordUtf8.fill(0);
        prfOutput.fill(0);
        const out = new Uint8Array(ct.length + tag.length);
        out.set(ct, 0);
        out.set(tag, ct.length);
        return out;
      },
      importRememberedIdentity({ canonicalAad, canonicalUsernameUtf8, ciphertextAndTag, hkdfSalt, nonce, prfOutput }) {
        const key = hkdf(sha256, prfOutput, hkdfSalt, enc.encode(canonicalAad), 32);
        prfOutput.fill(0);
        const ct = ciphertextAndTag.slice(0, ciphertextAndTag.length - 16);
        const tag = ciphertextAndTag.slice(ciphertextAndTag.length - 16);
        const expected = hmac(sha256, key, new Uint8Array([...enc.encode(canonicalAad), ...nonce, ...ct])).slice(0, 16);
        let diff = 0;
        for (let i = 0; i < 16; i += 1) diff |= tag[i] ^ expected[i];
        if (diff !== 0) throw new Error('AUTH_TAG_MISMATCH');
        const pw = xorStream(key, nonce, ct);
        dec.decode(pw);
        const id = 'h-' + (nextId++);
        const identity = derivePublicIdentity(canonicalUsernameUtf8, pw);
        pw.fill(0);
        handles.set(id, { identity, usernameUtf8: canonicalUsernameUtf8.slice() });
        return { handle: id, identity };
      },
    },
    sha256(bytes) {
      return sha256(bytes);
    },
  };
  bindingsByWasm.set(wasm, binding);
  return binding;
}
`;

const harnessEntrySource = `
import { WalletOriginController } from './origin-app/controller.mjs';
import { createPasswordCredentialPrompt } from './origin-app/app.mjs';

window.__PASSKEY_E2E__ = {
  WalletOriginController,
  createPasswordCredentialPrompt,
};
`;

const built = await esbuild.build({
  stdin: {
    contents: harnessEntrySource,
    resolveDir: uiRoot,
    loader: 'js',
  },
  bundle: true,
  format: 'esm',
  write: false,
  plugins: [
    {
      name: 'hd-wallet-wasm-shim',
      setup(build) {
        build.onResolve({ filter: /^hd-wallet-wasm$/u }, () => ({
          path: 'hd-wallet-wasm-shim',
          namespace: 'e2e-shim',
        }));
        build.onLoad({ filter: /.*/u, namespace: 'e2e-shim' }, () => ({
          contents: wasmShimSource,
          resolveDir: uiRoot,
          loader: 'js',
        }));
      },
    },
  ],
});
const bundleJs = built.outputFiles[0].text;

const html = `<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Passkey PRF E2E</title></head>
  <body>
    <main id="mount"></main>
    <script type="module" src="/harness.js"></script>
  </body>
</html>`;

const server = http.createServer((req, res) => {
  if (req.url === '/harness.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
    res.end(bundleJs);
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end(html);
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const ORIGIN = `http://localhost:${port}`;

const browser = await chromium.launch({ headless: true });

try {
  // ── 1. Real Chromium CDP Virtual CTAP2 Authenticator with hasPrf: true ──
  {
    const context = await browser.newContext();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable', { enableUI: false });
    let created = 0;
    cdp.on('WebAuthn.credentialAdded', () => { created += 1; });
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        hasPrf: true,
        automaticPresenceSimulation: true,
      },
    });
    await page.goto(ORIGIN, { waitUntil: 'load' });
    await page.waitForFunction(() => Boolean(window.__PASSKEY_E2E__));

    // Mount real password prompt, check Remember, sign in via real DOM interaction.
    const setupPromise = page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const mount = document.getElementById('mount');
      mount.replaceChildren();
      const controller = new WalletOriginController({
        credentials: navigator.credentials,
        document,
        registry: {},
        relay: {},
        wasm: {},
        window,
      });
      const shown = createPasswordCredentialPrompt({
        controller,
        document,
        mount,
        offerRememberedUnlock: true,
        seedProfile: 'password-scrypt-v2',
        title: 'Sign in',
      });
      const controls = await shown.promise;
      const identity = await controller.unlockPassword(controls);
      const status = controls.rememberStatus?.textContent ?? '';
      controller.revokeNow('done');
      return { identity, status, slot: Boolean(localStorage.getItem('sdn.wallet.remembered.v2')) };
    });

    await page.locator('input[name="username"]').fill('alice_01');
    const password = page.locator('input[name="password"]');
    const login = page.locator('[data-wallet-action="login"]');
    const length = page.locator('[data-wallet-password-length]');
    check(await login.isDisabled() && (await length.innerText()).includes('0 of 12'), 'Empty password is gated');
    await password.pressSequentially('x'.repeat(11));
    await password.press('Enter');
    check(await login.isDisabled() && (await length.innerText()).includes('11 of 12'), 'Short password stays in the form on Enter');
    await password.press('x');
    check(await login.isEnabled() && (await length.innerText()).includes('Length met'), 'Twelfth character enables Login');
    await password.press('Backspace');
    check(await login.isDisabled(), 'Deleting below the minimum disables Login again');
    await password.fill('🚀'.repeat(11));
    check(await login.isDisabled() && (await length.innerText()).includes('11 of 12'), 'Supplementary characters count once');
    await password.fill('🚀'.repeat(64));
    check(await login.isEnabled(), '256 UTF-8 bytes accepted');
    await password.fill('🚀'.repeat(64) + 'x');
    check(await login.isDisabled() && (await length.innerText()).includes('256 UTF-8 bytes'), '257 UTF-8 bytes rejected');
    await password.fill('x'.repeat(128));
    check(await login.isEnabled(), '128 characters accepted');
    await password.fill('x'.repeat(129));
    check(await login.isDisabled() && (await length.innerText()).includes('Maximum 128'), '129 characters rejected');
    await password.fill(' '.repeat(12));
    check(await login.isDisabled(), 'Whitespace alone is rejected');
    await password.fill('x'.repeat(12));
    await password.evaluate(input => { input.value = 'x'; input.form.requestSubmit(); });
    check(await login.isDisabled() && (await length.innerText()).includes('1 of 12'), 'Submit rechecks changes without an input event');
    await page.locator('input[name="password"]').fill('Correct Horse Battery Staple!');
    await page.locator('[data-wallet-remember="prf-only"]').check();
    await page.locator('[data-wallet-action="login"]').click();
    const setupOut = await setupPromise;
    check(
      setupOut.status === 'Wallet remembered on this device.' && setupOut.slot && created === 1 && pageErrors.length === 0,
      '1a real Chromium CDP CTAP2 PRF authenticator creates passkey and seals wallet',
      { status: setupOut.status, created },
    );

    // Restore from fresh controller via real Unlock remembered wallet button.
    const restorePromise = page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const mount = document.getElementById('mount');
      mount.replaceChildren();
      const controller = new WalletOriginController({
        credentials: navigator.credentials,
        document,
        registry: {},
        relay: {},
        wasm: {},
        window,
      });
      const shown = createPasswordCredentialPrompt({
        controller,
        document,
        mount,
        offerRememberedUnlock: true,
        title: 'Sign in',
      });
      const controls = await shown.promise;
      const identity = controls.remembered ? await controller.unlockRemembered() : null;
      controller.revokeNow('done');
      return { remembered: Boolean(controls.remembered), identity };
    });
    await page.locator('[data-wallet-action="unlock-remembered"]').click();
    const restoreOut = await restorePromise;
    check(
      restoreOut.remembered && restoreOut.identity?.accountXpub === setupOut.identity.accountXpub && pageErrors.length === 0,
      '1b real Chromium CDP CTAP2 PRF restore yields identical identity',
      { matched: restoreOut.identity?.accountXpub === setupOut.identity.accountXpub },
    );
    await context.close();
  }

  // ── 2. Safari 18+/iOS 18+/Chrome 132+ WebAuthn L3 single-ceremony PRF + credProps ──
  {
    const context = await browser.newContext();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    await page.goto(ORIGIN, { waitUntil: 'load' });
    await page.waitForFunction(() => Boolean(window.__PASSKEY_E2E__));

    const result = await page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const rawId = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i).buffer;
      const prfSeed = Uint8Array.from({ length: 32 }, (_, i) => 0x90 + i);
      let createCount = 0;
      let getCount = 0;
      let createEvalLen = 0;
      let createdPlatformBuf = null;
      let allowGet = false;

      const credentials = {
        async create(options) {
          createCount += 1;
          const firstIn = options?.publicKey?.extensions?.prf?.eval?.first;
          createEvalLen = firstIn instanceof Uint8Array ? firstIn.byteLength : -1;
          createdPlatformBuf = prfSeed.slice().buffer;
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({
              credProps: { rk: true },
              prf: {
                enabled: true,
                results: { first: createdPlatformBuf },
              },
            }),
          };
        },
        async get() {
          getCount += 1;
          if (!allowGet) {
            throw new DOMException('Transient user activation consumed after create()', 'NotAllowedError');
          }
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({
              credProps: { rk: true },
              prf: {
                enabled: true,
                results: { first: prfSeed.slice().buffer },
              },
            }),
          };
        },
      };

      const mount = document.getElementById('mount');
      mount.replaceChildren();
      const controller = new WalletOriginController({
        credentials,
        document,
        registry: {},
        relay: {},
        wasm: {},
        window,
      });
      const shown = createPasswordCredentialPrompt({
        controller,
        document,
        mount,
        offerRememberedUnlock: true,
        title: 'Sign in',
      });
      mount.querySelector('input[name="username"]').value = 'safari_user';
      mount.querySelector('input[name="password"]').value = 'Single Ceremony PRF Passphrase!';
      mount.querySelector('[data-wallet-remember="prf-only"]').checked = true;
      mount.querySelector('[data-wallet-action="login"]').click();
      const controls = await shown.promise;
      const id1 = await controller.unlockPassword(controls);
      const status = controls.rememberStatus?.textContent ?? '';
      const wiped = new Uint8Array(createdPlatformBuf).every((b) => b === 0);
      controller.revokeNow('done');

      allowGet = true;
      const controller2 = new WalletOriginController({
        credentials,
        document,
        registry: {},
        relay: {},
        wasm: {},
        window,
      });
      const id2 = await controller2.unlockRemembered();
      controller2.revokeNow('done');
      return {
        createCount,
        getCount,
        createEvalLen,
        wiped,
        status,
        matched: id1.accountXpub === id2.accountXpub,
      };
    });

    check(
      result.createCount === 1
        && result.getCount === 1 // 0 during setup, 1 during restore
        && result.createEvalLen === 32
        && result.wiped
        && result.status === 'Wallet remembered on this device.'
        && result.matched
        && pageErrors.length === 0,
      '2 Safari 18+/Chrome 132+ single-ceremony create-time PRF + credProps seals without second prompt and restores',
      result,
    );
    await context.close();
  }

  // ── 3. Two-step create + get with extra browser extension keys (credProps) ──
  {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(ORIGIN, { waitUntil: 'load' });
    await page.waitForFunction(() => Boolean(window.__PASSKEY_E2E__));

    const result = await page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const rawId = Uint8Array.from({ length: 32 }, (_, i) => 0x20 + i).buffer;
      const prfSeed = Uint8Array.from({ length: 32 }, (_, i) => 0x70 + i);
      let createCount = 0;
      let getCount = 0;
      const credentials = {
        async create() {
          createCount += 1;
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({
              credProps: { rk: true },
              prf: { enabled: true },
            }),
          };
        },
        async get() {
          getCount += 1;
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({
              credProps: { rk: true },
              prf: { results: { first: prfSeed.slice().buffer } },
            }),
          };
        },
      };
      const mount = document.getElementById('mount');
      mount.replaceChildren();
      const controller = new WalletOriginController({
        credentials,
        document,
        registry: {},
        relay: {},
        wasm: {},
        window,
      });
      const shown = createPasswordCredentialPrompt({
        controller,
        document,
        mount,
        offerRememberedUnlock: true,
        title: 'Sign in',
      });
      mount.querySelector('input[name="username"]').value = 'chrome_user';
      mount.querySelector('input[name="password"]').value = 'Two Step CredProps Passphrase!';
      mount.querySelector('[data-wallet-remember="prf-only"]').checked = true;
      mount.querySelector('[data-wallet-action="login"]').click();
      const controls = await shown.promise;
      await controller.unlockPassword(controls);
      const status = controls.rememberStatus?.textContent ?? '';
      controller.revokeNow('done');
      return { createCount, getCount, status, saved: Boolean(localStorage.getItem('sdn.wallet.remembered.v2')) };
    });

    check(
      result.createCount === 1 && result.getCount === 1 && result.saved && result.status === 'Wallet remembered on this device.',
      '3 two-step create+get accepts extra credProps extension key',
      result,
    );

    // 3b. Empty/null create-time prf.results with enabled: true falls back cleanly to get()
    const emptyResults = await page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const runVariant = async (createResults) => {
        localStorage.clear();
        const rawId = Uint8Array.from({ length: 32 }, (_, i) => 0x30 + i).buffer;
        const prfSeed = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
        let createCount = 0;
        let getCount = 0;
        const credentials = {
          async create() {
            createCount += 1;
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({
                credProps: { rk: true },
                prf: { enabled: true, results: createResults },
              }),
            };
          },
          async get() {
            getCount += 1;
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({
                prf: { results: { first: prfSeed.slice().buffer } },
              }),
            };
          },
        };
        const mount = document.getElementById('mount');
        mount.replaceChildren();
        const controller = new WalletOriginController({
          credentials,
          document,
          registry: {},
          relay: {},
          wasm: {},
          window,
        });
        const shown = createPasswordCredentialPrompt({
          controller,
          document,
          mount,
          offerRememberedUnlock: true,
          title: 'Sign in',
        });
        mount.querySelector('input[name="username"]').value = 'empty_results_user';
        mount.querySelector('input[name="password"]').value = 'Empty Results Fallback Passphrase!';
        mount.querySelector('[data-wallet-remember="prf-only"]').checked = true;
        mount.querySelector('[data-wallet-action="login"]').click();
        const controls = await shown.promise;
        await controller.unlockPassword(controls);
        const status = controls.rememberStatus?.textContent ?? '';
        controller.revokeNow('done');
        return { createCount, getCount, status, saved: Boolean(localStorage.getItem('sdn.wallet.remembered.v2')) };
      };
      return {
        emptyObj: await runVariant({}),
        nullObj: await runVariant(null),
      };
    });
    check(
      emptyResults.emptyObj.createCount === 1
        && emptyResults.emptyObj.getCount === 1
        && emptyResults.emptyObj.saved
        && emptyResults.emptyObj.status === 'Wallet remembered on this device.'
        && emptyResults.nullObj.createCount === 1
        && emptyResults.nullObj.getCount === 1
        && emptyResults.nullObj.saved
        && emptyResults.nullObj.status === 'Wallet remembered on this device.',
      '3b create() returning prf: { enabled: true, results: {} | null } falls back cleanly to get()',
      emptyResults,
    );
    await context.close();
  }

  // ── 4. Bounded error diagnostics + hostile accessor fail-closed ──
  {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(ORIGIN, { waitUntil: 'load' });
    await page.waitForFunction(() => Boolean(window.__PASSKEY_E2E__));

    const result = await page.evaluate(async () => {
      const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
      const runCase = async (credentials) => {
        localStorage.clear();
        const mount = document.getElementById('mount');
        mount.replaceChildren();
        const controller = new WalletOriginController({
          credentials,
          document,
          registry: {},
          relay: {},
          wasm: {},
          window,
        });
        const shown = createPasswordCredentialPrompt({
          controller,
          document,
          mount,
          offerRememberedUnlock: true,
          title: 'Sign in',
        });
        mount.querySelector('input[name="username"]').value = 'diag_user';
        mount.querySelector('input[name="password"]').value = 'Diagnostics Passphrase Check!';
        mount.querySelector('[data-wallet-remember="prf-only"]').checked = true;
        mount.querySelector('[data-wallet-action="login"]').click();
        const controls = await shown.promise;
        const identity = await controller.unlockPassword(controls);
        const status = controls.rememberStatus?.textContent ?? '';
        const saved = Boolean(localStorage.getItem('sdn.wallet.remembered.v2'));
        controller.revokeNow('done');
        return { signedIn: Boolean(identity?.accountXpub), status, saved };
      };

      const rawId = Uint8Array.from({ length: 32 }, (_, i) => i + 1).buffer;
      const prfDisabled = await runCase({
        async create() {
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({ credProps: { rk: true }, prf: { enabled: false } }),
          };
        },
        async get() { throw new Error('must not call get'); },
      });

      const notAllowed = await runCase({
        async create() {
          throw new DOMException('Secret should never leak: hunter2', 'NotAllowedError');
        },
        async get() { throw new Error('must not call get'); },
      });

      let getterReads = 0;
      const hostileResults = {};
      Object.defineProperty(hostileResults, 'first', {
        enumerable: true,
        get() {
          getterReads += 1;
          return new ArrayBuffer(32);
        },
      });
      const hostileAccessor = await runCase({
        async create() {
          return {
            type: 'public-key',
            rawId: rawId.slice(0),
            getClientExtensionResults: () => ({ prf: { enabled: true, results: hostileResults } }),
          };
        },
        async get() { throw new Error('must not call get'); },
      });

      return { prfDisabled, notAllowed, hostileAccessor, getterReads };
    });

    check(
      result.prfDisabled.signedIn
        && !result.prfDisabled.saved
        && result.prfDisabled.status === 'Wallet was not remembered: this passkey authenticator does not support WebAuthn PRF.',
      '4a PRF-unsupported authenticator keeps sign-in and surfaces specific bounded status',
      result.prfDisabled,
    );
    check(
      result.notAllowed.signedIn
        && !result.notAllowed.saved
        && !result.notAllowed.status.includes('hunter2')
        && result.notAllowed.status === 'Wallet was not remembered: passkey confirmation was cancelled or timed out.',
      '4b NotAllowedError surfaces bounded status without reflecting raw exception message',
      result.notAllowed,
    );
    check(
      result.hostileAccessor.signedIn
        && !result.hostileAccessor.saved
        && result.getterReads === 0
        && result.hostileAccessor.status === 'Wallet was not remembered: this passkey authenticator does not support WebAuthn PRF.',
      '4c hostile getter on create-time prf.results.first is rejected with 0 getter reads',
      { getterReads: result.getterReads, status: result.hostileAccessor.status },
    );
    await context.close();
  }

  // ── 5. Real Playwright WebKit (Safari engine) WebAuthn PRF setup, restore, fallback & diagnostics ──
  {
    const wkBrowser = await webkit.launch({ headless: true });
    try {
      const context = await wkBrowser.newContext();
      const page = await context.newPage();
      const pageErrors = [];
      page.on('pageerror', (e) => pageErrors.push(e.message));
      await page.goto(ORIGIN, { waitUntil: 'load' });
      await page.waitForFunction(() => Boolean(window.__PASSKEY_E2E__));

      const wkSetupPromise = page.evaluate(async () => {
        const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
        const rawId = Uint8Array.from({ length: 32 }, (_, i) => 0x51 + i).buffer;
        const prfSeed = Uint8Array.from({ length: 32 }, (_, i) => 0xa1 + i);
        let createCount = 0;
        let getCount = 0;
        let createdPlatformBuf = null;
        let allowGet = false;

        const credentials = {
          async create(options) {
            createCount += 1;
            const firstIn = options?.publicKey?.extensions?.prf?.eval?.first;
            if (!(firstIn instanceof Uint8Array) || firstIn.byteLength !== 32) {
              throw new Error('Expected 32-byte Uint8Array prf.eval.first');
            }
            createdPlatformBuf = prfSeed.slice().buffer;
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({
                credProps: { rk: true },
                prf: { enabled: true, results: { first: createdPlatformBuf } },
              }),
            };
          },
          async get() {
            getCount += 1;
            if (!allowGet) {
              throw new DOMException('Transient user activation consumed after create()', 'NotAllowedError');
            }
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({
                credProps: { rk: true },
                prf: { results: { first: prfSeed.slice().buffer } },
              }),
            };
          },
        };

        const mount = document.getElementById('mount');
        mount.replaceChildren();
        const controller = new WalletOriginController({
          credentials,
          document,
          registry: {},
          relay: {},
          wasm: {},
          window,
        });
        const shown = createPasswordCredentialPrompt({
          controller,
          document,
          mount,
          offerRememberedUnlock: true,
          seedProfile: 'password-scrypt-v2',
          title: 'Sign in',
        });
        const controls = await shown.promise;
        const id1 = await controller.unlockPassword(controls);
        const status = controls.rememberStatus?.textContent ?? '';
        const wiped = new Uint8Array(createdPlatformBuf).every((b) => b === 0);
        controller.revokeNow('done');

        allowGet = true;
        const controller2 = new WalletOriginController({
          credentials,
          document,
          registry: {},
          relay: {},
          wasm: {},
          window,
        });
        const id2 = await controller2.unlockRemembered();
        controller2.revokeNow('done');
        return {
          ua: navigator.userAgent,
          createCount,
          getCount,
          wiped,
          status,
          matched: id1.accountXpub === id2.accountXpub,
          saved: Boolean(localStorage.getItem('sdn.wallet.remembered.v2')),
        };
      });

      await page.locator('input[name="username"]').fill('webkit_user');
      await page.locator('input[name="password"]').fill('WebKit Safari PRF Passphrase!');
      await page.locator('[data-wallet-remember="prf-only"]').check();
      await page.locator('[data-wallet-action="login"]').click();
      const wkSingle = await wkSetupPromise;
      check(
        wkSingle.ua.includes('AppleWebKit')
          && wkSingle.createCount === 1
          && wkSingle.getCount === 1
          && wkSingle.wiped
          && wkSingle.saved
          && wkSingle.matched
          && wkSingle.status === 'Wallet remembered on this device.'
          && pageErrors.length === 0,
        '5a real WebKit (Safari engine) single-ceremony create-time PRF + credProps seals and restores via trusted DOM submit',
        { createCount: wkSingle.createCount, getCount: wkSingle.getCount, matched: wkSingle.matched, wiped: wkSingle.wiped },
      );

      // 5b: WebKit empty prf.results fallback + bounded NotAllowedError + hostile getter rejection
      const wkEdge = await page.evaluate(async () => {
        const { WalletOriginController, createPasswordCredentialPrompt } = window.__PASSKEY_E2E__;
        const run = async (credentials) => {
          localStorage.clear();
          const mount = document.getElementById('mount');
          mount.replaceChildren();
          const controller = new WalletOriginController({
            credentials,
            document,
            registry: {},
            relay: {},
            wasm: {},
            window,
          });
          const shown = createPasswordCredentialPrompt({
            controller,
            document,
            mount,
            offerRememberedUnlock: true,
            title: 'Sign in',
          });
          mount.querySelector('input[name="username"]').value = 'wk_edge';
          mount.querySelector('input[name="password"]').value = 'WebKit Edge Case Passphrase!';
          mount.querySelector('[data-wallet-remember="prf-only"]').checked = true;
          mount.querySelector('[data-wallet-action="login"]').click();
          const controls = await shown.promise;
          const id = await controller.unlockPassword(controls);
          const status = controls.rememberStatus?.textContent ?? '';
          const saved = Boolean(localStorage.getItem('sdn.wallet.remembered.v2'));
          controller.revokeNow('done');
          return { signedIn: Boolean(id?.accountXpub), status, saved };
        };

        const rawId = Uint8Array.from({ length: 32 }, (_, i) => 0x60 + i).buffer;
        const prfSeed = Uint8Array.from({ length: 32 }, (_, i) => 0xb0 + i);
        let fallbackGetCalls = 0;
        const emptyFallback = await run({
          async create() {
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({ credProps: { rk: true }, prf: { enabled: true, results: {} } }),
            };
          },
          async get() {
            fallbackGetCalls += 1;
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({ prf: { results: { first: prfSeed.slice().buffer } } }),
            };
          },
        });

        const notAllowed = await run({
          async create() {
            throw new DOMException('Secret should never leak: webkit-secret', 'NotAllowedError');
          },
          async get() { throw new Error('must not call get'); },
        });

        let getterReads = 0;
        const hostileResults = {};
        Object.defineProperty(hostileResults, 'first', {
          enumerable: true,
          get() {
            getterReads += 1;
            return new ArrayBuffer(32);
          },
        });
        const hostile = await run({
          async create() {
            return {
              type: 'public-key',
              rawId: rawId.slice(0),
              getClientExtensionResults: () => ({ prf: { enabled: true, results: hostileResults } }),
            };
          },
          async get() { throw new Error('must not call get'); },
        });

        return { emptyFallback, fallbackGetCalls, notAllowed, hostile, getterReads };
      });

      check(
        wkEdge.emptyFallback.signedIn
          && wkEdge.emptyFallback.saved
          && wkEdge.fallbackGetCalls === 1
          && wkEdge.emptyFallback.status === 'Wallet remembered on this device.'
          && wkEdge.notAllowed.signedIn
          && !wkEdge.notAllowed.saved
          && !wkEdge.notAllowed.status.includes('webkit-secret')
          && wkEdge.notAllowed.status === 'Wallet was not remembered: passkey confirmation was cancelled or timed out.'
          && wkEdge.hostile.signedIn
          && !wkEdge.hostile.saved
          && wkEdge.getterReads === 0
          && wkEdge.hostile.status === 'Wallet was not remembered: this passkey authenticator does not support WebAuthn PRF.'
          && pageErrors.length === 0,
        '5b real WebKit empty-results fallback, bounded NotAllowedError, and 0-read hostile getter rejection',
        { fallbackGetCalls: wkEdge.fallbackGetCalls, getterReads: wkEdge.getterReads },
      );

      await context.close();
    } finally {
      await wkBrowser.close();
    }
  }

  console.log(`PASS passkey-prf-e2e (${checks.length} checks)`);
} finally {
  await browser.close();
  server.close();
}
