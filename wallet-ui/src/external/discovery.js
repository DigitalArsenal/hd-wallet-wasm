/*
 * WALLET DISCOVERY — EIP-6963 (EVM) + Wallet Standard (Solana), and nothing
 * else.
 *
 * HOME: hd-wallet-ui src/external (owner 2026-08-20). Ported byte-verbatim
 * from spaceaware-ui src/dashboard/src/lib/wallet-external/discovery.js
 * (task sdn-wallet-external-provider-lane) — header relabel only.
 *
 * WHY EVENTS AND NEVER `window.ethereum` ALONE: multiple extensions clobber
 * one global — the last injector wins and every other wallet disappears.
 * EIP-6963 makes each wallet ANNOUNCE itself with a CustomEvent instead, so
 * discovery is a listener plus a request dispatch. `window.ethereum` survives
 * only as the LAST-RESORT legacy admission for in-app browsers that predate
 * 6963, and only after the announce window closes with no announces.
 *
 * INJECTION IS ASYNCHRONOUS: in-app wallet browsers (and MV3 extensions)
 * inject after our code runs. So the request dispatch is REPEATED on a short
 * bounded schedule, and `ethereum#initialized` triggers one more. Detection
 * is always by what the environment injects — NEVER by UA string.
 *
 * CSP DELTA: ZERO. Everything here is same-document CustomEvents and method
 * calls on objects a wallet already injected. Nothing in this file runs at
 * import time, and every environment handle is an injectable port so the
 * whole state machine is testable in node.
 */

import { normalizeWalletInfo, sanitizeIcon } from './accounts.js';

export const EVM_ANNOUNCE = 'eip6963:announceProvider';
export const EVM_REQUEST = 'eip6963:requestProvider';
export const ETHEREUM_INITIALIZED = 'ethereum#initialized';
export const SOLANA_REGISTER = 'wallet-standard:register-wallet';
export const SOLANA_APP_READY = 'wallet-standard:app-ready';

/**
 * Re-request offsets (ms from start). In-app browsers observed to inject
 * anywhere from immediately to ~1.5 s after document scripts run; past ~2 s a
 * wallet that has not announced is not coming, and the legacy fallback (or
 * the built-in wallet, per the owner's ordering) takes over.
 */
export const ANNOUNCE_SCHEDULE_MS = Object.freeze([250, 750, 2000]);

/** Wrap a legacy injected Solana provider (such as window.phantom.solana or
 *  window.solana) into the Wallet Standard shape so connectSolana and
 *  signSolanaMessage work uniformly when Wallet Standard events did not fire. */
function adaptInjectedSolanaProvider(provider) {
  if (!provider || typeof provider.connect !== 'function') return null;
  const name = provider.isPhantom
    ? 'Phantom'
    : provider.isSolflare
      ? 'Solflare'
      : provider.isBackpack
        ? 'Backpack'
        : 'Solana wallet';
  const chains = ['solana:mainnet'];
  const features = {
    'standard:connect': {
      connect: async () => {
        const result = await provider.connect();
        const pk = result?.publicKey ?? provider.publicKey;
        const address = typeof pk?.toBase58 === 'function' ? pk.toBase58() : String(pk ?? '').trim();
        const publicKey = typeof pk?.toBytes === 'function' ? pk.toBytes() : undefined;
        if (!address) return { accounts: [] };
        return {
          accounts: [
            {
              address,
              ...(publicKey ? { publicKey } : {}),
              chains,
              features: Object.keys(features),
            },
          ],
        };
      },
    },
  };
  if (typeof provider.disconnect === 'function') {
    features['standard:disconnect'] = {
      disconnect: () => provider.disconnect(),
    };
  }
  if (typeof provider.signMessage === 'function') {
    features['solana:signMessage'] = {
      signMessage: async ({ message }) => {
        const res = await provider.signMessage(message, 'utf8');
        const signature = res instanceof Uint8Array ? res : res?.signature;
        return [{ signature }];
      },
    };
  }
  if (typeof provider.signAndSendTransaction === 'function') {
    features['solana:signAndSendTransaction'] = {
      signAndSendTransaction: async ({ transaction }) => {
        const res = await provider.signAndSendTransaction(transaction);
        const signature = res instanceof Uint8Array || typeof res === 'string' ? res : res?.signature;
        return [{ signature }];
      },
    };
  }
  return Object.freeze({ name, icon: null, chains, features });
}

/** A Wallet Standard wallet is admissible on the Solana lane when it can
 *  connect and claims at least one solana: chain. */
export function isSolanaStandardWallet(wallet) {
  const name = String(wallet?.name ?? '').trim();
  const features = wallet?.features;
  const chains = Array.isArray(wallet?.chains) ? wallet.chains : [];
  return (
    name.length > 0 &&
    !!features &&
    typeof features['standard:connect']?.connect === 'function' &&
    chains.some((c) => typeof c === 'string' && c.startsWith('solana:'))
  );
}

/**
 * Create the discovery state machine.
 *
 * @param {{
 *   events?: EventTarget,          // where wallets announce (window)
 *   globals?: object,              // where legacy `ethereum` lives (window)
 *   schedule?: (fn: () => void, ms: number) => any,
 *   unschedule?: (handle: any) => void,
 * }} [ports] — every default is the real browser; tests inject their own.
 */
export function createDiscovery({
  events = globalThis.window,
  globals = globalThis.window,
  schedule = (fn, ms) => setTimeout(fn, ms),
  unschedule = (handle) => clearTimeout(handle),
} = {}) {
  /**
   * uuid → {info, provider}. EIP-6963's uuid is the per-session provider
   * identity: one wallet reuses it across every re-announce (so repeats
   * collapse), while two DISTINCT providers — even white-labels sharing an
   * rdns — each keep their own entry. rdns is self-attested and collides;
   * keying on it would let a later announce silently clobber a real wallet.
   */
  const evm = new Map();
  /** wallet object → admission record; the object IS the standard's identity. */
  const solana = new Map();
  const subscribers = new Set();
  const timers = new Set();
  let legacy = null;
  let started = false;
  let settled = false;

  const snapshot = () => Object.freeze({
    evm: [...evm.values()],
    solana: [...solana.values()],
    legacy,
    settled,
  });

  const emit = () => {
    const view = snapshot();
    for (const fn of subscribers) {
      try {
        fn(view);
      } catch {
        /* a broken subscriber must not break discovery */
      }
    }
  };

  const onAnnounce = (event) => {
    const info = normalizeWalletInfo(event?.detail?.info);
    const provider = event?.detail?.provider;
    if (!info || !provider || typeof provider.request !== 'function') return;
    const prev = evm.get(info.uuid);
    if (
      legacy === null &&
      prev !== undefined &&
      prev.provider === provider &&
      prev.info.name === info.name &&
      prev.info.rdns === info.rdns &&
      prev.info.icon === info.icon
    ) {
      return;
    }
    // A 6963 wallet arriving retires the legacy admission: same injector,
    // better identity.
    legacy = null;
    evm.set(info.uuid, Object.freeze({ info, provider }));
    emit();
  };

  const admitSolana = (wallet) => {
    if (!isSolanaStandardWallet(wallet) || solana.has(wallet)) return;
    const name = String(wallet.name).trim();
    const icon = sanitizeIcon(wallet.icon);
    // Some extensions hand out a fresh wrapper object on repeated app-ready
    // dispatches; refresh the backing wallet in place without duplicating or
    // firing redundant subscriber renders when identity is unchanged.
    for (const [, existing] of solana.entries()) {
      if (existing.name === name && existing.icon === icon) {
        const entries = [...solana.entries()].map(([k, v]) =>
          v === existing ? [wallet, Object.freeze({ name, icon, wallet })] : [k, v],
        );
        solana.clear();
        for (const [k, v] of entries) solana.set(k, v);
        return;
      }
    }
    solana.set(wallet, Object.freeze({ name, icon, wallet }));
    emit();
  };

  // The Wallet Standard handshake runs BOTH directions: wallets that loaded
  // first respond to our app-ready dispatch; wallets that load later dispatch
  // register-wallet with a callback expecting our API.
  const registerApi = Object.freeze({
    register: (...wallets) => {
      for (const w of wallets) admitSolana(w);
      return () => {};
    },
  });

  const onSolanaRegister = (event) => {
    const callback = event?.detail;
    if (typeof callback !== 'function') return;
    try {
      callback(registerApi);
    } catch {
      /* a wallet's callback is foreign code; its failure is its own */
    }
  };

  const drainNavigatorWallets = () => {
    const queue = globals?.navigator?.wallets;
    if (!Array.isArray(queue) || queue.length === 0) return;
    for (const item of queue) {
      const fn = typeof item === 'function'
        ? item
        : (item && typeof item.callback === 'function' ? item.callback : null);
      if (fn) {
        try {
          fn(registerApi);
        } catch {
          /* a wallet's callback is foreign code; its failure is its own */
        }
      } else if (item && typeof item === 'object') {
        admitSolana(item);
      }
    }
  };

  const request = () => {
    drainNavigatorWallets();
    try {
      events.dispatchEvent(new CustomEvent(EVM_REQUEST));
      events.dispatchEvent(new CustomEvent(SOLANA_APP_READY, { detail: registerApi }));
    } catch {
      /* a sandboxed document may refuse synthetic dispatch; listeners stand */
    }
  };

  const settle = () => {
    if (settled) return;
    settled = true;
    drainNavigatorWallets();
    // Legacy Solana fallback: if a wallet like Phantom injected
    // window.phantom.solana or window.solana without answering app-ready,
    // wrap it into the Wallet Standard shape so it remains usable.
    if (solana.size === 0) {
      const injectedSolana = globals?.phantom?.solana ?? globals?.solana;
      const adapted = adaptInjectedSolanaProvider(injectedSolana);
      if (adapted) admitSolana(adapted);
    }
    // Legacy last resort: nothing announced over the whole window, but a
    // pre-6963 injector left `ethereum` (or `phantom.ethereum`) behind.
    // Feature-detected, never UA-sniffed, and identified honestly.
    const injected = globals?.ethereum ?? globals?.phantom?.ethereum;
    if (evm.size === 0 && injected && typeof injected.request === 'function') {
      const fallbackName = !globals?.ethereum && injected.isPhantom
        ? 'Phantom'
        : 'Injected wallet (legacy)';
      legacy = Object.freeze({
        info: Object.freeze({ uuid: '', name: fallbackName, rdns: '', icon: null }),
        provider: injected,
      });
    }
    emit();
  };

  const onEthereumInitialized = () => request();

  return {
    /** Begin listening and dispatch the announce requests. Idempotent. */
    start() {
      if (started) return;
      started = true;
      events.addEventListener(EVM_ANNOUNCE, onAnnounce);
      events.addEventListener(SOLANA_REGISTER, onSolanaRegister);
      events.addEventListener(ETHEREUM_INITIALIZED, onEthereumInitialized);
      request();
      for (const ms of ANNOUNCE_SCHEDULE_MS) {
        const handle = schedule(() => {
          timers.delete(handle);
          request();
          if (ms === ANNOUNCE_SCHEDULE_MS[ANNOUNCE_SCHEDULE_MS.length - 1]) settle();
        }, ms);
        timers.add(handle);
      }
    },
    /** Stop listening and cancel the schedule. The registry is retained. */
    stop() {
      if (!started) return;
      started = false;
      events.removeEventListener(EVM_ANNOUNCE, onAnnounce);
      events.removeEventListener(SOLANA_REGISTER, onSolanaRegister);
      events.removeEventListener(ETHEREUM_INITIALIZED, onEthereumInitialized);
      for (const handle of timers) unschedule(handle);
      timers.clear();
    },
    /** @param {(view: object) => void} fn — called on every registry change. */
    subscribe(fn) {
      subscribers.add(fn);
      fn(snapshot());
      return () => subscribers.delete(fn);
    },
    snapshot,
  };
}
