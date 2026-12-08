/*
 * CONNECT WALLET PANEL — the external-wallet component every app mounts
 * (owner 2026-08-20: the external wallet code lives in hd-wallet-ui and is
 * used "only as a component in all apps"; owner 2026-08-19: external wallet
 * is the FIRST sign-in path, the HD wallet is the backup).
 *
 * DESIGN SOURCE (IRIS): the rendered form and copy of spaceaware-ui's
 * ConnectWalletPanel.svelte (hand-authored 2026-08-19, styled on the
 * Student-UI theme via the dashboard's PROVENANCE.json chain). This file is
 * that panel as a framework-free DOM component; the Svelte panel becomes a
 * thin mount wrapper over it. Default styling (styles/external-panel.css)
 * carries the dashboard palette through CSS custom properties — hosts skin
 * with the --hdw-ext-* variables, never by forking markup.
 *
 * KEY-ROLE GRAMMAR (IRIS 2026-08-19): an external wallet is VALUE the user
 * attaches, never AUTHORITY. Attachment chrome only — the copy says
 * "connected", never "unlocked"; no presence dot, no bond rollup.
 *
 * CUSTODY: the wallet holds the key. This panel sees addresses and
 * normalized provider info only, persists nothing, loads zero external
 * bytes (icons are data: URIs or nothing — enforced in accounts.js), and
 * imports NOTHING from the HD custody core.
 *
 * All rendering is textContent/appendChild — wallet-supplied strings are
 * hostile by assumption and never reach innerHTML.
 */

import { createDiscovery } from './discovery.js';
import {
  connectEvm,
  connectSolana,
  normalizeProviderError,
  sendEvmTransaction,
  signAndSendSolanaTransaction,
} from './provider.js';
import { chainLabel } from './chains.js';
import { truncateMiddle } from './format.js';

/** Plain product copy (IRIS: the built-in wallet is the backup METHOD,
 *  not a position on the page). */
const COPY = Object.freeze({
  scanning: 'SCANNING FOR WALLETS…',
  noWalletTitle: 'NO WALLET DETECTED',
  noWalletBody:
    "Open this page inside a wallet's browser, or install a wallet extension — or sign in with the built-in wallet.",
  connecting: 'CONNECTING…',
  connected: 'CONNECTED',
  disconnect: 'DISCONNECT',
  copied: 'COPIED',
  emptyAccount: 'The wallet connected but shared no account.',
  rejected: 'Request declined in the wallet.',
  pending: 'Check your wallet — a request is already open there.',
  disconnected: 'The wallet is not connected to a network.',
});

function describeWalletError(err) {
  const { kind, message } = normalizeProviderError(err);
  if (kind === 'rejected') return COPY.rejected;
  if (kind === 'pending') return COPY.pending;
  if (kind === 'disconnected') return COPY.disconnected;
  return message;
}

/**
 * Mount the connect-wallet panel into `mount` and start discovery.
 *
 * @param {{
 *   mount: Element,                       // REQUIRED — the panel renders here
 *   onConnected?: (account: {lane, address, addressKey, chainId,
 *                            walletName, icon, transport}) => void,
 *                                         // transport = { ethSendTransaction,
 *                                         // solanaSignAndSendTransaction }
 *                                         // closures bound to the connected
 *                                         // wallet — the wallet signs and
 *                                         // broadcasts, this panel still
 *                                         // never touches a key
 *   onDisconnected?: () => void,          // fired when the in-panel
 *                                         // DISCONNECT clears the connected
 *                                         // view — the host ends whatever
 *                                         // session it built from onConnected
 *   onTrustEvent?: (event: {type: string, at: number}) => void,
 *                                         // trust lifecycle + drain alerts
 *                                         // (SDN dashboard, /beta) — fired
 *                                         // by the host through the returned
 *                                         // controller's notifyTrustEvent
 *   connectedView?: boolean,              // render the connected account
 *                                         // in-panel (copyable address +
 *                                         // disconnect). Default false: the
 *                                         // host owns the session surface
 *                                         // and this panel only hands up.
 *   document?: Document,
 *   events?: EventTarget, globals?: object,
 *   schedule?: Function, unschedule?: Function,  // discovery test ports
 * }} options
 * @returns {{ destroy: () => void }}
 */
export function createExternalWalletPanel({
  mount,
  onConnected = null,
  onDisconnected = null,
  onTrustEvent = null,
  connectedView = false,
  document: doc = globalThis.document,
  events,
  globals,
  schedule,
  unschedule,
} = {}) {
  if (!mount || typeof mount.appendChild !== 'function') {
    throw new Error('createExternalWalletPanel needs a mount element.');
  }

  const el = (tag, className, text) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  let discovered = { evm: [], solana: [], legacy: null, settled: false };
  let connecting = '';
  let notice = '';
  let connected = null; // the connectedView-only state; hosts hand up instead

  const root = el('div', 'hdw-ext-panel');
  mount.appendChild(root);

  const discovery = createDiscovery({
    ...(events ? { events } : {}),
    ...(globals ? { globals } : {}),
    ...(schedule ? { schedule } : {}),
    ...(unschedule ? { unschedule } : {}),
  });

  function createWalletRow(rec) {
    const row = el('button', 'hdw-ext-wallet');
    row.type = 'button';
    row.disabled = connecting !== '';
    if (rec.icon) {
      const img = el('img', 'hdw-ext-wicon');
      img.src = rec.icon; // data: URI or nothing — accounts.js sanitized
      img.alt = '';
      row.appendChild(img);
    } else {
      row.appendChild(el('span', 'hdw-ext-wicon hdw-ext-wicon-fallback', '◆'));
    }
    row.appendChild(el('span', 'hdw-ext-wname', rec.name));
    const kindEl = el('span', 'hdw-ext-wkind', connecting === rec.pickKey ? COPY.connecting : rec.kind);
    row.appendChild(kindEl);
    row.addEventListener('click', () => rec.onPick());
    rec.row = row;
    rec.kindEl = kindEl;
    return row;
  }

  /*
   * A provider that never answers must not leave the row saying CONNECTING…
   * forever — Coinbase's extension does exactly that when its popup is
   * suppressed. The row recovers with a plain message; a wallet that answers
   * later is simply re-picked by the user.
   */
  const CONNECT_TIMEOUT_MS = 45_000;

  async function pick(key, connect) {
    connecting = key;
    notice = '';
    render();
    try {
      const account = await Promise.race([
        connect(),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error('The wallet did not answer. Open the wallet extension and try again.')),
            CONNECT_TIMEOUT_MS,
          ),
        ),
      ]);
      if (!account) {
        notice = COPY.emptyAccount;
        return;
      }
      if (connectedView) connected = account;
      onConnected?.(account);
    } catch (err) {
      notice = describeWalletError(err);
    } finally {
      connecting = '';
      render();
    }
  }

  const pickEvm = (entry, key) =>
    pick(key, async () => {
      const { accounts, chainId } = await connectEvm(entry.provider, entry.info);
      if (!accounts.length) return null;
      const account = accounts[0];
      return {
        lane: 'evm',
        address: account.address,
        addressKey: account.addressKey,
        chainId,
        walletName: entry.info.name,
        icon: entry.info.icon,
        transport: {
          ethSendTransaction: (args) =>
            sendEvmTransaction(entry.provider, { from: account.address, ...args }),
        },
      };
    });

  const pickSolana = (entry, key) =>
    pick(key, async () => {
      const { accounts, walletAccounts } = await connectSolana(entry.wallet);
      if (!accounts.length) return null;
      const account = accounts[0];
      const walletAccount = walletAccounts[0];
      return {
        lane: 'solana',
        address: account.address,
        addressKey: account.addressKey,
        chainId: null,
        walletName: entry.name,
        icon: entry.icon,
        transport: {
          solanaSignAndSendTransaction: (transaction) =>
            signAndSendSolanaTransaction(entry.wallet, walletAccount, transaction),
        },
      };
    });

  /**
   * Trust event fan-out (component event surface, owner 2026-08-21): hosts
   * receive trust lifecycle events (trust-published, trust-revoked, drain)
   * through onTrustEvent or by subscribing via the controller's
   * subscribeTrustEvents. A listener that throws must not break the panel.
   *
   * @returns {{type: string, at: number, ...}} the stamped event
   */
  const trustListeners = new Set();
  function dispatchTrustEvent(event) {
    const stamped = { at: Date.now(), ...event };
    if (typeof onTrustEvent === 'function') {
      try {
        onTrustEvent(stamped);
      } catch {
        /* host callback errors are the host's, not the panel's */
      }
    }
    for (const fn of trustListeners) {
      try {
        fn(stamped);
      } catch {
        /* same rule per listener */
      }
    }
    return stamped;
  }

  function renderConnected() {
    const card = el('div', 'hdw-ext-connected');
    const head = el('div', 'hdw-ext-chead');
    if (connected.icon) {
      const img = el('img', 'hdw-ext-wicon');
      img.src = connected.icon;
      img.alt = '';
      head.appendChild(img);
    } else {
      head.appendChild(el('span', 'hdw-ext-wicon hdw-ext-wicon-fallback', '◆'));
    }
    head.appendChild(el('span', 'hdw-ext-cname', connected.walletName || COPY.connected));
    const badge = connected.lane === 'evm' ? chainLabel(connected.chainId) || 'EVM' : 'SOLANA';
    head.appendChild(el('span', 'hdw-ext-badge', badge));
    card.appendChild(head);

    // The address IS the account's public identity — copy on click.
    const addr = el('button', 'hdw-ext-caddr');
    addr.type = 'button';
    addr.title = connected.address;
    addr.textContent = truncateMiddle(connected.address);
    addr.addEventListener('click', async () => {
      try {
        await doc.defaultView?.navigator?.clipboard?.writeText(connected.address);
        addr.textContent = COPY.copied;
        setTimeout(() => {
          addr.textContent = truncateMiddle(connected.address);
        }, 900);
      } catch {
        /* clipboard refusal is the browser's answer; the title still shows it */
      }
    });
    card.appendChild(addr);

    const off = el('button', 'hdw-ext-disconnect', COPY.disconnect);
    off.type = 'button';
    off.addEventListener('click', () => {
      connected = null;
      notice = '';
      render();
      onDisconnected?.();
    });
    card.appendChild(off);
    return card;
  }

  // Reconcile the panel in place instead of wiping root.textContent on every
  // discovery emit; otherwise repeated EIP-6963 / Wallet Standard re-announces
  // and settle ticks tear down and visibly flash already-rendered wallet rows.
  let renderedMode = '';
  let renderedConnectedKey = '';
  let listEl = null;
  let noticeEl = null;
  const rowMap = new Map();

  function syncNotice() {
    if (notice) {
      if (!noticeEl) {
        noticeEl = el('div', 'hdw-ext-notice', notice);
        root.appendChild(noticeEl);
      } else {
        if (noticeEl.textContent !== notice) noticeEl.textContent = notice;
        if (root.lastChild !== noticeEl) root.appendChild(noticeEl);
      }
    } else if (noticeEl) {
      noticeEl.remove();
      noticeEl = null;
    }
  }

  function resetBody(mode) {
    root.textContent = '';
    listEl = null;
    noticeEl = null;
    rowMap.clear();
    renderedConnectedKey = '';
    renderedMode = mode;
  }

  function render() {
    if (connectedView && connected) {
      const connKey = `${connected.lane}|${connected.address}|${connected.chainId ?? ''}|${connected.walletName ?? ''}`;
      if (renderedMode !== 'connected' || renderedConnectedKey !== connKey) {
        resetBody('connected');
        renderedConnectedKey = connKey;
        root.appendChild(renderConnected());
      }
      syncNotice();
      return;
    }

    const hasAny =
      discovered.evm.length > 0 || discovered.solana.length > 0 || discovered.legacy !== null;

    if (!discovered.settled && !hasAny) {
      if (renderedMode !== 'scanning') {
        resetBody('scanning');
        root.appendChild(el('div', 'hdw-ext-scan', COPY.scanning));
      }
      syncNotice();
      return;
    }

    if (!hasAny) {
      if (renderedMode !== 'nowallet') {
        resetBody('nowallet');
        // HONEST no-wallet state: no dead buttons.
        const box = el('div', 'hdw-ext-nowallet');
        box.appendChild(el('span', 'hdw-ext-nwtitle', COPY.noWalletTitle));
        box.appendChild(el('span', 'hdw-ext-nwbody', COPY.noWalletBody));
        root.appendChild(box);
      }
      syncNotice();
      return;
    }

    if (renderedMode !== 'list' || !listEl) {
      resetBody('list');
      listEl = el('div', 'hdw-ext-list');
      listEl.setAttribute('role', 'list');
      root.appendChild(listEl);
    }

    const items = [];
    for (const entry of discovered.evm) {
      items.push({
        key: `evm:${entry.info.uuid}`,
        pickKey: entry.info.uuid,
        icon: entry.info.icon,
        name: entry.info.name,
        kind: 'EVM',
        onPick: () => pickEvm(entry, entry.info.uuid),
      });
    }
    for (const entry of discovered.solana) {
      items.push({
        key: `sol:${entry.name}|${entry.icon ?? ''}`,
        pickKey: entry.name,
        icon: entry.icon,
        name: entry.name,
        kind: 'SOLANA',
        onPick: () => pickSolana(entry, entry.name),
      });
    }
    if (discovered.legacy) {
      items.push({
        key: 'legacy',
        pickKey: 'legacy',
        icon: null,
        name: discovered.legacy.info.name,
        kind: 'EVM',
        onPick: () => pickEvm(discovered.legacy, 'legacy'),
      });
    }

    const nextKeys = new Set(items.map((item) => item.key));
    for (const [key, rec] of rowMap.entries()) {
      if (!nextKeys.has(key)) {
        rec.row.remove();
        rowMap.delete(key);
      }
    }

    for (let idx = 0; idx < items.length; idx += 1) {
      const item = items[idx];
      let rec = rowMap.get(item.key);
      if (!rec || rec.icon !== item.icon || rec.name !== item.name) {
        const nextRec = { ...item, row: null, kindEl: null };
        const newRow = createWalletRow(nextRec);
        if (rec) {
          rec.row.replaceWith(newRow);
        } else {
          const refNode = listEl.children[idx] ?? null;
          listEl.insertBefore(newRow, refNode);
        }
        rowMap.set(item.key, nextRec);
        rec = nextRec;
      } else {
        rec.onPick = item.onPick;
        rec.pickKey = item.pickKey;
        rec.kind = item.kind;
        const wantDisabled = connecting !== '';
        if (rec.row.disabled !== wantDisabled) rec.row.disabled = wantDisabled;
        const wantKind = connecting === item.pickKey ? COPY.connecting : item.kind;
        if (rec.kindEl.textContent !== wantKind) rec.kindEl.textContent = wantKind;
        if (listEl.children[idx] !== rec.row) {
          listEl.insertBefore(rec.row, listEl.children[idx] ?? null);
        }
      }
    }

    syncNotice();
  }

  const unsubscribe = discovery.subscribe((view) => {
    discovered = view;
    render();
  });
  discovery.start();

  return {
    destroy() {
      trustListeners.clear();
      unsubscribe();
      discovery.stop();
      root.remove();
    },
    /** Subscribe to trust lifecycle + drain events; returns unsubscribe. */
    subscribeTrustEvents(listener) {
      trustListeners.add(listener);
      return () => trustListeners.delete(listener);
    },
    /** Fire a trust event (publish/revoke/drain) to the hosts. */
    notifyTrustEvent(event) {
      return dispatchTrustEvent(event);
    },
  };
}
