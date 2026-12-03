// ─── Insecure TLS for self-hosted WebDAV ───────────────────────────────────
//
// A browser extension cannot tell fetch() to accept a self-signed certificate:
// there is no `rejectUnauthorized` on the web platform, and no extension API
// for it. The ONLY way to do it from inside the browser is Chrome DevTools
// Protocol's `Network.setIgnoreCertificateErrors`, which is scoped to the
// target it is sent to. So Konode keeps a small extension page open, attaches
// the debugger to THAT page, and sends every opted-in WebDAV request to it.
//
// Consequences, all deliberate:
//  - Chrome/Edge only (Firefox has no debugger API). The setting is hidden there.
//  - `debugger` is a required manifest permission (Chrome forbids it as optional).
//  - The browser shows its "Debugger attached" infobar while the option is on.
//  - The tab id lives in storage.session: the service worker can be restarted at
//    any time, but the tab and its CDP setting survive until the browser closes.
//
// The bridge rejects nothing else: it is a plain fetch with the same credentials
// rule as the normal backend path (no cookies, Basic header only).

import { browser } from "@/lib/utils/ext";
import { RESPONSE_TIMEOUT_MS } from "@/lib/utils/retry";

const BRIDGE_PAGE = "insecure-tls.html";
const TAB_KEY = "konode_insecure_tls_bridge_tab";
const PING = "KONODE_TLS_PING";
const FETCH = "KONODE_TLS_FETCH";

export interface InsecureFetchInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  cache?: RequestCache;
  timeoutMs?: number;
}

interface BridgeResult {
  ok: boolean;
  status?: number;
  statusText?: string;
  redirected?: boolean;
  headers?: Array<[string, string]>;
  body?: string;
  error?: string;
}

/** Chromium only: Firefox has no `debugger` namespace. */
export function supportsInsecureTls(): boolean {
  return !!(browser as unknown as { debugger?: unknown }).debugger;
}

function bridgeUrl(): string {
  return browser.runtime.getURL(BRIDGE_PAGE);
}

async function tabId(): Promise<number | null> {
  const got = await browser.storage.session.get(TAB_KEY);
  const id = got?.[TAB_KEY];
  return typeof id === "number" ? id : null;
}

async function ping(id: number): Promise<boolean> {
  try {
    const res = await browser.tabs.sendMessage(id, { type: PING });
    return !!res?.ok;
  } catch {
    return false;
  }
}

/** Attach CDP to the bridge tab and turn certificate errors off for it. */
export async function enableInsecureTls(): Promise<void> {
  if (!supportsInsecureTls()) throw new Error("This browser has no debugger API, so certificate errors cannot be ignored.");

  let id = await tabId();
  if (id === null || !(await ping(id))) {
    const tab = await browser.tabs.create({ url: bridgeUrl(), active: false });
    id = tab.id!;
    await browser.storage.session.set({ [TAB_KEY]: id });
    // The new tab has to finish loading before it can answer a message.
    let ready = false;
    for (let i = 0; i < 40; i++) {
      if (await ping(id)) { ready = true; break; }
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!ready) throw new Error("Konode's TLS bridge page did not load. Try turning the option off and on again.");
  }

  const attached = (await browser.debugger.getTargets()).some((t) => t.tabId === id && t.attached);
  if (!attached) await browser.debugger.attach({ tabId: id }, "1.3");
  await browser.debugger.sendCommand({ tabId: id }, "Network.enable");
  await browser.debugger.sendCommand({ tabId: id }, "Network.setIgnoreCertificateErrors", { ignore: true });
}

/** Detach and close the bridge; certificate checking goes back to normal. */
export async function disableInsecureTls(): Promise<void> {
  const id = await tabId();
  await browser.storage.session.remove(TAB_KEY);
  if (id === null) return;
  try {
    await browser.debugger.detach({ tabId: id });
  } catch {
    // Already detached (browser restart, user closed the tab): closing is enough.
  }
  try {
    await browser.tabs.remove(id);
  } catch {
    // Same — nothing to clean up.
  }
}

/** fetch() through the bridge page, whose CDP session ignores certificate errors. */
export async function insecureFetch(url: string, init: RequestInit = {}): Promise<Response> {
  let id = await tabId();
  if (id === null || !(await ping(id))) {
    // Used from the service worker after a restart: no click to borrow a gesture
    // from, but the `debugger` permission is already granted, so this can work.
    // If the browser refuses, the caller surfaces the error rather than silently
    // falling back to a normal fetch (which would fail on the certificate anyway).
    await enableInsecureTls();
    id = await tabId();
  }
  if (id === null) throw new Error("Konode's TLS bridge is not ready. Turn Ignore certificate errors off and on in Settings.");

  const payload: InsecureFetchInit = {
    method: init.method,
    headers: init.headers as Record<string, string> | undefined,
    body: typeof init.body === "string" ? init.body : undefined,
    cache: init.cache,
    timeoutMs: RESPONSE_TIMEOUT_MS,
  };
  let res: BridgeResult;
  try {
    res = await browser.tabs.sendMessage(id, { type: FETCH, payload: { url, init: payload } });
  } catch {
    throw new Error("Konode's TLS bridge stopped responding. Turn Ignore certificate errors off and on in Settings.");
  }
  if (!res?.ok) throw new Error(res?.error || "The WebDAV request failed through the TLS bridge.");

  // 204/205/304 must not carry a body — the Response constructor rejects one.
  const noBody = res.status === 204 || res.status === 205 || res.status === 304;
  const out = new Response(noBody ? null : res.body ?? "", {
    status: res.status ?? 200,
    statusText: res.statusText ?? "",
    headers: res.headers ?? [],
  });
  // `redirected` is read-only on Response; the WebDAV backend uses it to warn
  // about a server that silently changes the address.
  Object.defineProperty(out, "redirected", { value: res.redirected ?? false });
  return out;
}
