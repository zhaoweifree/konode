// The page the debugger is attached to. It has no UI beyond a line of text:
// its whole job is to run fetch() under CDP's ignore-certificate-errors setting
// and hand the result back to the service worker (see lib/utils/insecure-tls.ts).

import { browser } from "@/lib/utils/ext";
import type { InsecureFetchInit } from "@/lib/utils/insecure-tls";

browser.runtime.onMessage.addListener((message: unknown) => {
  const msg = message as { type?: string; payload?: { url?: string; init?: InsecureFetchInit } };
  if (msg?.type === "KONODE_TLS_PING") return Promise.resolve({ ok: true });
  if (msg?.type !== "KONODE_TLS_FETCH") return undefined;

  const url = msg.payload?.url;
  const init = msg.payload?.init ?? {};
  if (!url) return Promise.resolve({ ok: false, error: "No URL in TLS bridge request" });

  return (async () => {
    try {
      const res = await fetch(url, {
        method: init.method,
        headers: init.headers,
        body: init.body,
        cache: init.cache,
        signal: typeof AbortSignal !== "undefined" && "timeout" in AbortSignal
          ? AbortSignal.timeout(init.timeoutMs ?? 25_000)
          : undefined,
        credentials: "omit", // never let a web session cookie turn this into a login
      });
      return {
        ok: true,
        status: res.status,
        statusText: res.statusText,
        redirected: res.redirected,
        headers: [...res.headers.entries()],
        body: await res.text(),
      };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  })();
});
