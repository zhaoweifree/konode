// ─── Self-signed WebDAV certificates ──────────────────────────────────────
//
// A browser extension cannot switch off HTTPS certificate validation. There is
// no `rejectUnauthorized` on the web platform, and Chromium's extension
// debugger API does not expose CDP's Security domain: the old bridge tried
// `Network.setIgnoreCertificateErrors`, which does not exist, and failed with
// "'Network.setIgnoreCertificateErrors' wasn't found" on every real browser.
//
// What DOES work is the browser's own certificate exception. The user opens
// the WebDAV origin in a normal tab, accepts the warning once
// (Advanced → Proceed), and subsequent fetches from the extension to that
// origin go through. Konode therefore keeps no bridge, tab id or debugger
// permission: `insecureTls` only remembers the user's choice and offers the
// "Open server" shortcut. If the browser still refuses the request, the
// WebDAV backend turns the bare "Failed to fetch" into an actionable message.

import { browser } from "@/lib/utils/ext";
import { isSecureBackendUrl } from "@/lib/utils/url";

/** The address the browser has to see before it can store a certificate exception. */
function trustPageUrl(url: string | undefined): string {
  if (!url || !isSecureBackendUrl(url, true)) {
    throw new Error("Enter a valid http:// or https:// WebDAV address first.");
  }
  // Origin, not the DAV path: no username/password, no stale subfolder, and the
  // certificate exception is stored per host anyway.
  return new URL(url).origin;
}

/** Open the WebDAV host so the browser can show its own certificate warning. */
export async function openInsecureTlsTrustPage(url: string | undefined): Promise<void> {
  await browser.tabs.create({ url: trustPageUrl(url), active: true });
}

/**
 * Turn a bare network failure into something the user can act on. A certificate
 * exception, a revoked host permission and a dead port ALL surface as a
 * TypeError from fetch(), so the message covers all three without guessing.
 *
 * The returned error stays a TypeError with the word "fetch" in it: the retry
 * helper treats those as transient, and `explainSyncFailure()` still adds the
 * host-permission advice when the origin really is missing.
 */
export function webdavFetchError(error: unknown, url: string, insecureTls: boolean): Error {
  const original = error instanceof Error ? error : new Error(String(error));
  const looksLikeNetwork =
    original.name === "TypeError" &&
    /fetch|network|load failed/i.test(original.message);
  if (!looksLikeNetwork) return original;

  let host = "the WebDAV server";
  let isHttps = true;
  try {
    const u = new URL(url);
    host = u.host;
    isHttps = u.protocol === "https:";
  } catch { /* keep the generic name */ }

  // Branch on the SCHEME as well as the flag. A plain http:// server has no certificate
  // to accept, so naming one would send the user hunting for a browser warning that can
  // never appear — and the flag can still be on from an address the user has since
  // edited from https:// to http://.
  const advice = !isHttps
    ? `Konode could not reach ${host} over http://. Check the address and port, that the WebDAV server listens on the LAN interface (0.0.0.0) and not only on 127.0.0.1, and that the firewall on the server allows that port. (Browser fetch error: ${original.message})`
    : insecureTls
      ? `Konode could not reach ${host}. With a self-signed certificate, open Settings → Insecure TLS, click "Open server", choose Advanced → Proceed on the browser's warning, then try again. Installing the server's root certificate is safer. (Browser fetch error: ${original.message})`
      : `Konode could not reach ${host}. Check the address, port, firewall and certificate, and press Save in Settings → Storage so the browser grants access to this host. If the certificate is self-signed, turn on "Allow self-signed certificates" and follow the browser's warning. (Browser fetch error: ${original.message})`;

  // Keep the original as `cause`: the rewritten text is what the user reads, but a bug
  // report needs the browser's own words (and, in a devtools console, its stack).
  return new TypeError(advice, { cause: original });
}
