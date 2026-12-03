// ─── URL scheme guards used across sync boundaries ─────────────────────────

/**
 * A URL is safe to open/import as synced *content* (a restored tab, a history
 * entry) only if it is plain web navigation. A tampered or peer-supplied packet
 * could otherwise carry a `javascript:` / `data:` / `file:` URL that a session
 * restore would execute or expose — the checksum only proves the file matches
 * what its author wrote, not that the author is trustworthy. So we hard-whitelist
 * http(s) on import.
 */
export function isSafeContentUrl(url: string | undefined | null): boolean {
  if (!url) return false;
  try {
    const scheme = new URL(url).protocol;
    return scheme === "http:" || scheme === "https:";
  } catch {
    return false;
  }
}

// Query/fragment param names that carry an authentication secret. A URL exposing
// any of these must be kept out of synced history — even E2EE'd, uploading a live
// OAuth token (or a reset/one-time token) to third-party storage is more data than
// necessary. `token` also covers `access_token` / `refresh_token` / `csrf_token`
// as a substring, but the explicit names document intent.
const SENSITIVE_URL_PARAMS = [
  "access_token", "id_token", "refresh_token", "client_secret",
  "token", "password", "otp", "api_key", "apikey",
];

/**
 * True if a URL carries an auth secret in its query OR fragment (many OAuth
 * providers return the token in the `#fragment`, e.g.
 * `.../callback#access_token=…`). Used to exclude such URLs from history sync.
 * Matches a sensitive name as a param KEY (`name=`), so a value that merely
 * contains the word doesn't trip it. Unparseable URLs are treated as not sensitive
 * (they're rejected elsewhere by isSafeContentUrl).
 */
export function isSensitiveUrl(url: string | undefined | null): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    const haystacks = [u.search.toLowerCase(), u.hash.toLowerCase()];
    return SENSITIVE_URL_PARAMS.some((p) => haystacks.some((h) => h.includes(`${p}=`)));
  } catch {
    return false;
  }
}

/**
 * A stable identity key for a bookmark URL, used ONLY for cross-device dedup /
 * merge matching — never for what we store or open (we keep the original string).
 *
 * Different browser engines canonicalize a bare origin differently: Chromium and
 * Firefox store `https://telex.hu/` (trailing slash on the empty path), while
 * WebKit (Safari / Orion) stores `https://telex.hu` (no slash). A merge that keys
 * on the raw string then treats the two as distinct bookmarks and re-adds the
 * peer's form every sync — an unbounded duplication of bare-origin bookmarks.
 * `new URL(url).href` normalizes both to the same value (and only the empty path
 * gets the slash — `/a` and `/a/` stay distinct, so real paths aren't merged).
 * Falls back to the raw string for anything unparseable.
 */
export function canonicalUrlKey(url: string): string {
  try {
    return new URL(url).href;
  } catch {
    return url;
  }
}

/**
 * A backend URL safe to send credentials to: HTTPS anywhere, or HTTP on a loopback
 * host (localhost / 127.0.0.1 / ::1), where there is no network path to sniff.
 *
 * `allowPlainHttp` opts into HTTP on any host. The WebDAV backend passes it for
 * self-hosted servers on a LAN, where an http:// address is often the only one
 * available; it is the caller's job to warn that Basic auth travels in the clear.
 * Gitea and S3 keep the strict default — their tokens are no less sensitive and
 * nobody asked to relax them.
 */
export function isSecureBackendUrl(url: string | undefined | null, allowPlainHttp = false): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    if (u.protocol === "https:") return true;
    if (u.protocol === "http:") {
      if (allowPlainHttp) return true;
      const h = u.hostname;
      return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * A plain http:// address that `isSecureBackendUrl` would refuse under the STRICT
 * rule: used by the WebDAV screens to warn about an unencrypted password, and by
 * Gitea/S3 to refuse the address before asking the browser for a permission it
 * cannot grant (#83). Pass `allowPlainHttp` in permission checks once the backend
 * permits HTTP; the WebDAV screens deliberately call this STRICT, so an accepted
 * http:// address still gets a plain-text-password warning.
 */
export function isRefusedHttpUrl(url: string | undefined | null, allowPlainHttp = false): boolean {
  return !!url && /^\s*http:\/\//i.test(url) && !isSecureBackendUrl(url, allowPlainHttp);
}
