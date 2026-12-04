import { describe, it, expect, afterEach, vi } from "vitest";
import { browser } from "@/lib/utils/ext";
import { openInsecureTlsTrustPage, webdavFetchError, isExplainedNetworkError } from "@/lib/utils/insecure-tls";
import { WebDAVBackend } from "@/lib/backends/webdav-backend";
import type { BackendConfig } from "@/lib/types";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function okResponse() {
  return {
    ok: true, status: 207, statusText: "Multi-Status", redirected: false,
    headers: new Headers(), text: () => Promise.resolve("ok"),
  } as Response;
}

function webdavConfig(insecureTls = false): BackendConfig {
  return {
    type: "webdav", label: "WebDAV", enabled: true,
    webdav: {
      url: "https://self-signed.lan/dav/", username: "u", password: "p", insecureTls,
    },
  };
}

describe("self-signed WebDAV certificates", () => {
  it("does not ask for the debugger permission any more", async () => {
    const { readFileSync } = await import("node:fs");
    const manifest = JSON.parse(readFileSync("public/manifest.json", "utf8"));
    expect(manifest.permissions).not.toContain("debugger");
    expect(manifest.optional_permissions).not.toContain("debugger");
  });

  it("opens the origin so the browser can show its own certificate warning", async () => {
    const create = vi.spyOn(browser.tabs, "create").mockResolvedValue({ id: 42 } as never);
    await openInsecureTlsTrustPage("https://user:pass@self-signed.lan:8443/dav/folder");
    expect(create).toHaveBeenCalledWith({ url: "https://self-signed.lan:8443", active: true });
  });

  it("refuses to open a URL that was never a valid WebDAV address", async () => {
    const create = vi.spyOn(browser.tabs, "create").mockResolvedValue({ id: 42 } as never);
    await expect(openInsecureTlsTrustPage("ftp://self-signed.lan/dav")).rejects.toThrow("valid http");
    expect(create).not.toHaveBeenCalled();
  });

  it("turns a bare fetch failure into a certificate/permission cure, keeping it retryable", () => {
    const out = webdavFetchError(new TypeError("Failed to fetch"), "https://self-signed.lan/dav", true);
    expect(out).toBeInstanceOf(TypeError);
    expect(out.name).toBe("TypeError");
    expect(out.message).toContain("self-signed.lan");
    expect(out.message).toContain("Open server");
    expect(out.message).toContain("Failed to fetch");
  });

  // The flag is remembered per backend, not per address: editing https://host to
  // http://host leaves it on, and a certificate is not what a plain-HTTP failure is about.
  it("does not talk about certificates when the address is plain http", () => {
    const out = webdavFetchError(new TypeError("Failed to fetch"), "http://192.168.1.20:5244/dav", true);

    expect(out.message).toContain("192.168.1.20:5244");
    expect(out.message).toContain("0.0.0.0");
    expect(out.message).not.toMatch(/certificate|self-signed/i);
  });

  it("keeps the browser's own error as the cause", () => {
    const original = new TypeError("Failed to fetch");
    const out = webdavFetchError(original, "https://self-signed.lan/dav", false);

    expect((out as TypeError & { cause?: unknown }).cause).toBe(original);
  });

  it("does not rewrite a real HTTP error", () => {
    const original = new Error("WebDAV PUT failed: 401");
    expect(webdavFetchError(original, "https://dav.example/dav", true)).toBe(original);
  });

  // The rewrite is marked so `explainSyncFailure()` can tell its own advice from a raw
  // browser error, and drop it when a missing host permission is the real cause. The mark
  // has to stay invisible: this message is logged, copied into reports and compared.
  it("marks the rewritten error without changing how it looks", () => {
    const out = webdavFetchError(new TypeError("Failed to fetch"), "https://self-signed.lan/dav", true);

    expect(isExplainedNetworkError(out)).toBe(true);
    expect(isExplainedNetworkError(new TypeError("Failed to fetch"))).toBe(false);
    expect(Object.keys(out)).toEqual([]);
  });
});

describe("WebDAV backend with self-signed certificates", () => {
  it("uses ordinary fetch even when the option is on", async () => {
    const fetchMock = vi.fn((_url: string, _init?: RequestInit) => Promise.resolve(okResponse()));
    vi.stubGlobal("fetch", fetchMock);
    const send = vi.spyOn(browser.tabs, "sendMessage");

    const result = await new WebDAVBackend(webdavConfig(true)).testConnection();

    expect(result.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
    expect((fetchMock.mock.calls[0][1] as RequestInit).credentials).toBe("omit");
  });

  it("reports the certificate cure instead of a bare Failed to fetch", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))));

    const result = await new WebDAVBackend(webdavConfig(true)).testConnection();

    expect(result.ok).toBe(false);
    expect(result.message).toContain("Open server");
    expect(result.message).not.toBe("Failed to fetch");
  });

  it("points a first-time user at the self-signed setting when it is off", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))));

    const result = await new WebDAVBackend(webdavConfig(false)).testConnection();

    expect(result.ok).toBe(false);
    expect(result.message).toContain("Allow self-signed certificates");
  });
});
