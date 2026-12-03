import { describe, it, expect, afterEach, vi } from "vitest";
import { browser } from "@/lib/utils/ext";
import { disableInsecureTls, enableInsecureTls, insecureFetch, supportsInsecureTls } from "@/lib/utils/insecure-tls";
import { WebDAVBackend } from "@/lib/backends/webdav-backend";
import type { BackendConfig } from "@/lib/types";

const debug = (globalThis as unknown as { chrome: { debugger: {
  __commands: () => Array<{ method: string; params?: unknown }>;
  __reset: () => void;
} } }).chrome.debugger;

afterEach(() => {
  vi.restoreAllMocks();
  debug.__reset();
});

/** The bridge page answers a ping and, when asked, one canned fetch. */
function answerBridge(result?: Record<string, unknown>) {
  vi.spyOn(browser.tabs, "sendMessage").mockImplementation(((_id: number, msg: { type?: string }) => {
    if (msg?.type === "KONODE_TLS_PING") return Promise.resolve({ ok: true });
    if (msg?.type === "KONODE_TLS_FETCH") return Promise.resolve(result ?? { ok: true, status: 207, body: "ok", headers: [] });
    return Promise.resolve(undefined);
  }) as never);
}

describe("Insecure TLS bridge", () => {
  it("is a Chromium feature", () => {
    expect(supportsInsecureTls()).toBe(true);
  });

  it("declares the debugger permission Chromium requires (it cannot be optional)", async () => {
    const { readFileSync } = await import("node:fs");
    const manifest = JSON.parse(readFileSync("public/manifest.json", "utf8"));
    expect(manifest.permissions).toContain("debugger");
    expect(manifest.optional_permissions).not.toContain("debugger");
  });

  it("opens a bridge tab and turns off certificate checking via CDP", async () => {
    answerBridge();
    await enableInsecureTls();

    const tabs = await browser.tabs.query({});
    expect(tabs.some((t) => t.url?.endsWith("insecure-tls.html"))).toBe(true);
    const commands = debug.__commands().map((c) => c.method);
    expect(commands).toContain("Network.enable");
    expect(commands).toContain("Network.setIgnoreCertificateErrors");
    const set = debug.__commands().find((c) => c.method === "Network.setIgnoreCertificateErrors");
    expect(set?.params).toEqual({ ignore: true });
  });

  it("detaches and closes the bridge when turned off", async () => {
    answerBridge();
    await enableInsecureTls();
    await disableInsecureTls();
    expect((await browser.tabs.query({})).some((t) => t.url?.endsWith("insecure-tls.html"))).toBe(false);
    expect(await browser.storage.session.get("konode_insecure_tls_bridge_tab")).toEqual({});
  });

  it("forwards a request through the bridge and keeps status, headers and redirected", async () => {
    answerBridge({
      ok: true,
      status: 401,
      statusText: "Unauthorized",
      redirected: true,
      headers: [["WWW-Authenticate", "Basic realm=\"dav\""]],
      body: "denied",
    });
    await enableInsecureTls();
    const send = vi.spyOn(browser.tabs, "sendMessage");

    const res = await insecureFetch("https://dav.example/konode", { method: "PROPFIND", headers: { Authorization: "Basic x" } });

    expect(res.status).toBe(401);
    expect(res.redirected).toBe(true);
    expect(res.headers.get("WWW-Authenticate")).toBe("Basic realm=\"dav\"");
    expect(await res.text()).toBe("denied");
    const call = send.mock.calls.find(([, msg]) => (msg as { type?: string })?.type === "KONODE_TLS_FETCH");
    expect((call?.[1] as { payload: { url: string; init: { method: string } } }).payload).toMatchObject({
      url: "https://dav.example/konode",
      init: { method: "PROPFIND" },
    });
  });

  it("uses the bridge for a WebDAV backend with insecureTls on", async () => {
    answerBridge();
    const globalFetch = vi.fn(() => Promise.reject(new Error("plain fetch must not be used")));
    vi.stubGlobal("fetch", globalFetch);
    const cfg: BackendConfig = {
      type: "webdav", label: "WebDAV", enabled: true,
      webdav: { url: "https://self-signed.lan/dav/", username: "u", password: "p", insecureTls: true },
    };

    const result = await new WebDAVBackend(cfg).testConnection();

    expect(result.ok).toBe(true);
    expect(globalFetch).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("never bridges when the option is off", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve({
      ok: true, status: 207, redirected: false, headers: new Headers(), text: () => Promise.resolve(""),
    } as Response)));
    const send = vi.spyOn(browser.tabs, "sendMessage");
    const cfg: BackendConfig = {
      type: "webdav", label: "WebDAV", enabled: true,
      webdav: { url: "https://dav.example/dav/", username: "u", password: "p" },
    };

    await new WebDAVBackend(cfg).testConnection();

    expect(send).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});
