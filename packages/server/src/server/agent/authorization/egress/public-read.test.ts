import { describe, expect, it, vi } from "vitest";
import type { MockedFunction } from "vitest";

import { PublicReadBroker } from "./public-read.js";
import type { PublicReadTransport, PublicReadTransportResponse } from "./public-read.js";

function response(
  input: {
    statusCode?: number;
    headers?: Record<string, string>;
    chunks?: readonly Uint8Array[];
    close?: () => void;
  } = {},
): PublicReadTransportResponse {
  return {
    statusCode: input.statusCode ?? 200,
    headers: input.headers ?? {},
    body: (async function* () {
      for (const chunk of input.chunks ?? []) yield chunk;
    })(),
    close: input.close ?? (() => undefined),
  };
}

function transport(
  dispatch: PublicReadTransport["dispatch"],
): PublicReadTransport & { dispatch: MockedFunction<PublicReadTransport["dispatch"]> } {
  return { dispatch: vi.fn(dispatch) };
}

const PUBLIC_ADDRESS = "93.184.216.34";

function publicResolver() {
  return vi.fn(async () => [{ address: PUBLIC_ADDRESS, family: 4 as const }]);
}

async function rejectOnAbort({
  signal,
}: Parameters<PublicReadTransport["dispatch"]>[0]): Promise<PublicReadTransportResponse> {
  return new Promise<PublicReadTransportResponse>((_resolve, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
}

describe("PublicReadBroker", () => {
  it.each([
    ["localhost", "127.0.0.1"],
    ["private IPv4", "10.0.0.7"],
    ["link-local IPv4", "169.254.169.254"],
    ["loopback IPv6", "::1"],
    ["private IPv6", "fd00::1"],
    ["documentation IPv6", "2001:db8::1"],
  ])("denies %s before transport dispatch", async (_name, address) => {
    const http = transport(async () => response());
    const broker = new PublicReadBroker({
      resolveDns: async () => [{ address, family: address.includes(":") ? 6 : 4 }],
      transport: http,
    });

    await expect(broker.execute({ method: "GET", url: "http://host.test/data" })).rejects.toThrow(
      "non-public address",
    );
    expect(http.dispatch).not.toHaveBeenCalled();
  });

  it("denies mixed public/private DNS answers used for rebinding", async () => {
    const http = transport(async () => response());
    const broker = new PublicReadBroker({
      resolveDns: async () => [
        { address: PUBLIC_ADDRESS, family: 4 },
        { address: "127.0.0.1", family: 4 },
      ],
      transport: http,
    });

    await expect(broker.execute({ method: "GET", url: "https://rebind.test/" })).rejects.toThrow(
      "non-public address",
    );
    expect(http.dispatch).not.toHaveBeenCalled();
  });

  it("pins a single validated DNS answer into transport dispatch", async () => {
    const resolveDns = vi
      .fn()
      .mockResolvedValueOnce([{ address: PUBLIC_ADDRESS, family: 4 }])
      .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);
    const http = transport(async () => response({ chunks: [Buffer.from("ok")] }));
    const broker = new PublicReadBroker({ resolveDns, transport: http });

    await expect(
      broker.execute({ method: "GET", url: "https://rebind.test/" }),
    ).resolves.toMatchObject({
      statusCode: 200,
      body: Buffer.from("ok"),
    });
    expect(resolveDns).toHaveBeenCalledTimes(1);
    expect(http.dispatch).toHaveBeenCalledWith(
      expect.objectContaining({ address: PUBLIC_ADDRESS, family: 4, url: "https://rebind.test/" }),
    );
  });

  it("recanonicalizes every redirect and denies a private redirect target", async () => {
    const close = vi.fn();
    const http = transport(async () =>
      response({
        statusCode: 302,
        headers: { location: "http://private.test/secret#fragment" },
        close,
      }),
    );
    const broker = new PublicReadBroker({
      resolveDns: async (hostname) => [
        hostname === "public.test"
          ? { address: PUBLIC_ADDRESS, family: 4 }
          : { address: "192.168.1.2", family: 4 },
      ],
      transport: http,
    });

    await expect(
      broker.execute({ method: "GET", url: "https://public.test/start" }),
    ).rejects.toThrow("non-public address");
    expect(http.dispatch).toHaveBeenCalledTimes(1);
    expect(close).toHaveBeenCalledOnce();
  });

  it("enforces the response byte limit while streaming", async () => {
    const close = vi.fn();
    const http = transport(async () =>
      response({ chunks: [Buffer.from("123"), Buffer.from("45")], close }),
    );
    const broker = new PublicReadBroker({
      maxResponseBytes: 4,
      resolveDns: publicResolver(),
      transport: http,
    });

    await expect(
      broker.execute({ method: "GET", url: "https://public.test/data" }),
    ).rejects.toThrow("byte limit");
    expect(close).toHaveBeenCalledOnce();
  });

  it("aborts a transport that exceeds the total timeout", async () => {
    const http = transport(rejectOnAbort);
    const broker = new PublicReadBroker({
      timeoutMs: 10,
      resolveDns: publicResolver(),
      transport: http,
    });

    await expect(
      broker.execute({ method: "HEAD", url: "https://public.test/slow" }),
    ).rejects.toThrow("timed out");
  });
  it("does not dispatch when the caller signal is already aborted", async () => {
    const http = transport(async () => response());
    const broker = new PublicReadBroker({ resolveDns: publicResolver(), transport: http });
    const controller = new AbortController();
    controller.abort(new Error("caller canceled"));

    await expect(
      broker.execute(
        { method: "GET", url: "https://public.test/data" },
        { signal: controller.signal },
      ),
    ).rejects.toThrow("Public read canceled");
    expect(http.dispatch).not.toHaveBeenCalled();
  });

  it.each([
    { method: "POST", url: "https://public.test/" },
    { method: "GET", url: "https://user:secret@public.test/" },
    { method: "GET", url: "file:///etc/passwd" },
  ])("does not dispatch invalid input %#", async (request) => {
    const http = transport(async () => response());
    const broker = new PublicReadBroker({ resolveDns: publicResolver(), transport: http });

    await expect(broker.execute(request as never)).rejects.toThrow();
    expect(http.dispatch).not.toHaveBeenCalled();
  });
});
