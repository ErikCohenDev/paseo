import { lookup as dnsLookup } from "node:dns/promises";
import { rm } from "node:fs/promises";
import { createServer, connect, isIP, type Server, type Socket } from "node:net";
import { join } from "node:path";

import { isPublicAddress, type ResolvedPublicAddress } from "./public-read.js";

const MAX_CONNECT_HEADER_BYTES = 8 * 1024;
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_CONNECTIONS = 64;
const LINUX_RELAY_PORT = 47_654;

export interface RestrictedConnectProxyOptions {
  destinationOrigin: string;
  socketDirectory?: string;
  platform?: NodeJS.Platform;
  idleTimeoutMs?: number;
  maxConnections?: number;
  resolveDns?: (hostname: string) => Promise<readonly ResolvedPublicAddress[]>;
}

export interface RestrictedConnectProxyEndpoint {
  proxyUrl: string;
  relayPort: number;
  socketPath?: string;
}

export class RestrictedConnectProxyDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RestrictedConnectProxyDeniedError";
  }
}

async function defaultResolveDns(hostname: string): Promise<readonly ResolvedPublicAddress[]> {
  const directFamily = isIP(hostname);
  if (directFamily !== 0) {
    return [{ address: hostname, family: directFamily as 4 | 6 }];
  }
  const addresses = await dnsLookup(hostname, { all: true, verbatim: true });
  return addresses.map(({ address, family }) => ({ address, family: family as 4 | 6 }));
}

function requirePositiveInteger(name: string, value: number): number {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive integer`);
  }
  return value;
}

function canonicalDestination(rawOrigin: string): URL {
  let url: URL;
  try {
    url = new URL(rawOrigin);
  } catch {
    throw new RestrictedConnectProxyDeniedError("Restricted proxy destination is invalid");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/" ||
    (url.port && url.port !== "443") ||
    !url.hostname
  ) {
    throw new RestrictedConnectProxyDeniedError(
      "Restricted proxy destination must be a credential-free HTTPS origin on port 443",
    );
  }
  return url;
}

function requestedDestination(authority: string): URL | null {
  try {
    const url = new URL(`https://${authority}`);
    return url.username || url.password || url.pathname !== "/" || url.search || url.hash
      ? null
      : url;
  } catch {
    return null;
  }
}

export class RestrictedConnectProxy {
  private readonly destination: URL;
  private readonly platform: NodeJS.Platform;
  private readonly idleTimeoutMs: number;
  private readonly maxConnections: number;
  private readonly resolveDns: (hostname: string) => Promise<readonly ResolvedPublicAddress[]>;
  private readonly socketDirectory?: string;
  private readonly sockets = new Set<Socket>();
  private server: Server | null = null;
  private endpoint: RestrictedConnectProxyEndpoint | null = null;
  private selectedAddress: ResolvedPublicAddress | null = null;
  private acceptedConnections = 0;

  constructor(options: RestrictedConnectProxyOptions) {
    this.destination = canonicalDestination(options.destinationOrigin);
    this.platform = options.platform ?? process.platform;
    if (this.platform !== "darwin" && this.platform !== "linux") {
      throw new RestrictedConnectProxyDeniedError(
        `Unsupported restricted proxy platform: ${this.platform}`,
      );
    }
    this.idleTimeoutMs = requirePositiveInteger(
      "idleTimeoutMs",
      options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS,
    );
    this.maxConnections = requirePositiveInteger(
      "maxConnections",
      options.maxConnections ?? DEFAULT_MAX_CONNECTIONS,
    );
    this.resolveDns = options.resolveDns ?? defaultResolveDns;
    this.socketDirectory = options.socketDirectory;
  }

  async start(): Promise<RestrictedConnectProxyEndpoint> {
    if (this.server || this.endpoint) {
      throw new RestrictedConnectProxyDeniedError("Restricted proxy is already started");
    }
    const lookupHostname =
      this.destination.hostname.startsWith("[") && this.destination.hostname.endsWith("]")
        ? this.destination.hostname.slice(1, -1)
        : this.destination.hostname;
    const addresses = await this.resolveDns(lookupHostname);
    if (
      addresses.length === 0 ||
      addresses.some(({ address, family }) => !isPublicAddress(address, family))
    ) {
      throw new RestrictedConnectProxyDeniedError(
        "Restricted proxy destination resolved to a non-public address",
      );
    }
    this.selectedAddress = addresses[0]!;
    const server = createServer((socket) => this.accept(socket));
    this.server = server;
    server.on("error", () => undefined);

    if (this.platform === "linux") {
      if (!this.socketDirectory) {
        await this.close();
        throw new RestrictedConnectProxyDeniedError(
          "Linux restricted proxy socket directory is unavailable",
        );
      }
      const socketPath = join(this.socketDirectory, "egress-proxy.sock");
      await rm(socketPath, { force: true });
      await this.listen(socketPath);
      this.endpoint = {
        proxyUrl: `http://localhost:${LINUX_RELAY_PORT}`,
        relayPort: LINUX_RELAY_PORT,
        socketPath,
      };
      return this.endpoint;
    }

    await this.listen({ host: "127.0.0.1", port: 0 });
    const address = server.address();
    if (!address || typeof address === "string") {
      await this.close();
      throw new RestrictedConnectProxyDeniedError("Restricted proxy TCP listener is unavailable");
    }
    this.endpoint = {
      proxyUrl: `http://localhost:${address.port}`,
      relayPort: address.port,
    };
    return this.endpoint;
  }

  async close(): Promise<void> {
    for (const socket of this.sockets) socket.destroy();
    this.sockets.clear();
    const server = this.server;
    const socketPath = this.endpoint?.socketPath;
    this.server = null;
    this.endpoint = null;
    this.selectedAddress = null;
    if (server?.listening) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    if (socketPath) await rm(socketPath, { force: true });
  }

  private async listen(target: string | { host: string; port: number }): Promise<void> {
    const server = this.server;
    if (!server) throw new RestrictedConnectProxyDeniedError("Restricted proxy is unavailable");
    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => {
        server.off("listening", onListening);
        reject(error);
      };
      const onListening = () => {
        server.off("error", onError);
        resolve();
      };
      server.once("error", onError);
      server.once("listening", onListening);
      if (typeof target === "string") server.listen(target);
      else server.listen(target.port, target.host);
    }).catch((error) => {
      throw new RestrictedConnectProxyDeniedError(
        `Restricted proxy listener failed: ${error instanceof Error ? error.message : "unknown error"}`,
      );
    });
  }

  private accept(client: Socket): void {
    this.acceptedConnections += 1;
    if (this.acceptedConnections > this.maxConnections || !this.selectedAddress) {
      client.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
      return;
    }
    this.track(client);
    client.setTimeout(this.idleTimeoutMs, () => client.destroy());
    let buffered = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (buffered.byteLength > MAX_CONNECT_HEADER_BYTES) {
        client.end("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");
        return;
      }
      const headerEnd = buffered.indexOf("\r\n\r\n");
      if (headerEnd < 0) return;
      client.off("data", onData);
      this.openTunnel(
        client,
        buffered.subarray(0, headerEnd).toString("latin1"),
        buffered.subarray(headerEnd + 4),
      );
    };
    client.on("data", onData);
  }

  private openTunnel(client: Socket, header: string, pipelined: Buffer): void {
    const lines = header.split("\r\n");
    const [method, authority, version, ...extra] = (lines.shift() ?? "").split(" ");
    const requested = authority ? requestedDestination(authority) : null;
    const invalidHeaders = lines.some((line) => {
      const separator = line.indexOf(":");
      if (separator <= 0) return true;
      const name = line.slice(0, separator).trim().toLowerCase();
      return (
        name === "proxy-authorization" || name === "transfer-encoding" || name === "content-length"
      );
    });
    if (
      method !== "CONNECT" ||
      version !== "HTTP/1.1" ||
      extra.length > 0 ||
      !requested ||
      requested.hostname !== this.destination.hostname ||
      (requested.port || "443") !== "443" ||
      invalidHeaders
    ) {
      client.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      return;
    }

    const selected = this.selectedAddress;
    if (!selected) {
      client.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
      return;
    }
    const upstream = connect({ host: selected.address, port: 443, family: selected.family });
    this.track(upstream);
    upstream.setTimeout(this.idleTimeoutMs, () => upstream.destroy());
    upstream.once("connect", () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (pipelined.byteLength > 0) upstream.write(pipelined);
      client.pipe(upstream);
      upstream.pipe(client);
    });
    upstream.once("error", () => {
      if (!client.destroyed) {
        client.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      }
    });
  }

  private track(socket: Socket): void {
    this.sockets.add(socket);
    socket.once("close", () => this.sockets.delete(socket));
  }
}
