import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import type {
  PublicReadExecutionContext,
  PublicReadUsageStore,
} from "./public-read-usage-store.js";

export type PublicReadMethod = "GET" | "HEAD";

export interface PublicReadRequest {
  method: PublicReadMethod;
  url: string;
}

export interface PublicReadCanonicalFacts {
  method: PublicReadMethod;
  url: string;
}

export interface PublicReadResult {
  method: PublicReadMethod;
  url: string;
  statusCode: number;
  contentType?: string;
  body: Uint8Array;
}

export interface ResolvedPublicAddress {
  address: string;
  family: 4 | 6;
}

export interface PublicReadTransportRequest {
  method: PublicReadMethod;
  url: string;
  address: string;
  family: 4 | 6;
  signal: AbortSignal;
}

export interface PublicReadTransportResponse {
  statusCode: number;
  headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  body: AsyncIterable<Uint8Array>;
  close(): void;
}

export interface PublicReadTransport {
  dispatch(request: PublicReadTransportRequest): Promise<PublicReadTransportResponse>;
}

export type PublicReadDnsResolver = (hostname: string) => Promise<readonly ResolvedPublicAddress[]>;

export interface PublicReadBrokerOptions {
  maxResponseBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  resolveDns?: PublicReadDnsResolver;
  transport?: PublicReadTransport;
  usageStore?: PublicReadUsageStore;
}

const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const HARD_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;
const HARD_MAX_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_REDIRECTS = 5;
const HARD_MAX_REDIRECTS = 10;
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

const nonPublicIpv4Addresses = new BlockList();
const nonPublicIpv6Addresses = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  nonPublicIpv4Addresses.addSubnet(network, prefix, "ipv4");
}
for (const [network, prefix] of [
  ["::", 128],
  ["::1", 128],
  ["::ffff:0:0", 96],
  ["64:ff9b::", 96],
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const) {
  nonPublicIpv6Addresses.addSubnet(network, prefix, "ipv6");
}

export class PublicReadDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PublicReadDeniedError";
  }
}

function boundedInteger(name: string, value: number, hardMaximum: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > hardMaximum) {
    throw new TypeError(`${name} must be an integer between 0 and ${hardMaximum}`);
  }
  return value;
}

function canonicalizeUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 8_192) {
    throw new PublicReadDeniedError("Public read URL is invalid");
  }
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new PublicReadDeniedError("Public read URL is invalid");
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) {
    throw new PublicReadDeniedError("Public reads require credential-free HTTP(S)");
  }
  if (!url.hostname) throw new PublicReadDeniedError("Public read URL has no hostname");
  url.hash = "";
  return url.toString();
}

export function canonicalizePublicRead(request: PublicReadRequest): PublicReadCanonicalFacts {
  if (!request || (request.method !== "GET" && request.method !== "HEAD")) {
    throw new PublicReadDeniedError("Public reads allow only GET or HEAD");
  }
  return { method: request.method, url: canonicalizeUrl(request.url) };
}

export function isPublicAddress(address: string, family?: 4 | 6): boolean {
  const detectedFamily = isIP(address);
  if (detectedFamily === 0 || (family !== undefined && family !== detectedFamily)) return false;
  const blockList = detectedFamily === 4 ? nonPublicIpv4Addresses : nonPublicIpv6Addresses;
  return !blockList.check(address, detectedFamily === 4 ? "ipv4" : "ipv6");
}

async function defaultResolveDns(hostname: string): Promise<readonly ResolvedPublicAddress[]> {
  const unwrappedHostname =
    hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  const directFamily = isIP(unwrappedHostname);
  if (directFamily !== 0) {
    return [{ address: unwrappedHostname, family: directFamily as 4 | 6 }];
  }
  const addresses = await dnsLookup(unwrappedHostname, { all: true, verbatim: true });
  return addresses.map(({ address, family }) => ({ address, family: family as 4 | 6 }));
}

class NodePublicReadTransport implements PublicReadTransport {
  async dispatch(input: PublicReadTransportRequest): Promise<PublicReadTransportResponse> {
    const url = new URL(input.url);
    const request = url.protocol === "https:" ? httpsRequest : httpRequest;
    return await new Promise<PublicReadTransportResponse>((resolve, reject) => {
      const clientRequest = request(
        url,
        {
          method: input.method,
          headers: { Accept: "*/*", "User-Agent": "Paseo-Public-Read/1" },
          agent: false,
          signal: input.signal,
          lookup: (_hostname, _options, callback) => callback(null, input.address, input.family),
        },
        (response) => {
          resolve({
            statusCode: response.statusCode ?? 0,
            headers: response.headers,
            body: response,
            close: () => response.destroy(),
          });
        },
      );
      clientRequest.once("error", reject);
      clientRequest.end();
    });
  }
}

function firstHeader(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  name: string,
): string | undefined {
  const value = headers[name] ?? headers[name.toLowerCase()];
  return typeof value === "string" ? value : value?.[0];
}

function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof PublicReadDeniedError
    ? signal.reason
    : new PublicReadDeniedError("Public read canceled");
}

async function awaitWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw abortError(signal);
  return await new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortError(signal));
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

export class PublicReadBroker {
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly maxRedirects: number;
  private readonly resolveDns: PublicReadDnsResolver;
  private readonly transport: PublicReadTransport;
  private readonly usageStore: PublicReadUsageStore | null;

  constructor(options: PublicReadBrokerOptions = {}) {
    this.maxResponseBytes = boundedInteger(
      "maxResponseBytes",
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      HARD_MAX_RESPONSE_BYTES,
    );
    this.timeoutMs = boundedInteger(
      "timeoutMs",
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      HARD_MAX_TIMEOUT_MS,
    );
    if (this.timeoutMs === 0) throw new TypeError("timeoutMs must be greater than zero");
    this.maxRedirects = boundedInteger(
      "maxRedirects",
      options.maxRedirects ?? DEFAULT_MAX_REDIRECTS,
      HARD_MAX_REDIRECTS,
    );
    this.resolveDns = options.resolveDns ?? defaultResolveDns;
    this.transport = options.transport ?? new NodePublicReadTransport();
    this.usageStore = options.usageStore ?? null;
  }

  canonicalize(request: PublicReadRequest): PublicReadCanonicalFacts {
    return canonicalizePublicRead(request);
  }

  /* eslint-disable complexity, max-depth */
  async execute(
    request: PublicReadRequest,
    options: { signal?: AbortSignal } & Partial<PublicReadExecutionContext> = {},
  ): Promise<PublicReadResult> {
    const initialFacts = this.canonicalize(request);
    const reservation = this.usageStore
      ? await this.usageStore.reserve({
          sessionId: options.sessionId ?? "",
          providerSessionGeneration: options.providerSessionGeneration ?? "",
          requestId: options.requestId ?? "",
          signal: options.signal,
        })
      : null;
    const responseLimit = Math.min(
      this.maxResponseBytes,
      reservation?.allowanceBytes ?? this.maxResponseBytes,
    );
    let receivedBytes = 0;
    let transportOverreadBytes = 0;
    let settled = false;
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort(options.signal?.reason);
    if (options.signal?.aborted) {
      controller.abort(options.signal.reason);
    }
    options.signal?.addEventListener("abort", onExternalAbort, { once: true });
    const timeout = setTimeout(
      () => controller.abort(new PublicReadDeniedError("Public read timed out")),
      this.timeoutMs,
    );

    try {
      let currentUrl = initialFacts.url;
      for (let redirectCount = 0; ; redirectCount += 1) {
        const canonicalFacts = canonicalizePublicRead({
          method: initialFacts.method,
          url: currentUrl,
        });
        const hostname = new URL(canonicalFacts.url).hostname;
        const addresses = await awaitWithAbort(this.resolveDns(hostname), controller.signal);
        if (
          addresses.length === 0 ||
          addresses.some(({ address, family }) => !isPublicAddress(address, family))
        ) {
          throw new PublicReadDeniedError("Public read resolved to a non-public address");
        }

        const selected = addresses[0]!;
        const response = await awaitWithAbort(
          this.transport.dispatch({
            method: canonicalFacts.method,
            url: canonicalFacts.url,
            address: selected.address,
            family: selected.family,
            signal: controller.signal,
          }),
          controller.signal,
        );

        try {
          if (REDIRECT_STATUS.has(response.statusCode)) {
            const location = firstHeader(response.headers, "location");
            if (!location) throw new PublicReadDeniedError("Redirect response has no location");
            if (redirectCount >= this.maxRedirects) {
              throw new PublicReadDeniedError("Public read exceeded redirect limit");
            }
            currentUrl = canonicalizeUrl(new URL(location, canonicalFacts.url).toString());
            continue;
          }

          const contentLength = firstHeader(response.headers, "content-length");
          if (contentLength !== undefined) {
            const declaredBytes = Number(contentLength);
            if (!Number.isSafeInteger(declaredBytes) || declaredBytes < 0) {
              throw new PublicReadDeniedError("Response has an invalid content length");
            }
            if (declaredBytes > this.maxResponseBytes) {
              throw new PublicReadDeniedError("Public read response exceeds byte limit");
            }
            if (declaredBytes > responseLimit) {
              throw new PublicReadDeniedError("Public read response exceeds byte limit");
            }
          }

          const chunks: Uint8Array[] = [];
          receivedBytes = 0;
          const iterator = response.body[Symbol.asyncIterator]();
          while (true) {
            const next = await awaitWithAbort(iterator.next(), controller.signal);
            if (next.done) break;
            const remaining = responseLimit - receivedBytes;
            if (next.value.byteLength > remaining) {
              transportOverreadBytes += next.value.byteLength;
              if (transportOverreadBytes > 64 * 1024) {
                throw new PublicReadDeniedError("Public read transport overread limit exceeded");
              }
              throw new PublicReadDeniedError("Public read response exceeds byte limit");
            }
            receivedBytes += next.value.byteLength;
            if (initialFacts.method === "GET") chunks.push(next.value);
          }

          const body =
            initialFacts.method === "HEAD"
              ? new Uint8Array()
              : Buffer.concat(chunks, receivedBytes);
          const contentType = firstHeader(response.headers, "content-type");
          if (reservation) {
            await reservation.commit({ deliveredBytes: receivedBytes, transportOverreadBytes });
            settled = true;
          }
          return {
            method: initialFacts.method,
            url: canonicalFacts.url,
            statusCode: response.statusCode,
            ...(contentType ? { contentType } : {}),
            body,
          };
        } finally {
          response.close();
        }
      }
    } catch (error) {
      if (error instanceof PublicReadDeniedError) throw error;
      throw new PublicReadDeniedError("Public read transport failed");
    } finally {
      clearTimeout(timeout);
      if (reservation && !settled) {
        await reservation.commit({ deliveredBytes: receivedBytes, transportOverreadBytes });
      }
      options.signal?.removeEventListener("abort", onExternalAbort);
    }
  }
  /* eslint-enable complexity, max-depth */
}
