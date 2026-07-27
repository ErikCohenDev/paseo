import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { OmpContainmentDeniedError } from "./attestation.js";

export const OMP_MODEL_GATEWAY_PROTOCOL = "paseo-model-gateway-v1";

export interface OmpModelGatewayConfig {
  baseUrl: string;
  port: number;
  socketPath?: string;
}

export interface OmpModelGatewayEnvironment {
  PASEO_OMP_MODEL_GATEWAY_PROTOCOL?: string;
  PASEO_OMP_MODEL_GATEWAY_URL?: string;
  PASEO_OMP_MODEL_GATEWAY_SOCKET?: string;
}

// eslint-disable-next-line complexity
export function resolveOmpModelGateway(
  environment: OmpModelGatewayEnvironment,
  platform: NodeJS.Platform = process.platform,
): OmpModelGatewayConfig {
  if (environment.PASEO_OMP_MODEL_GATEWAY_PROTOCOL !== OMP_MODEL_GATEWAY_PROTOCOL) {
    throw new OmpContainmentDeniedError("model gateway protocol mismatch");
  }
  const configuredUrl = environment.PASEO_OMP_MODEL_GATEWAY_URL?.trim();
  if (!configuredUrl) {
    throw new OmpContainmentDeniedError("model gateway URL is unavailable");
  }

  let url: URL;
  try {
    url = new URL(configuredUrl);
  } catch {
    throw new OmpContainmentDeniedError("model gateway URL is invalid");
  }
  if (
    url.protocol !== "http:" ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/" ||
    !url.port
  ) {
    throw new OmpContainmentDeniedError("model gateway must be a credentialless loopback origin");
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new OmpContainmentDeniedError("model gateway port is invalid");
  }

  const socketPath = environment.PASEO_OMP_MODEL_GATEWAY_SOCKET?.trim();
  if (platform === "linux" && (!socketPath || !socketPath.startsWith("/"))) {
    throw new OmpContainmentDeniedError("Linux model gateway socket is unavailable");
  }
  return {
    baseUrl: `http://localhost:${port}`,
    port,
    ...(socketPath ? { socketPath } : {}),
  };
}

export function writeOmpGatewayConfiguration(home: string, gateway: OmpModelGatewayConfig): void {
  const agentDirectory = join(home, ".omp", "agent");
  mkdirSync(agentDirectory, { recursive: true, mode: 0o700 });
  const providers = {
    anthropic: {
      auth: "none",
      baseUrl: `${gateway.baseUrl}/anthropic`,
    },
    openai: {
      auth: "none",
      baseUrl: `${gateway.baseUrl}/openai/v1`,
    },
  };
  writeFileSync(join(agentDirectory, "models.json"), JSON.stringify({ providers }), {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
}
