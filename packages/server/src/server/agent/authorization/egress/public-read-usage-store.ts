import { constants } from "node:fs";
import { lstat, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";

const MAX_REQUESTS = 256;
const MAX_IN_FLIGHT = 8;
const MAX_DELIVERED_BYTES = 64 * 1024 * 1024;
const MAX_STORE_BYTES = 8 * 1024 * 1024;

const ReservationSchema = z
  .object({
    allowanceBytes: z.number().int().nonnegative(),
    status: z.enum(["pending", "committed"]),
  })
  .strict();
const SessionSchema = z
  .object({
    requests: z.number().int().nonnegative(),
    inFlight: z.number().int().nonnegative(),
    deliveredResponseBytes: z.number().int().nonnegative(),
    reservedResponseBytes: z.number().int().nonnegative(),
    transportOverreadBytes: z.number().int().nonnegative(),
    reservations: z.record(z.string(), ReservationSchema),
  })
  .strict();
const StateSchema = z
  .object({
    version: z.literal("paseo-public-read-usage-v1"),
    sessions: z.record(z.string(), SessionSchema),
  })
  .strict();

type UsageState = z.infer<typeof StateSchema>;
type SessionUsage = z.infer<typeof SessionSchema>;

export interface PublicReadExecutionContext {
  readonly sessionId: string;
  readonly providerSessionGeneration: string;
  readonly requestId: string;
  readonly signal?: AbortSignal;
}

export interface PublicReadSessionUsage {
  requests: number;
  inFlight: number;
  deliveredResponseBytes: number;
  reservedResponseBytes: number;
  transportOverreadBytes: number;
}

export interface PublicReadBudgetReservation {
  readonly sessionId: string;
  readonly providerSessionGeneration: string;
  readonly requestId: string;
  readonly allowanceBytes: number;
  commit(received: { deliveredBytes: number; transportOverreadBytes: number }): Promise<void>;
  releaseUnused(): Promise<void>;
}

export interface PublicReadUsageStore {
  reserve(context: PublicReadExecutionContext): Promise<PublicReadBudgetReservation>;
  releaseSession(sessionId: string, providerSessionGeneration: string): Promise<void>;
}

function sessionKey(sessionId: string, generation: string): string {
  return `${Buffer.from(generation).toString("base64url")}.${Buffer.from(sessionId).toString("base64url")}`;
}

function emptySession(): SessionUsage {
  return {
    requests: 0,
    inFlight: 0,
    deliveredResponseBytes: 0,
    reservedResponseBytes: 0,
    transportOverreadBytes: 0,
    reservations: {},
  };
}

export class FilePublicReadUsageStore implements PublicReadUsageStore {
  private state: UsageState = { version: "paseo-public-read-usage-v1", sessions: {} };
  private tail: Promise<void> = Promise.resolve();
  private initialized = false;

  constructor(
    private readonly statePath: string,
    private readonly allowanceBytes: number,
    private readonly maxStoreBytes = MAX_STORE_BYTES,
  ) {
    if (
      !Number.isSafeInteger(allowanceBytes) ||
      allowanceBytes <= 0 ||
      allowanceBytes > MAX_DELIVERED_BYTES
    ) {
      throw new TypeError("Public-read allowance is invalid");
    }
  }

  async initialize(): Promise<void> {
    await mkdir(dirname(this.statePath), { recursive: true, mode: 0o700 });
    try {
      const metadata = await lstat(this.statePath);
      if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.mode & 0o077) {
        throw new Error("Public-read usage path must be a private regular file");
      }
      if (typeof process.getuid === "function" && metadata.uid !== process.getuid()) {
        throw new Error("Public-read usage path has an unexpected owner");
      }
      this.state = StateSchema.parse(JSON.parse(await readFile(this.statePath, "utf8")));
      let changed = false;
      for (const usage of Object.values(this.state.sessions)) {
        for (const reservation of Object.values(usage.reservations)) {
          if (reservation.status !== "pending") continue;
          usage.inFlight -= 1;
          usage.reservedResponseBytes -= reservation.allowanceBytes;
          usage.deliveredResponseBytes += reservation.allowanceBytes;
          reservation.status = "committed";
          changed = true;
        }
      }
      if (changed) await this.persist(this.state);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await this.persist(this.state);
    }
    this.initialized = true;
  }

  async reserve(context: PublicReadExecutionContext): Promise<PublicReadBudgetReservation> {
    if (!context.sessionId || !context.providerSessionGeneration || !context.requestId) {
      throw new Error("Public-read execution identity is incomplete");
    }
    let allowance = 0;
    await this.mutate(async () => {
      const key = sessionKey(context.sessionId, context.providerSessionGeneration);
      const usage = this.state.sessions[key] ?? emptySession();
      const prior = usage.reservations[context.requestId];
      if (prior) {
        if (prior.status === "committed")
          throw new Error("Public-read request is already complete");
        allowance = prior.allowanceBytes;
        return;
      }
      if (usage.requests >= MAX_REQUESTS) throw new Error("Public-read request budget exhausted");
      if (usage.inFlight >= MAX_IN_FLIGHT)
        throw new Error("Public-read concurrency budget exhausted");
      allowance = Math.min(
        this.allowanceBytes,
        MAX_DELIVERED_BYTES - usage.deliveredResponseBytes - usage.reservedResponseBytes,
      );
      if (allowance <= 0) throw new Error("Public-read response budget exhausted");
      usage.requests += 1;
      usage.inFlight += 1;
      usage.reservedResponseBytes += allowance;
      usage.reservations[context.requestId] = { allowanceBytes: allowance, status: "pending" };
      this.state.sessions[key] = usage;
    });
    return this.makeReservation(context, allowance);
  }

  async releaseSession(sessionId: string, providerSessionGeneration: string): Promise<void> {
    await this.mutate(async () => {
      delete this.state.sessions[sessionKey(sessionId, providerSessionGeneration)];
    });
  }

  private makeReservation(
    context: PublicReadExecutionContext,
    allowanceBytes: number,
  ): PublicReadBudgetReservation {
    let settled = false;
    const settle = async (deliveredBytes: number, transportOverreadBytes: number) => {
      if (settled) return;
      if (
        !Number.isSafeInteger(deliveredBytes) ||
        deliveredBytes < 0 ||
        deliveredBytes > allowanceBytes ||
        !Number.isSafeInteger(transportOverreadBytes) ||
        transportOverreadBytes < 0 ||
        transportOverreadBytes > 64 * 1024
      ) {
        throw new Error("Public-read usage settlement is invalid");
      }
      await this.mutate(async () => {
        const usage =
          this.state.sessions[sessionKey(context.sessionId, context.providerSessionGeneration)];
        const reservation = usage?.reservations[context.requestId];
        if (!usage || !reservation || reservation.status !== "pending") return;
        usage.inFlight -= 1;
        usage.reservedResponseBytes -= reservation.allowanceBytes;
        usage.deliveredResponseBytes += deliveredBytes;
        usage.transportOverreadBytes += transportOverreadBytes;
        reservation.status = "committed";
      });
      settled = true;
    };
    return {
      sessionId: context.sessionId,
      providerSessionGeneration: context.providerSessionGeneration,
      requestId: context.requestId,
      allowanceBytes,
      commit: async ({ deliveredBytes, transportOverreadBytes }) => {
        await settle(deliveredBytes, transportOverreadBytes);
      },
      releaseUnused: async () => {
        await settle(0, 0);
      },
    };
  }

  private async mutate(operation: () => Promise<void>): Promise<void> {
    if (!this.initialized) {
      throw new Error("Public-read usage store is not initialized");
    }
    const run = async () => {
      const previous = structuredClone(this.state);
      try {
        await operation();
        await this.persist(this.state);
      } catch (error) {
        this.state = previous;
        throw error;
      }
    };
    const queued = this.tail.then(run, run);
    this.tail = queued.catch(() => undefined);
    return queued;
  }

  private async persist(state: UsageState): Promise<void> {
    const bytes = Buffer.from(`${JSON.stringify(StateSchema.parse(state))}\n`, "utf8");
    if (bytes.byteLength > this.maxStoreBytes) throw new Error("Public-read usage store is full");
    const temporary = `${this.statePath}.tmp-${process.pid}`;
    const handle = await open(
      temporary,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
      0o600,
    );
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, this.statePath);
    const directory = await open(dirname(this.statePath), constants.O_RDONLY);
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
    await rm(temporary, { force: true });
  }
}
