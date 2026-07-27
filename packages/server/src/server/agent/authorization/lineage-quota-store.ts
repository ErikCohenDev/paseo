import { constants } from "node:fs";
import { lstat, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";

import type { AuthorizationEnvelope } from "@getpaseo/protocol/authorization";

const MAX_STATE_BYTES = 8 * 1024 * 1024;
const EpochSchema = z
  .object({
    rootAgentId: z.string().min(1),
    rootQuotaEpochId: z.string().uuid(),
    pending: z.record(z.string(), z.object({ createdAt: z.string().datetime() }).strict()),
    committed: z.record(z.string(), z.string().min(1)),
  })
  .strict();
const StateSchema = z
  .object({
    version: z.literal("paseo-lineage-quota-v1"),
    blocked: z.boolean().default(false),
    blockedRootQuotaEpochIds: z.array(z.string().uuid()).default([]),
    epochs: z.record(z.string(), EpochSchema),
  })
  .strict();

type QuotaState = z.infer<typeof StateSchema>;

export type LineageQuotaDenial =
  | "agent-depth-exhausted"
  | "agent-fanout-exhausted"
  | "agent-root-epoch-budget-exhausted"
  | "agent-lineage-quota-unavailable"
  | "agent-child-request-replayed";

export interface ChildReservation {
  readonly requestId: string;
  readonly rootAgentId: string;
  readonly rootQuotaEpochId: string;
  commit(childAgentId: string): Promise<void>;
  release(): Promise<void>;
}

function epochKey(rootAgentId: string, rootQuotaEpochId: string): string {
  return `${rootAgentId}:${rootQuotaEpochId}`;
}

export class LineageQuotaStore {
  private state: QuotaState = {
    version: "paseo-lineage-quota-v1",
    blocked: false,
    blockedRootQuotaEpochIds: [],
    epochs: {},
  };
  private tail: Promise<void> = Promise.resolve();
  private initialized = false;
  private missingAtStartup = false;
  private corruptAtStartup = false;

  constructor(
    private readonly statePath: string,
    private readonly now: () => Date = () => new Date(),
    private readonly maxStateBytes = MAX_STATE_BYTES,
  ) {}

  async initialize(): Promise<void> {
    await mkdir(dirname(this.statePath), { recursive: true, mode: 0o700 });
    try {
      const metadata = await lstat(this.statePath);
      if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.mode & 0o077) {
        throw new Error("Lineage quota state must be a private regular file");
      }
      if (typeof process.getuid === "function" && metadata.uid !== process.getuid()) {
        throw new Error("Lineage quota state has an unexpected owner");
      }
      this.state = StateSchema.parse(JSON.parse(await readFile(this.statePath, "utf8")));
      let changed = false;
      for (const epoch of Object.values(this.state.epochs)) {
        for (const requestId of Object.keys(epoch.pending)) {
          epoch.committed[requestId] ??= `unresolved:${requestId}`;
          delete epoch.pending[requestId];
          changed = true;
        }
      }
      if (changed) await this.persist(this.state);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        this.missingAtStartup = true;
        await this.persist(this.state);
      } else {
        this.corruptAtStartup = true;
        this.state.blocked = true;
      }
    }
    this.initialized = true;
  }

  async accountForPersistedAgents(hasPersistedAgents: boolean): Promise<void> {
    if (!hasPersistedAgents || (!this.missingAtStartup && !this.corruptAtStartup)) return;
    if (this.corruptAtStartup) return;
    await this.mutate(async () => {
      this.state.blocked = true;
    });
  }

  async reserve(input: {
    requestId: string;
    caller: AuthorizationEnvelope;
    getActiveEnvelopes: () => readonly AuthorizationEnvelope[];
    maxDepth: number;
    maxLiveDescendants: number;
    maxDescendantsPerRootAgentEpoch: number;
  }): Promise<ChildReservation | { denied: LineageQuotaDenial }> {
    if (!this.initialized || this.state.blocked)
      return { denied: "agent-lineage-quota-unavailable" };
    if (input.caller.lineage.length > input.maxDepth) return { denied: "agent-depth-exhausted" };
    const rootAgentId = input.caller.lineage[0];
    const rootQuotaEpochId = input.caller.rootQuotaEpochId;
    if (!rootAgentId || !rootQuotaEpochId) return { denied: "agent-lineage-quota-unavailable" };
    if (this.state.blockedRootQuotaEpochIds.includes(rootQuotaEpochId)) {
      return { denied: "agent-lineage-quota-unavailable" };
    }

    let denied: LineageQuotaDenial | null = null;
    try {
      await this.mutate(async () => {
        const key = epochKey(rootAgentId, rootQuotaEpochId);
        const epoch = this.state.epochs[key] ?? {
          rootAgentId,
          rootQuotaEpochId,
          pending: {},
          committed: {},
        };
        if (epoch.pending[input.requestId] || epoch.committed[input.requestId]) {
          denied = "agent-child-request-replayed";
          return;
        }
        const activeDescendants = input
          .getActiveEnvelopes()
          .filter(
            (envelope) =>
              envelope.rootQuotaEpochId === rootQuotaEpochId &&
              envelope.lineage[0] === rootAgentId &&
              envelope.agentId !== rootAgentId,
          ).length;
        if (activeDescendants + Object.keys(epoch.pending).length >= input.maxLiveDescendants) {
          denied = "agent-fanout-exhausted";
          return;
        }
        if (
          Object.keys(epoch.committed).length + Object.keys(epoch.pending).length >=
          input.maxDescendantsPerRootAgentEpoch
        ) {
          denied = "agent-root-epoch-budget-exhausted";
          return;
        }
        epoch.pending[input.requestId] = { createdAt: this.now().toISOString() };
        this.state.epochs[key] = epoch;
      });
    } catch {
      return { denied: "agent-lineage-quota-unavailable" };
    }
    if (denied) return { denied };
    return this.reservation(input.requestId, rootAgentId, rootQuotaEpochId);
  }

  async compactArchivedEpoch(
    rootQuotaEpochId: string,
    getPersistedAgents: () => Promise<
      readonly { rootQuotaEpochId?: string; archivedAt?: string | null }[]
    >,
  ): Promise<boolean> {
    const agents = await getPersistedAgents();
    const members = agents.filter((agent) => agent.rootQuotaEpochId === rootQuotaEpochId);
    if (members.length === 0 || members.some((agent) => !agent.archivedAt)) return false;
    let compacted = false;
    await this.mutate(async () => {
      if (this.state.blockedRootQuotaEpochIds.includes(rootQuotaEpochId)) return;
      const key = Object.keys(this.state.epochs).find(
        (candidate) => this.state.epochs[candidate]?.rootQuotaEpochId === rootQuotaEpochId,
      );
      if (!key) return;
      const epoch = this.state.epochs[key]!;
      if (Object.keys(epoch.pending).length > 0) return;
      delete this.state.epochs[key];
      compacted = true;
    });
    return compacted;
  }

  private reservation(
    requestId: string,
    rootAgentId: string,
    rootQuotaEpochId: string,
  ): ChildReservation {
    let settled = false;
    const settle = async (childAgentId: string | null) => {
      if (settled) return;
      await this.mutate(async () => {
        const epoch = this.state.epochs[epochKey(rootAgentId, rootQuotaEpochId)];
        if (!epoch?.pending[requestId]) return;
        delete epoch.pending[requestId];
        if (childAgentId) epoch.committed[requestId] = childAgentId;
      });
      settled = true;
    };
    return {
      requestId,
      rootAgentId,
      rootQuotaEpochId,
      commit: async (childAgentId) => {
        if (!childAgentId) throw new Error("Committed child identity is required");
        await settle(childAgentId);
      },
      release: async () => {
        await settle(null);
      },
    };
  }

  private async mutate(operation: () => Promise<void>): Promise<void> {
    if (!this.initialized) throw new Error("Lineage quota store is not initialized");
    const run = async () => {
      const prior = structuredClone(this.state);
      try {
        await operation();
        await this.persist(this.state);
      } catch (error) {
        this.state = prior;
        throw error;
      }
    };
    const queued = this.tail.then(run, run);
    this.tail = queued.catch(() => undefined);
    return queued;
  }

  private async persist(state: QuotaState): Promise<void> {
    const bytes = Buffer.from(`${JSON.stringify(StateSchema.parse(state))}\n`, "utf8");
    if (bytes.byteLength > this.maxStateBytes) throw new Error("Lineage quota state is full");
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
