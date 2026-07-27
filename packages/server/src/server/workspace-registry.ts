import { promises as fs } from "node:fs";
import { dirname, resolve } from "node:path";

import type { Logger } from "pino";
import { z } from "zod";

import { writeJsonFileAtomic } from "./atomic-file.js";
import { areEquivalentPaths } from "../utils/path.js";
import {
  generateProjectId,
  type PersistedProjectKind,
  type PersistedWorkspaceKind,
} from "./workspace-registry-model.js";

const PersistedProjectRecordSchema = z.object({
  projectId: z.string(),
  rootPath: z.string(),
  kind: z.enum(["git", "non_git"]),
  displayName: z.string(),
  // User-set override layered over the derived displayName. Reconciliation
  // never touches this. Null means "use the derived name". Added for #987.
  customName: z
    .string()
    .nullable()
    .optional()
    .transform((value) => value ?? null),
  createdAt: z.string(),
  updatedAt: z.string(),
  archivedAt: z.string().nullable(),
});

const UNSIGNED_DECIMAL = /^(?:0|[1-9]\d*)$/;

const WorkspaceRootIdentitySchema = z.object({
  workspaceId: z.string().min(1),
  canonicalRoot: z.string().min(1),
  device: z.string().regex(UNSIGNED_DECIMAL),
  inode: z.string().regex(UNSIGNED_DECIMAL),
});

const PersistedWorkspaceRecordSchema = z.object({
  workspaceId: z.string(),
  projectId: z.string(),
  cwd: z.string(),
  kind: z.enum(["local_checkout", "worktree", "directory"]),
  displayName: z.string(),
  // User-set title layered over the derived displayName. In Model B the title is
  // the workspace identity; branch/directory are backing metadata. Reconciliation
  // never touches this. Null means "use the derived displayName".
  title: z
    .string()
    .nullable()
    .optional()
    .transform((value) => value ?? null),
  // The worktree's git branch. Decoupled from displayName/title by construction:
  // displayName holds the human name (title), branch holds the git branch. Only
  // worktree workspaces carry a branch; directory/local_checkout leave it null.
  branch: z
    .string()
    .nullable()
    .optional()
    .transform((value) => value ?? null),
  // Exact checkout/worktree root backing cwd. This differs from cwd when the
  // selected project is a subdirectory inside a repository. Persist it so
  // archive and recovery do not need the directory to still exist in order to
  // recover placement.
  worktreeRoot: z.string().nullable().default(null),
  // The base branch the worktree was created from (normalized like worktree.json's
  // baseRefName). Only worktree workspaces carry a base branch; checkout-branch
  // worktrees and directory/local_checkout workspaces leave it null.
  baseBranch: z
    .string()
    .nullable()
    .optional()
    .transform((value) => value ?? null),
  isPaseoOwnedWorktree: z.boolean().default(false),
  mainRepoRoot: z.string().nullable().default(null),
  createdByAgentId: z
    .string()
    .min(1)
    .nullable()
    .optional()
    .transform((value) => value ?? null),
  rootIdentity: WorkspaceRootIdentitySchema.nullable()
    .optional()
    .transform((value) => value ?? null),
  createdAt: z.string(),
  updatedAt: z.string(),
  archivedAt: z.string().nullable(),
  pinnedAt: z
    .string()
    .nullable()
    .optional()
    .transform((value) => value ?? null),
});

export type PersistedProjectRecord = z.infer<typeof PersistedProjectRecordSchema>;
export type PersistedWorkspaceRecord = z.infer<typeof PersistedWorkspaceRecordSchema>;

export interface WorkspaceRootIdentity {
  readonly workspaceId: string;
  readonly canonicalRoot: string;
  readonly device: string;
  readonly inode: string;
}

export function workspaceFilesystemRoot(record: PersistedWorkspaceRecord): string {
  return record.worktreeRoot ?? record.cwd;
}

export async function attestWorkspaceRoot(input: {
  workspaceId: string;
  rootPath: string;
}): Promise<WorkspaceRootIdentity> {
  if (typeof process.getuid !== "function") {
    throw new Error("Workspace root ownership cannot be verified on this platform");
  }
  const requestedRoot = resolve(input.rootPath);
  const stats = await fs.lstat(requestedRoot, { bigint: true });
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`Workspace root is not a non-symlink directory: ${requestedRoot}`);
  }
  if (stats.uid !== BigInt(process.getuid())) {
    throw new Error(`Workspace root is not owned by the daemon user: ${requestedRoot}`);
  }
  const canonicalRoot = await fs.realpath(requestedRoot);
  if (canonicalRoot !== requestedRoot) {
    throw new Error(`Workspace root is aliased: ${requestedRoot}`);
  }
  return {
    workspaceId: input.workspaceId,
    canonicalRoot,
    device: stats.dev.toString(10),
    inode: stats.ino.toString(10),
  };
}

export async function verifyWorkspaceRootIdentity(
  record: PersistedWorkspaceRecord,
): Promise<WorkspaceRootIdentity> {
  if (!record.rootIdentity) {
    throw new Error(`Workspace root identity is unavailable: ${record.workspaceId}`);
  }
  const current = await attestWorkspaceRoot({
    workspaceId: record.workspaceId,
    rootPath: record.rootIdentity.canonicalRoot,
  });
  if (
    current.canonicalRoot !== record.rootIdentity.canonicalRoot ||
    current.device !== record.rootIdentity.device ||
    current.inode !== record.rootIdentity.inode
  ) {
    throw new Error(`Workspace root identity changed: ${record.workspaceId}`);
  }
  return current;
}

export interface WorkspaceMutation {
  kind: "upsert" | "archive" | "remove";
  workspaceId: string;
  workspace: PersistedWorkspaceRecord | null;
  expectsInitialAgent?: boolean;
}

export interface WorkspaceMutationContext {
  expectsInitialAgent?: boolean;
}

export interface ProjectMutation {
  kind: "upsert" | "archive" | "remove";
  projectId: string;
  project: PersistedProjectRecord | null;
}

export interface ProjectRegistry {
  initialize(): Promise<void>;
  existsOnDisk(): Promise<boolean>;
  list(): Promise<PersistedProjectRecord[]>;
  get(projectId: string): Promise<PersistedProjectRecord | null>;
  getOrCreateActiveByRoot(input: {
    rootPath: string;
    kind: PersistedProjectKind;
    displayName: string;
    timestamp: string;
  }): Promise<PersistedProjectRecord>;
  upsert(record: PersistedProjectRecord): Promise<void>;
  archive(projectId: string, archivedAt: string): Promise<void>;
  remove(projectId: string): Promise<void>;
  /** Central lifecycle seam for daemon-global project observers. */
  subscribeToMutations?(listener: (mutation: ProjectMutation) => void | Promise<void>): () => void;
}

export interface WorkspaceRegistry {
  initialize(): Promise<void>;
  existsOnDisk(): Promise<boolean>;
  list(): Promise<PersistedWorkspaceRecord[]>;
  get(workspaceId: string): Promise<PersistedWorkspaceRecord | null>;
  update(
    workspaceId: string,
    updater: (record: PersistedWorkspaceRecord) => PersistedWorkspaceRecord,
  ): Promise<PersistedWorkspaceRecord | null>;
  upsert(record: PersistedWorkspaceRecord, context?: WorkspaceMutationContext): Promise<void>;
  archive(workspaceId: string, archivedAt: string): Promise<void>;
  remove(workspaceId: string): Promise<void>;
  isWritableReady?(): boolean;
  /** Central lifecycle seam for daemon-global workspace observers. */
  subscribeToMutations?(
    listener: (mutation: WorkspaceMutation) => void | Promise<void>,
  ): () => void;
}

type RegistryRecord = PersistedProjectRecord | PersistedWorkspaceRecord;

class FileBackedRegistry<TRecord extends RegistryRecord> {
  protected readonly filePath: string;
  protected readonly logger: Logger;
  private readonly schema: z.ZodType<TRecord, unknown>;
  private readonly getId: (record: TRecord) => string;
  private loaded = false;
  private loadError: unknown = null;
  private readonly cache = new Map<string, TRecord>();
  private mutationQueue: Promise<void> = Promise.resolve();

  constructor(options: {
    filePath: string;
    logger: Logger;
    schema: z.ZodType<TRecord, unknown>;
    getId: (record: TRecord) => string;
    component: string;
  }) {
    this.filePath = options.filePath;
    this.schema = options.schema;
    this.getId = options.getId;
    this.logger = options.logger.child({
      module: "workspace-registry",
      component: options.component,
    });
  }

  async initialize(): Promise<void> {
    await this.load();
  }

  async existsOnDisk(): Promise<boolean> {
    try {
      await fs.access(this.filePath);
      return true;
    } catch {
      return false;
    }
  }

  async list(): Promise<TRecord[]> {
    await this.load();
    return Array.from(this.cache.values());
  }

  async get(id: string): Promise<TRecord | null> {
    await this.load();
    return this.cache.get(id) ?? null;
  }

  async upsert(record: TRecord): Promise<void> {
    const parsed = this.schema.parse(record);
    await this.commitMutation(() => {
      const records = new Map(this.cache);
      records.set(this.getId(parsed), parsed);
      return { records, result: undefined };
    });
  }

  async update(id: string, updater: (record: TRecord) => TRecord): Promise<TRecord | null> {
    return this.commitMutation(() => {
      const existing = this.cache.get(id);
      if (!existing) return { records: null, result: null };
      const next = this.schema.parse(updater(existing));
      const records = new Map(this.cache);
      records.set(id, next);
      return { records, result: next };
    });
  }

  async archive(id: string, archivedAt: string): Promise<void> {
    await this.archiveIfPresent(id, archivedAt);
  }

  protected async archiveIfPresent(id: string, archivedAt: string): Promise<TRecord | null> {
    return this.commitMutation(() => this.planArchive(id, archivedAt, false));
  }

  protected async archiveIfActive(id: string, archivedAt: string): Promise<TRecord | null> {
    return this.commitMutation(() => this.planArchive(id, archivedAt, true));
  }

  async remove(id: string): Promise<void> {
    await this.removeIfPresent(id);
  }

  protected async removeIfPresent(id: string): Promise<TRecord | null> {
    return this.commitMutation(() => {
      const existing = this.cache.get(id);
      if (!existing) return { records: null, result: null };
      const records = new Map(this.cache);
      records.delete(id);
      return { records, result: existing };
    });
  }

  protected registryLoadError(): unknown {
    return this.loadError;
  }

  protected async replaceAll(records: TRecord[]): Promise<void> {
    const parsed = records.map((record) => this.schema.parse(record));
    await this.commitMutation(() => ({
      records: new Map(parsed.map((record) => [this.getId(record), record])),
      result: undefined,
    }));
  }

  private planArchive(
    id: string,
    archivedAt: string,
    activeOnly: boolean,
  ): { records: Map<string, TRecord> | null; result: TRecord | null } {
    const existing = this.cache.get(id);
    if (!existing || (activeOnly && existing.archivedAt)) {
      return { records: null, result: null };
    }
    const next = this.schema.parse({
      ...existing,
      updatedAt: archivedAt,
      archivedAt,
    });
    const records = new Map(this.cache);
    records.set(this.getId(next), next);
    return { records, result: next };
  }

  private async commitMutation<TResult>(
    plan: () => { records: Map<string, TRecord> | null; result: TResult },
  ): Promise<TResult> {
    await this.load();
    const execute = this.mutationQueue.then(async () => {
      const mutation = plan();
      if (mutation.records === null) return mutation.result;
      await writeJsonFileAtomic(this.filePath, Array.from(mutation.records.values()));
      this.cache.clear();
      for (const [id, record] of mutation.records) this.cache.set(id, record);
      return mutation.result;
    });
    this.mutationQueue = execute.then(
      () => undefined,
      () => undefined,
    );
    return execute;
  }

  private async load(): Promise<void> {
    if (this.loaded) {
      return;
    }

    this.cache.clear();
    try {
      const raw = await fs.readFile(this.filePath, "utf8");
      const parsed = z.array(this.schema).parse(JSON.parse(raw));
      for (const record of parsed) {
        this.cache.set(this.getId(record), record);
      }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") {
        this.loadError = error;
        this.logger.error({ err: error, filePath: this.filePath }, "Failed to load registry file");
      }
    }
    this.loaded = true;
  }
}

export class FileBackedProjectRegistry
  extends FileBackedRegistry<PersistedProjectRecord>
  implements ProjectRegistry
{
  private allocationQueue: Promise<void> = Promise.resolve();
  private readonly projectIdFactory: () => string;
  private readonly mutationListeners = new Set<
    (mutation: {
      kind: "upsert" | "archive" | "remove";
      projectId: string;
      project: PersistedProjectRecord | null;
    }) => void | Promise<void>
  >();

  constructor(filePath: string, logger: Logger, options?: { projectIdFactory?: () => string }) {
    super({
      filePath,
      logger,
      schema: PersistedProjectRecordSchema,
      getId: (record) => record.projectId,
      component: "projects",
    });
    this.projectIdFactory = options?.projectIdFactory ?? generateProjectId;
  }

  async getOrCreateActiveByRoot(input: {
    rootPath: string;
    kind: PersistedProjectKind;
    displayName: string;
    timestamp: string;
  }): Promise<PersistedProjectRecord> {
    const previous = this.allocationQueue;
    let release!: () => void;
    this.allocationQueue = new Promise<void>((settled) => (release = settled));
    await previous;
    try {
      const active = (await this.list())
        .filter(
          (project) => !project.archivedAt && areEquivalentPaths(project.rootPath, input.rootPath),
        )
        .sort(
          (left, right) =>
            Date.parse(left.createdAt) - Date.parse(right.createdAt) ||
            left.projectId.localeCompare(right.projectId),
        )[0];
      if (active) {
        if (active.kind === input.kind) return active;
        const refreshed = { ...active, kind: input.kind, updatedAt: input.timestamp };
        await this.upsert(refreshed);
        return refreshed;
      }

      for (;;) {
        const projectId = this.projectIdFactory();
        if (await this.get(projectId)) continue;
        const record = createPersistedProjectRecord({
          projectId,
          rootPath: input.rootPath,
          kind: input.kind,
          displayName: input.displayName,
          createdAt: input.timestamp,
          updatedAt: input.timestamp,
        });
        await this.upsert(record);
        return record;
      }
    } finally {
      release();
    }
  }

  subscribeToMutations(
    listener: (mutation: {
      kind: "upsert" | "archive" | "remove";
      projectId: string;
      project: PersistedProjectRecord | null;
    }) => void | Promise<void>,
  ): () => void {
    this.mutationListeners.add(listener);
    return () => this.mutationListeners.delete(listener);
  }

  override async upsert(record: PersistedProjectRecord): Promise<void> {
    await super.upsert(record);
    await this.notifyMutation({ kind: "upsert", projectId: record.projectId, project: record });
  }

  override async archive(projectId: string, archivedAt: string): Promise<void> {
    const project = await this.archiveIfActive(projectId, archivedAt);
    if (!project) return;
    await this.notifyMutation({ kind: "archive", projectId, project });
  }

  override async remove(projectId: string): Promise<void> {
    const project = await this.removeIfPresent(projectId);
    if (!project) return;
    await this.notifyMutation({ kind: "remove", projectId, project: null });
  }

  private async notifyMutation(mutation: {
    kind: "upsert" | "archive" | "remove";
    projectId: string;
    project: PersistedProjectRecord | null;
  }): Promise<void> {
    await Promise.all([...this.mutationListeners].map((listener) => listener(mutation)));
  }
}

function pathIsWithin(root: string, candidate: string): boolean {
  const normalizedRoot = resolve(root);
  const normalizedCandidate = resolve(candidate);
  return (
    normalizedCandidate === normalizedRoot ||
    normalizedCandidate.startsWith(`${normalizedRoot}${process.platform === "win32" ? "\\" : "/"}`)
  );
}

export function assertWorkspaceParentsAreDaemonOwned(
  identities: readonly WorkspaceRootIdentity[],
): void {
  for (const identity of identities) {
    const parent = dirname(identity.canonicalRoot);
    for (const writableRoot of identities) {
      if (pathIsWithin(writableRoot.canonicalRoot, parent)) {
        throw new Error(
          `Workspace parent is inside a contained writable root: ${identity.workspaceId}`,
        );
      }
    }
  }
}

export class FileBackedWorkspaceRegistry
  extends FileBackedRegistry<PersistedWorkspaceRecord>
  implements WorkspaceRegistry
{
  private writableReady = false;
  private initialized = false;
  private readonly mutationListeners = new Set<
    (mutation: WorkspaceMutation) => void | Promise<void>
  >();

  constructor(filePath: string, logger: Logger) {
    super({
      filePath,
      logger,
      schema: PersistedWorkspaceRecordSchema,
      getId: (record) => record.workspaceId,
      component: "workspaces",
    });
  }

  override async initialize(): Promise<void> {
    if (this.initialized) return;
    await super.initialize();
    this.initialized = true;
    if (this.registryLoadError() !== null) return;
    try {
      const records = await this.list();
      const migrated: PersistedWorkspaceRecord[] = [];
      let changed = false;
      for (const record of records) {
        if (record.archivedAt !== null) {
          migrated.push(record);
          continue;
        }
        if (record.rootIdentity) {
          if (record.rootIdentity.workspaceId !== record.workspaceId) {
            throw new Error(`Workspace root identity id mismatch: ${record.workspaceId}`);
          }
          await verifyWorkspaceRootIdentity(record);
          migrated.push(record);
          continue;
        }
        const rootIdentity = await attestWorkspaceRoot({
          workspaceId: record.workspaceId,
          rootPath: workspaceFilesystemRoot(record),
        });
        migrated.push({ ...record, rootIdentity });
        changed = true;
      }
      assertWorkspaceParentsAreDaemonOwned(
        migrated.flatMap((record) =>
          record.archivedAt === null && record.rootIdentity ? [record.rootIdentity] : [],
        ),
      );
      if (changed) await this.replaceAll(migrated);
      this.writableReady = true;
    } catch (error) {
      this.logger.error(
        { err: error, filePath: this.filePath },
        "Workspace root identity migration failed; writable admission is disabled",
      );
    }
  }

  isWritableReady(): boolean {
    return this.writableReady;
  }

  subscribeToMutations(
    listener: (mutation: WorkspaceMutation) => void | Promise<void>,
  ): () => void {
    this.mutationListeners.add(listener);
    return () => this.mutationListeners.delete(listener);
  }

  override async update(
    workspaceId: string,
    updater: (record: PersistedWorkspaceRecord) => PersistedWorkspaceRecord,
  ): Promise<PersistedWorkspaceRecord | null> {
    const workspace = await super.update(workspaceId, (existing) => {
      const proposed = updater(existing);
      return {
        ...proposed,
        createdByAgentId: existing.createdByAgentId,
        rootIdentity: existing.rootIdentity,
      };
    });
    if (workspace) {
      await this.notifyMutation({ kind: "upsert", workspaceId, workspace });
    }
    return workspace;
  }

  override async upsert(
    record: PersistedWorkspaceRecord,
    context?: WorkspaceMutationContext,
  ): Promise<void> {
    if (record.archivedAt === null && record.rootIdentity === null) {
      this.writableReady = false;
    }
    await super.upsert(record);
    await this.notifyMutation({
      kind: "upsert",
      workspaceId: record.workspaceId,
      workspace: record,
      ...(context?.expectsInitialAgent ? { expectsInitialAgent: true } : {}),
    });
  }

  override async archive(workspaceId: string, archivedAt: string): Promise<void> {
    const workspace = await this.archiveIfPresent(workspaceId, archivedAt);
    if (!workspace) return;
    await this.notifyMutation({ kind: "archive", workspaceId, workspace });
  }

  override async remove(workspaceId: string): Promise<void> {
    const workspace = await this.removeIfPresent(workspaceId);
    if (!workspace) return;
    await this.notifyMutation({ kind: "remove", workspaceId, workspace: null });
  }

  private async notifyMutation(mutation: WorkspaceMutation): Promise<void> {
    await Promise.all([...this.mutationListeners].map((listener) => listener(mutation)));
  }
}

export function createPersistedProjectRecord(input: {
  projectId: string;
  rootPath: string;
  kind: PersistedProjectKind;
  displayName: string;
  customName?: string | null;
  createdAt: string;
  updatedAt: string;
  archivedAt?: string | null;
}): PersistedProjectRecord {
  return PersistedProjectRecordSchema.parse({
    ...input,
    customName: input.customName ?? null,
    archivedAt: input.archivedAt ?? null,
  });
}

export function resolveProjectDisplayName(record: PersistedProjectRecord): string {
  return record.customName ?? record.displayName;
}

export function createPersistedWorkspaceRecord(input: {
  workspaceId: string;
  projectId: string;
  cwd: string;
  kind: PersistedWorkspaceKind;
  displayName: string;
  title?: string | null;
  branch?: string | null;
  worktreeRoot?: string | null;
  baseBranch?: string | null;
  isPaseoOwnedWorktree?: boolean;
  mainRepoRoot?: string | null;
  createdByAgentId?: string | null;
  rootIdentity?: WorkspaceRootIdentity | null;
  createdAt: string;
  updatedAt: string;
  archivedAt?: string | null;
  pinnedAt?: string | null;
}): PersistedWorkspaceRecord {
  return PersistedWorkspaceRecordSchema.parse({
    ...input,
    title: input.title ?? null,
    branch: input.branch ?? null,
    worktreeRoot: input.worktreeRoot ?? null,
    baseBranch: input.baseBranch ?? null,
    isPaseoOwnedWorktree: input.isPaseoOwnedWorktree ?? false,
    mainRepoRoot: input.mainRepoRoot ?? null,
    createdByAgentId: input.createdByAgentId ?? null,
    rootIdentity: input.rootIdentity ?? null,
    archivedAt: input.archivedAt ?? null,
    pinnedAt: input.pinnedAt ?? null,
  });
}

// The single workspace-name rule: the title always wins; otherwise fall back to
// the freshest available derived display name (a live branch snapshot when the
// caller has one, the persisted displayName otherwise).
export function resolveWorkspaceName(input: {
  title: string | null;
  derivedDisplayName: string;
}): string {
  return input.title ?? input.derivedDisplayName;
}

export function resolveWorkspaceDisplayName(record: PersistedWorkspaceRecord): string {
  return resolveWorkspaceName({ title: record.title, derivedDisplayName: record.displayName });
}
