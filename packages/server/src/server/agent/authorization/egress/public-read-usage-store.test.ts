import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { FilePublicReadUsageStore } from "./public-read-usage-store.js";

async function store(options: { allowance?: number; cap?: number } = {}) {
  const root = await mkdtemp(join(tmpdir(), "paseo-public-read-"));
  const path = join(root, "usage.json");
  const value = new FilePublicReadUsageStore(path, options.allowance ?? 1024, options.cap);
  await value.initialize();
  return { value, path };
}

const context = (requestId: string, generation = "11111111-1111-4111-8111-111111111111") => ({
  sessionId: "provider-session",
  providerSessionGeneration: generation,
  requestId,
});

describe("FilePublicReadUsageStore", () => {
  it("denies request 257 without changing the prior durable image", async () => {
    const { value, path } = await store();
    for (let index = 0; index < 256; index += 1) {
      await (await value.reserve(context(`request-${index}`))).releaseUnused();
    }
    const before = await readFile(path);
    await expect(value.reserve(context("request-256"))).rejects.toThrow("request budget exhausted");
    expect(await readFile(path)).toEqual(before);
  }, 20_000);
  it("atomically denies the ninth concurrent reservation", async () => {
    const { value } = await store();
    await Promise.all(
      Array.from({ length: 8 }, (_, index) => value.reserve(context(`active-${index}`))),
    );
    await expect(value.reserve(context("active-8"))).rejects.toThrow(
      "concurrency budget exhausted",
    );
  });

  it("charges unresolved reservations fully after restart", async () => {
    const { value, path } = await store({ allowance: 64 * 1024 * 1024 });
    await value.reserve(context("crashed"));

    const restored = new FilePublicReadUsageStore(path, 64 * 1024 * 1024);
    await restored.initialize();
    await expect(restored.reserve(context("after-restart"))).rejects.toThrow(
      "response budget exhausted",
    );
  });

  it("uses generation as part of duplicate and budget identity", async () => {
    const { value } = await store();
    const first = await value.reserve(context("same"));
    await first.releaseUnused();
    await expect(value.reserve(context("same"))).rejects.toThrow("already complete");
    await expect(
      value.reserve(context("same", "22222222-2222-4222-8222-222222222222")),
    ).resolves.toMatchObject({ requestId: "same" });
  });

  it("rejects an image over the store cap without replacing the prior bytes", async () => {
    const { value, path } = await store({ cap: 500 });
    const first = await value.reserve(context("short"));
    await first.releaseUnused();
    const before = await readFile(path);
    await expect(value.reserve(context("x".repeat(400)))).rejects.toThrow("store is full");
    expect(await readFile(path)).toEqual(before);
  });
});
