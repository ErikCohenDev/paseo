import type { Logger } from "pino";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  runtimeConstructor: vi.fn(function RuntimeConstructor() {}),
  spawnContainedOmp: vi.fn(),
  pinnedSpawner: vi.fn(),
  createContainedOmpSpawner: vi.fn(() => mocks.pinnedSpawner),
}));

vi.mock("./cli-runtime.js", () => ({ OmpCliRuntime: mocks.runtimeConstructor }));
vi.mock("../../containment/launcher.js", () => ({
  spawnContainedOmp: mocks.spawnContainedOmp,
  createContainedOmpSpawner: mocks.createContainedOmpSpawner,
}));

import { createOmpRuntime } from "./agent.js";

describe("OMP provider containment wiring", () => {
  beforeEach(() => {
    mocks.runtimeConstructor.mockClear();
    mocks.createContainedOmpSpawner.mockClear();
  });

  it("installs the whole-process containment launcher on every production runtime", () => {
    const logger = {} as Logger;
    createOmpRuntime(logger, undefined);

    expect(mocks.runtimeConstructor).toHaveBeenCalledOnce();
    expect(mocks.runtimeConstructor).toHaveBeenCalledWith(
      expect.objectContaining({
        command: ["omp"],
        logger,
        spawnProcess: mocks.spawnContainedOmp,
      }),
    );
  });

  it("pins installed containment controls into the runtime spawner", () => {
    const logger = {} as Logger;
    const environment = {
      PASEO_OMP_CONTAINMENT_LAUNCHER: "/installed/paseo-contained-session",
    };

    createOmpRuntime(logger, undefined, environment);

    expect(mocks.createContainedOmpSpawner).toHaveBeenCalledWith(environment);
    expect(mocks.runtimeConstructor).toHaveBeenCalledWith(
      expect.objectContaining({ spawnProcess: mocks.pinnedSpawner }),
    );
  });
});
