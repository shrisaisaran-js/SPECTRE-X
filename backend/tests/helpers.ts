import mongoose from "mongoose";
import { loadEnv } from "../src/config/env";
import { createApp } from "../src/app";
import { EventPipeline } from "../src/services/eventPipeline";
import { signToken } from "../src/services/tokens";
import type { NormalizedEvent, Role } from "@spectre-x/shared";

mongoose.set("bufferCommands", false); // no DB in unit tests: fail fast instead of hanging

export const env = loadEnv({ NODE_ENV: "test", JWT_SECRET: "t".repeat(40) } as NodeJS.ProcessEnv);
export const stored: NormalizedEvent[] = [];
export const published: unknown[] = [];
export const pipeline = new EventPipeline(
  { insertMany: async (e) => { stored.push(...e); } },
  { publish: (_c, p) => { published.push(p); } },
);
export const app = createApp(env, pipeline);
export const tokenFor = (role: Role) => signToken({ sub: "u1", email: `${role}@t.io`, role }, env.JWT_SECRET, "1h");
export const bearer = (role: Role) => ({ Authorization: `Bearer ${tokenFor(role)}` });

export const validEvent = (over: Record<string, unknown> = {}) => ({
  timestamp: "2026-01-01T00:00:00.000Z", source: "replay", eventType: "PROCESS_CREATE", hostId: "host-1",
  processId: 100, parentProcessId: 1, processName: "bash", action: "exec", ...over,
});
