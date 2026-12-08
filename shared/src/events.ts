import { z } from "zod";

export const EVENT_TYPES = [
  "PROCESS_CREATE","PROCESS_EXIT","FILE_CREATE","FILE_WRITE","FILE_DELETE",
  "DNS_QUERY","NETWORK_CONNECT","MODULE_LOAD","SYSCALL","REGISTRY_CHANGE","PRIVILEGE_CHANGE",
] as const;
export type EventType = typeof EVENT_TYPES[number];

/** Telemetry provenance. Replay data must never be presented as live. */
export const EVENT_SOURCES = ["replay", "ebpf", "userspace", "pcap", "memory"] as const;
export const EVENT_MODES = ["REPLAY", "LIVE"] as const;
export const MODE_LABEL: Record<(typeof EVENT_SOURCES)[number], string> = {
  replay: "MODE: REPLAY", ebpf: "LIVE / eBPF", userspace: "LIVE / USERSPACE", pcap: "PCAP", memory: "MEMORY",
};

export const NormalizedEventSchema = z.object({
  eventId: z.string().min(1),
  timestamp: z.string().datetime(),
  source: z.enum(EVENT_SOURCES),
  mode: z.enum(EVENT_MODES),
  eventType: z.enum(EVENT_TYPES),
  hostId: z.string().min(1),
  processId: z.number().int().nonnegative(),
  parentProcessId: z.number().int().nonnegative().nullable(),
  processName: z.string(),
  executable: z.string().optional(),
  commandLine: z.string().optional(),
  user: z.string().optional(),
  action: z.string(),
  target: z.string().optional(),
  metadata: z.record(z.unknown()).default({}),
  evidenceId: z.string().optional(),
  caseId: z.string().optional(),
}).superRefine((e, ctx) => {
  // Hard invariant: replay source <=> REPLAY mode.
  if ((e.source === "replay") !== (e.mode === "REPLAY")) {
    ctx.addIssue({ code: "custom", message: "source 'replay' must have mode 'REPLAY' (and only replay)", path: ["mode"] });
  }
});
export type NormalizedEvent = z.infer<typeof NormalizedEventSchema>;

/** Ingest shape: eventId/evidenceId may be assigned by the pipeline. */
export const RawEventSchema = z.object({
  eventId: z.string().optional(),
  timestamp: z.string().datetime(),
  source: z.enum(EVENT_SOURCES),
  eventType: z.enum(EVENT_TYPES),
  hostId: z.string().min(1),
  processId: z.number().int().nonnegative(),
  parentProcessId: z.number().int().nonnegative().nullable().default(null),
  processName: z.string(),
  executable: z.string().optional(),
  commandLine: z.string().optional(),
  user: z.string().optional(),
  action: z.string(),
  target: z.string().optional(),
  metadata: z.record(z.unknown()).default({}),
  caseId: z.string().optional(),
});
export type RawEvent = z.infer<typeof RawEventSchema>;
