import { describe, it, expect, beforeEach } from "vitest";
import request from "supertest";
import { normalizeEvent, EventPipeline } from "../src/services/eventPipeline";
import { NormalizedEventSchema } from "@spectre-x/shared";
import { app, bearer, validEvent, stored, published } from "./helpers";

describe("event normalization", () => {
  it("replay source is always labelled mode=REPLAY", () => {
    const e = normalizeEvent(validEvent({ source: "replay" }));
    expect(e.source).toBe("replay"); expect(e.mode).toBe("REPLAY");
  });
  it("ebpf source is always LIVE, never REPLAY", () => {
    const e = normalizeEvent(validEvent({ source: "ebpf" }));
    expect(e.mode).toBe("LIVE");
  });
  it("ignores a sender-supplied mode (replay can't masquerade as live)", () => {
    const e = normalizeEvent({ ...validEvent({ source: "replay" }), mode: "LIVE" });
    expect(e.mode).toBe("REPLAY");
  });
  it("schema rejects replay+LIVE and ebpf+REPLAY combinations", () => {
    const base = { ...normalizeEvent(validEvent()) };
    expect(NormalizedEventSchema.safeParse({ ...base, source: "replay", mode: "LIVE" }).success).toBe(false);
    expect(NormalizedEventSchema.safeParse({ ...base, source: "ebpf", mode: "REPLAY" }).success).toBe(false);
  });
  it("assigns eventId and evidenceId", () => {
    const e = normalizeEvent(validEvent());
    expect(e.eventId).toMatch(/[0-9a-f-]{36}/); expect(e.evidenceId).toBe(`EV-${e.eventId}`);
  });
  it("rejects unknown event types and bad timestamps", () => {
    expect(() => normalizeEvent(validEvent({ eventType: "ROOTKIT_LOAD" }))).toThrow();
    expect(() => normalizeEvent(validEvent({ timestamp: "yesterday" }))).toThrow();
  });
  it("covers every required event type", () => {
    for (const t of ["PROCESS_CREATE","PROCESS_EXIT","FILE_CREATE","FILE_WRITE","FILE_DELETE","DNS_QUERY","NETWORK_CONNECT","MODULE_LOAD","SYSCALL","REGISTRY_CHANGE","PRIVILEGE_CHANGE"])
      expect(() => normalizeEvent(validEvent({ eventType: t }))).not.toThrow();
  });
});

describe("EventPipeline", () => {
  it("accepts good events, reports bad ones, drops duplicates", async () => {
    const out: unknown[] = [];
    const p = new EventPipeline({ insertMany: async (e) => { out.push(...e); } });
    const r = await p.ingest([validEvent({ eventId: "a" }), validEvent({ eventId: "a" }), { garbage: true }]);
    expect(r.accepted).toHaveLength(1); expect(r.duplicates).toBe(1);
    expect(r.rejected).toEqual([expect.objectContaining({ index: 2 })]);
    expect(out).toHaveLength(1);
  });
});

describe("POST /api/events/ingest", () => {
  beforeEach(() => { stored.length = 0; published.length = 0; });
  it("investigator can ingest; events are stored and broadcast", async () => {
    const r = await request(app).post("/api/events/ingest").set(bearer("investigator"))
      .send({ events: [validEvent({ eventId: "http-1" }), { bad: 1 }] });
    expect(r.status).toBe(202);
    expect(r.body.accepted).toBe(1); expect(r.body.rejected).toHaveLength(1);
    expect(stored).toHaveLength(1); expect(published).toHaveLength(1);
    expect(stored[0].mode).toBe("REPLAY");
  });
  it("caps batch size", async () => {
    const r = await request(app).post("/api/events/ingest").set(bearer("investigator")).send({ events: Array(1001).fill(validEvent()) });
    expect(r.status).toBe(400);
  });
});
