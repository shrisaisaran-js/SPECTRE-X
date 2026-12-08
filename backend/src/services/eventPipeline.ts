import { randomUUID } from "node:crypto";
import { RawEventSchema, NormalizedEventSchema, type NormalizedEvent } from "@spectre-x/shared";

export interface EventStore { insertMany(events: NormalizedEvent[]): Promise<void> }
export interface EventPublisher { publish(channel: string, payload: unknown): void }
export interface IngestResult { accepted: NormalizedEvent[]; rejected: { index: number; reason: string }[]; duplicates: number }

/**
 * Single ingestion path for ALL telemetry (replay, eBPF, userspace, pcap, memory).
 * Mode is DERIVED from source here, never trusted from the sender, so replay
 * data can never be relabelled as live.
 */
export function normalizeEvent(input: unknown): NormalizedEvent {
  const raw = RawEventSchema.parse(input);
  const eventId = raw.eventId ?? randomUUID();
  return NormalizedEventSchema.parse({
    ...raw,
    eventId,
    mode: raw.source === "replay" ? "REPLAY" : "LIVE",
    evidenceId: `EV-${eventId}`,
  });
}

export class EventPipeline {
  private seen = new Set<string>();
  constructor(private store: EventStore, private pub?: EventPublisher) {}

  async ingest(inputs: unknown[]): Promise<IngestResult> {
    const accepted: NormalizedEvent[] = [];
    const rejected: IngestResult["rejected"] = [];
    let duplicates = 0;
    inputs.forEach((inp, index) => {
      try {
        const ev = normalizeEvent(inp);
        if (this.seen.has(ev.eventId)) { duplicates++; return; }
        this.seen.add(ev.eventId); accepted.push(ev);
      } catch (e) { rejected.push({ index, reason: e instanceof Error ? e.message.slice(0, 200) : "invalid" }); }
    });
    if (accepted.length) {
      await this.store.insertMany(accepted);
      for (const ev of accepted) this.pub?.publish("events", ev);
    }
    return { accepted, rejected, duplicates };
  }
}
