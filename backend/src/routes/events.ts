import { Router } from "express";
import { z } from "zod";
import { EVENT_TYPES, EVENT_SOURCES } from "@spectre-x/shared";
import type { Env } from "../config/env";
import { EventModel } from "../models";
import { requireAuth, requirePermission } from "../middleware/auth";
import { validateBody } from "../middleware/errors";
import type { EventPipeline } from "../services/eventPipeline";
import { audit } from "../services/audit";

const IngestBody = z.object({ events: z.array(z.unknown()).min(1).max(1000) });
const Query = z.object({
  caseId: z.string().max(40).optional(), hostId: z.string().max(100).optional(),
  eventType: z.enum(EVENT_TYPES).optional(), source: z.enum(EVENT_SOURCES).optional(),
  limit: z.coerce.number().int().min(1).max(1000).default(200),
});

export function eventsRouter(env: Env, pipeline: EventPipeline) {
  const r = Router();
  r.use(requireAuth(env.JWT_SECRET));

  r.post("/ingest", requirePermission("event:ingest"), validateBody(IngestBody), async (req, res, next) => {
    try {
      const result = await pipeline.ingest(req.body.events);
      await audit(req, "event.ingest", "events", "success", { accepted: result.accepted.length, rejected: result.rejected.length, duplicates: result.duplicates });
      res.status(202).json({ accepted: result.accepted.length, rejected: result.rejected, duplicates: result.duplicates });
    } catch (e) { next(e); }
  });

  r.get("/", requirePermission("event:read"), async (req, res, next) => {
    try {
      const q = Query.safeParse(req.query);
      if (!q.success) return res.status(400).json({ error: "validation_failed" });
      const { limit, ...filters } = q.data; // all values are schema-validated primitives: no operator injection
      res.json(await EventModel.find(filters).sort({ timestamp: 1 }).limit(limit).lean());
    } catch (e) { next(e); }
  });
  return r;
}
