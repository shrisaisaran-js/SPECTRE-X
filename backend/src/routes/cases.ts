import { Router } from "express";
import { randomBytes } from "node:crypto";
import { CreateCaseSchema, UpdateCaseSchema, AssignSchema } from "@spectre-x/shared";
import type { Env } from "../config/env";
import { Case } from "../models";
import { validateBody } from "../middleware/errors";
import { requireAuth, requirePermission } from "../middleware/auth";
import { audit } from "../services/audit";

const CASE_ID = /^CASE-[0-9A-F]{8}$/;

export function casesRouter(env: Env) {
  const r = Router();
  r.use(requireAuth(env.JWT_SECRET));

  r.get("/", requirePermission("case:read"), async (_req, res, next) => {
    try { res.json(await Case.find().sort({ createdAt: -1 }).limit(200).lean()); } catch (e) { next(e); }
  });

  r.post("/", requirePermission("case:write"), validateBody(CreateCaseSchema), async (req, res, next) => {
    try {
      const c = await Case.create({ ...req.body, caseId: "CASE-" + randomBytes(4).toString("hex").toUpperCase(), createdBy: req.auth!.email });
      await audit(req, "case.create", c.caseId);
      res.status(201).json(c);
    } catch (e) { next(e); }
  });

  r.param("id", (req, res, next, id) => (CASE_ID.test(id) ? next() : res.status(400).json({ error: "invalid_case_id" })));

  r.get("/:id", requirePermission("case:read"), async (req, res, next) => {
    try {
      const c = await Case.findOne({ caseId: req.params.id }).lean();
      c ? res.json(c) : res.status(404).json({ error: "not_found" });
    } catch (e) { next(e); }
  });

  r.patch("/:id", requirePermission("case:write"), validateBody(UpdateCaseSchema), async (req, res, next) => {
    try {
      // Status transition to "closed" must go through /close (separate permission + audit).
      if (req.body.status === "closed") return res.status(400).json({ error: "use_close_endpoint" });
      const c = await Case.findOneAndUpdate({ caseId: req.params.id, status: { $ne: "closed" } }, { $set: req.body }, { new: true }).lean();
      if (!c) return res.status(404).json({ error: "not_found_or_closed" });
      await audit(req, "case.update", c.caseId, "success", { fields: Object.keys(req.body) });
      res.json(c);
    } catch (e) { next(e); }
  });

  r.post("/:id/assign", requirePermission("case:assign"), validateBody(AssignSchema), async (req, res, next) => {
    try {
      const c = await Case.findOneAndUpdate({ caseId: req.params.id, status: { $ne: "closed" } }, { $set: { investigator: req.body.investigator } }, { new: true }).lean();
      if (!c) return res.status(404).json({ error: "not_found_or_closed" });
      await audit(req, "case.assign", c.caseId, "success", { investigator: req.body.investigator });
      res.json(c);
    } catch (e) { next(e); }
  });

  r.post("/:id/close", requirePermission("case:close"), async (req, res, next) => {
    try {
      const c = await Case.findOneAndUpdate({ caseId: req.params.id }, { $set: { status: "closed", closedAt: new Date() } }, { new: true }).lean();
      if (!c) return res.status(404).json({ error: "not_found" });
      await audit(req, "case.close", c.caseId);
      res.json(c);
    } catch (e) { next(e); }
  });
  return r;
}
