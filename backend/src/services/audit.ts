import type { Request } from "express";
import { AuditLog } from "../models";

export async function audit(req: Request, action: string, resource: string, outcome: "success" | "denied" | "error" = "success", detail?: unknown) {
  try {
    await AuditLog.create({ actor: req.auth?.email ?? "anonymous", role: req.auth?.role, action, resource, outcome, ip: req.ip, detail });
  } catch (e) { console.error("[audit] write failed", (e as Error).message); } // audit failure must not crash the request
}
