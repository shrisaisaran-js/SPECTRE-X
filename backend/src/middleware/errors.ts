import type { ErrorRequestHandler, RequestHandler } from "express";
import { ZodError, type ZodTypeAny } from "zod";

export const validateBody = (schema: ZodTypeAny): RequestHandler => (req, res, next) => {
  const r = schema.safeParse(req.body);
  if (!r.success) return res.status(400).json({ error: "validation_failed", issues: r.error.issues.map(i => ({ path: i.path.join("."), message: i.message })) });
  req.body = r.data;
  next();
};

export const notFound: RequestHandler = (_req, res) => res.status(404).json({ error: "not_found" });

// Secure error handling: never leak stack traces or internals to the client.
export const errorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
  if (err instanceof ZodError) return res.status(400).json({ error: "validation_failed" });
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "payload_too_large" });
  if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "malformed_json" });
  console.error("[error]", err?.message ?? err);
  res.status(500).json({ error: "internal_error" });
};
