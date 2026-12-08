import express from "express";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import type { Env } from "./config/env";
import { authRouter } from "./routes/auth";
import { casesRouter } from "./routes/cases";
import { eventsRouter } from "./routes/events";
import { errorHandler, notFound } from "./middleware/errors";
import type { EventPipeline } from "./services/eventPipeline";

export function createApp(env: Env, pipeline: EventPipeline) {
  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use(cors({ origin: env.CORS_ORIGIN.split(","), credentials: false, methods: ["GET", "POST", "PATCH"] }));
  app.use(express.json({ limit: "1mb" }));
  app.use(rateLimit({ windowMs: 15 * 60_000, limit: env.NODE_ENV === "test" ? 10_000 : 600, standardHeaders: true, legacyHeaders: false }));
  const loginLimiter = rateLimit({ windowMs: 15 * 60_000, limit: env.NODE_ENV === "test" ? 10_000 : 10, standardHeaders: true, legacyHeaders: false });

  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));
  app.use("/api/auth/login", loginLimiter);
  app.use("/api/auth", authRouter(env));
  app.use("/api/cases", casesRouter(env));
  app.use("/api/events", eventsRouter(env, pipeline));

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
