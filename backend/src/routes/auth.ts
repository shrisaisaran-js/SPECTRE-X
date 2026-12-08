import { Router } from "express";
import bcrypt from "bcryptjs";
import { LoginSchema, RegisterSchema } from "@spectre-x/shared";
import type { Env } from "../config/env";
import { User } from "../models";
import { validateBody } from "../middleware/errors";
import { requireAuth, requirePermission } from "../middleware/auth";
import { signToken } from "../services/tokens";
import { audit } from "../services/audit";

// Compared against when the user doesn't exist, so response time doesn't reveal valid emails.
const DUMMY_HASH = bcrypt.hashSync("dummy-password-for-timing", 12);

export function authRouter(env: Env) {
  const r = Router();

  r.post("/login", validateBody(LoginSchema), async (req, res, next) => {
    try {
      const { email, password } = req.body as { email: string; password: string };
      const user = await User.findOne({ email: String(email).toLowerCase() }).select("+passwordHash");
      const ok = await bcrypt.compare(password, user?.passwordHash ?? DUMMY_HASH);
      if (!user || !ok) { await audit(req, "auth.login", email, "denied"); return res.status(401).json({ error: "invalid_credentials" }); }
      const token = signToken({ sub: String(user._id), email: user.email, role: user.role as any }, env.JWT_SECRET, env.JWT_EXPIRES_IN);
      req.auth = { sub: String(user._id), email: user.email, role: user.role as any };
      await audit(req, "auth.login", user.email);
      res.json({ token, user: { email: user.email, displayName: user.displayName, role: user.role } });
    } catch (e) { next(e); }
  });

  // One-time bootstrap: only works while the user collection is empty.
  r.post("/bootstrap", validateBody(RegisterSchema), async (req, res, next) => {
    try {
      if ((await User.estimatedDocumentCount()) > 0) return res.status(409).json({ error: "already_initialized" });
      const { email, password, displayName } = req.body;
      const u = await User.create({ email, displayName, role: "admin", passwordHash: await bcrypt.hash(password, 12) });
      res.status(201).json({ email: u.email, role: u.role });
    } catch (e) { next(e); }
  });

  // Admin-only user creation (no open self-registration, no self-assigned roles).
  r.post("/users", requireAuth(env.JWT_SECRET), requirePermission("user:manage"), validateBody(RegisterSchema), async (req, res, next) => {
    try {
      const { email, password, displayName, role } = req.body;
      if (await User.exists({ email: String(email).toLowerCase() })) return res.status(409).json({ error: "email_in_use" });
      const u = await User.create({ email, displayName, role: role ?? "viewer", passwordHash: await bcrypt.hash(password, 12) });
      await audit(req, "user.create", u.email, "success", { role: u.role });
      res.status(201).json({ email: u.email, role: u.role });
    } catch (e) { next(e); }
  });

  r.get("/me", requireAuth(env.JWT_SECRET), (req, res) => res.json(req.auth));
  return r;
}
