import type { Request, Response, NextFunction, RequestHandler } from "express";
import { ROLE_PERMISSIONS, type Permission } from "@spectre-x/shared";
import { verifyToken, type AuthClaims } from "../services/tokens";

declare module "express-serve-static-core" { interface Request { auth?: AuthClaims } }

export function requireAuth(secret: string): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const h = req.headers.authorization;
    if (!h || !h.startsWith("Bearer ")) return res.status(401).json({ error: "authentication_required" });
    try { req.auth = verifyToken(h.slice(7), secret); next(); }
    catch { res.status(401).json({ error: "invalid_token" }); }
  };
}

export function hasPermission(role: AuthClaims["role"] | undefined, perm: Permission): boolean {
  if (!role) return false;
  const perms = ROLE_PERMISSIONS[role] as readonly Permission[] | undefined;
  return !!perms && perms.includes(perm);
}

export function requirePermission(perm: Permission): RequestHandler {
  return (req, res, next) => {
    if (!req.auth) return res.status(401).json({ error: "authentication_required" });
    if (!hasPermission(req.auth.role, perm)) return res.status(403).json({ error: "forbidden", required: perm });
    next();
  };
}
