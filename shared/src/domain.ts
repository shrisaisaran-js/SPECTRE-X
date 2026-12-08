import { z } from "zod";

export const ROLES = ["admin", "investigator", "analyst", "viewer"] as const;
export type Role = typeof ROLES[number];

export const PERMISSIONS = [
  "case:read","case:write","case:close","case:assign",
  "artifact:read","artifact:upload","event:read","event:ingest",
  "user:manage","audit:read",
] as const;
export type Permission = typeof PERMISSIONS[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  admin: PERMISSIONS,
  investigator: ["case:read","case:write","case:close","case:assign","artifact:read","artifact:upload","event:read","event:ingest","audit:read"],
  analyst: ["case:read","case:write","artifact:read","artifact:upload","event:read"],
  viewer: ["case:read","artifact:read","event:read"],
};

export const SEVERITIES = ["info","low","medium","high","critical"] as const;
export const CASE_STATUSES = ["open","investigating","contained","closed"] as const;

export const LoginSchema = z.object({ email: z.string().email().max(254), password: z.string().min(8).max(128) });
export const RegisterSchema = LoginSchema.extend({ displayName: z.string().min(1).max(80), role: z.enum(ROLES).optional() });

export const CreateCaseSchema = z.object({
  title: z.string().trim().min(3).max(160),
  description: z.string().trim().max(5000).default(""),
  severity: z.enum(SEVERITIES).default("medium"),
  investigator: z.string().max(80).optional(),
});
export const UpdateCaseSchema = z.object({
  title: z.string().trim().min(3).max(160),
  description: z.string().trim().max(5000),
  severity: z.enum(SEVERITIES),
  status: z.enum(CASE_STATUSES),
  investigator: z.string().max(80),
  artifactIds: z.array(z.string().uuid()),
}).partial().strict();
export const AssignSchema = z.object({ investigator: z.string().min(1).max(80) });
