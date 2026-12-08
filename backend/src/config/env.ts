import { z } from "zod";

const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().default(4000),
  MONGO_URI: z.string().default("mongodb://127.0.0.1:27017/spectrex"),
  JWT_SECRET: z.string().min(32, "JWT_SECRET must be at least 32 characters"),
  JWT_EXPIRES_IN: z.string().default("8h"),
  CORS_ORIGIN: z.string().default("http://localhost:5173"),
  QUARANTINE_DIR: z.string().default("/var/lib/spectre-x/quarantine"),
  MAX_UPLOAD_BYTES: z.coerce.number().int().positive().default(25 * 1024 * 1024),
});
export type Env = z.infer<typeof EnvSchema>;

export function loadEnv(src: NodeJS.ProcessEnv = process.env): Env {
  const parsed = EnvSchema.safeParse(src);
  if (!parsed.success) {
    // Fail closed: never boot with a missing/weak secret.
    throw new Error("Invalid environment: " + parsed.error.issues.map(i => `${i.path.join(".")}: ${i.message}`).join("; "));
  }
  return parsed.data;
}
