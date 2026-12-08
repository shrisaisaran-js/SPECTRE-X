import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app, env, bearer } from "./helpers";
import { hasPermission } from "../src/middleware/auth";
import { loadEnv } from "../src/config/env";

describe("authentication", () => {
  it("rejects requests with no token", async () => {
    expect((await request(app).get("/api/cases")).status).toBe(401);
  });
  it("rejects a garbage token", async () => {
    const r = await request(app).get("/api/cases").set("Authorization", "Bearer nope");
    expect(r.status).toBe(401);
  });
  it("rejects an alg=none forged token", async () => {
    const forged = jwt.sign({ sub: "x", email: "a@a.io", role: "admin" }, "", { algorithm: "none" } as jwt.SignOptions);
    expect((await request(app).get("/api/cases").set("Authorization", `Bearer ${forged}`)).status).toBe(401);
  });
  it("rejects a token signed with the wrong secret", async () => {
    const bad = jwt.sign({ sub: "x", email: "a@a.io", role: "admin" }, "w".repeat(40));
    expect((await request(app).get("/api/cases").set("Authorization", `Bearer ${bad}`)).status).toBe(401);
  });
  it("rejects an expired token", async () => {
    const old = jwt.sign({ sub: "x", email: "a@a.io", role: "admin" }, env.JWT_SECRET, { expiresIn: -10 });
    expect((await request(app).get("/api/cases").set("Authorization", `Bearer ${old}`)).status).toBe(401);
  });
  it("validates login input before touching the database", async () => {
    const r = await request(app).post("/api/auth/login").send({ email: "not-an-email", password: "short" });
    expect(r.status).toBe(400);
    expect(r.body.error).toBe("validation_failed");
  });
  it("does not allow open self-registration with a role", async () => {
    const r = await request(app).post("/api/auth/users").send({ email: "a@a.io", password: "longenough1", displayName: "x", role: "admin" });
    expect(r.status).toBe(401);
  });
  it("fails closed on a weak JWT secret", () => {
    expect(() => loadEnv({ JWT_SECRET: "short" } as NodeJS.ProcessEnv)).toThrow(/JWT_SECRET/);
  });
});

describe("RBAC", () => {
  it("viewer cannot create cases", async () => {
    const r = await request(app).post("/api/cases").set(bearer("viewer")).send({ title: "Phish case" });
    expect(r.status).toBe(403);
  });
  it("analyst cannot close or assign cases", async () => {
    expect((await request(app).post("/api/cases/CASE-ABCDEF12/close").set(bearer("analyst"))).status).toBe(403);
    expect((await request(app).post("/api/cases/CASE-ABCDEF12/assign").set(bearer("analyst")).send({ investigator: "x" })).status).toBe(403);
  });
  it("analyst cannot ingest telemetry; viewer cannot either", async () => {
    expect((await request(app).post("/api/events/ingest").set(bearer("analyst")).send({ events: [{}] })).status).toBe(403);
    expect((await request(app).post("/api/events/ingest").set(bearer("viewer")).send({ events: [{}] })).status).toBe(403);
  });
  it("only admin can create users", async () => {
    const body = { email: "n@n.io", password: "longenough1", displayName: "N" };
    expect((await request(app).post("/api/auth/users").set(bearer("investigator")).send(body)).status).toBe(403);
  });
  it("permission matrix is least-privilege", () => {
    expect(hasPermission("viewer", "case:write")).toBe(false);
    expect(hasPermission("analyst", "case:close")).toBe(false);
    expect(hasPermission("investigator", "case:close")).toBe(true);
    expect(hasPermission("investigator", "user:manage")).toBe(false);
    expect(hasPermission("admin", "user:manage")).toBe(true);
    expect(hasPermission(undefined, "case:read")).toBe(false);
    expect(hasPermission("hacker" as any, "case:read")).toBe(false);
  });
  it("rejects malformed case IDs (injection guard)", async () => {
    const r = await request(app).get("/api/cases/%7B%22%24ne%22%3Anull%7D").set(bearer("viewer"));
    expect(r.status).toBe(400);
  });
  it("rejects invalid case body", async () => {
    const r = await request(app).post("/api/cases").set(bearer("analyst")).send({ title: "x", severity: "apocalyptic" });
    expect(r.status).toBe(400);
  });
  it("PATCH rejects unknown fields (no mass assignment)", async () => {
    const r = await request(app).patch("/api/cases/CASE-ABCDEF12").set(bearer("analyst")).send({ createdBy: "evil" });
    expect(r.status).toBe(400);
  });
});

describe("security headers & errors", () => {
  it("sets helmet headers and hides x-powered-by", async () => {
    const r = await request(app).get("/api/health");
    expect(r.headers["x-powered-by"]).toBeUndefined();
    expect(r.headers["x-content-type-options"]).toBe("nosniff");
  });
  it("returns JSON 404 and handles malformed JSON without leaking internals", async () => {
    expect((await request(app).get("/nope")).body.error).toBe("not_found");
    const r = await request(app).post("/api/auth/login").set("Content-Type", "application/json").send("{bad");
    expect(r.status).toBe(400);
    expect(JSON.stringify(r.body)).not.toMatch(/at .*\.ts|node_modules/);
  });
});
