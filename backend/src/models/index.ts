import { Schema, model } from "mongoose";
import { ROLES, SEVERITIES, CASE_STATUSES, EVENT_TYPES, EVENT_SOURCES, EVENT_MODES } from "@spectre-x/shared";

const userSchema = new Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  displayName: { type: String, required: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ROLES, default: "viewer" },
}, { timestamps: true });

const caseSchema = new Schema({
  caseId: { type: String, required: true, unique: true, index: true },
  title: { type: String, required: true },
  description: { type: String, default: "" },
  status: { type: String, enum: CASE_STATUSES, default: "open" },
  severity: { type: String, enum: SEVERITIES, default: "medium" },
  investigator: { type: String, default: "" },
  artifactIds: { type: [String], default: [] },
  createdBy: { type: String, required: true },
  closedAt: { type: Date },
}, { timestamps: true });

const eventSchema = new Schema({
  eventId: { type: String, required: true, unique: true },
  timestamp: { type: Date, required: true, index: true },
  source: { type: String, enum: EVENT_SOURCES, required: true },
  mode: { type: String, enum: EVENT_MODES, required: true },
  eventType: { type: String, enum: EVENT_TYPES, required: true },
  hostId: { type: String, required: true, index: true },
  processId: Number, parentProcessId: { type: Number, default: null },
  processName: String, executable: String, commandLine: String, user: String,
  action: String, target: String, metadata: { type: Schema.Types.Mixed, default: {} },
  evidenceId: { type: String, index: true }, caseId: { type: String, index: true },
});

const auditSchema = new Schema({
  at: { type: Date, default: Date.now, index: true },
  actor: String, role: String, action: { type: String, required: true },
  resource: String, outcome: { type: String, enum: ["success", "denied", "error"], default: "success" },
  ip: String, detail: Schema.Types.Mixed,
});

export const User = model("User", userSchema);
export const Case = model("Case", caseSchema);
export const EventModel = model("Event", eventSchema);
export const AuditLog = model("AuditLog", auditSchema);
