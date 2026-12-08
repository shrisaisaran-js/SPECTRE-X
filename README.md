# SPECTRE-X
AI-Powered Phishing Investigation Lab with Kernel-Aware Endpoint Forensics (defensive DFIR platform).

## Build status (honest)
| Phase | Status |
|---|---|
| 1 Foundation (monorepo, shared Zod schemas, JWT, RBAC, cases, normalized events, WS, security middleware, Docker) | **Done, 28 unit/API tests passing** |
| 2+ Artifact pipeline, replay, correlation, forensics, ATT&CK, hunting, eBPF, AI, frontend ... | Not started |

### Phase 1 verification
- Verified: `tsc --noEmit` clean; `npm test` → 28 passing (auth, alg=none/expired/wrong-secret JWT rejection, RBAC matrix, validation, mass-assignment guard, event normalization, replay-vs-live invariant, dedup).
- **Not live-tested:** MongoDB persistence (no mongod in the build sandbox), the WebSocket hub, Docker build. Run them in your environment.
- Frontend not scaffolded yet.

## Run
```
cp backend/.env.example backend/.env   # set JWT_SECRET (openssl rand -hex 32)
npm install && npm test
docker compose -f docker/docker-compose.yml up --build
curl -X POST localhost:4000/api/auth/bootstrap -H 'content-type: application/json' \
  -d '{"email":"admin@lab.local","password":"a-long-password","displayName":"Admin"}'
```

## Key design rules
- `mode` is **derived from `source`** in the ingest pipeline; replay data can never be labelled live.
- No open registration; first-run bootstrap creates the admin, then admins create users.
- Artifacts never auto-execute; replay mode is the default investigation path.
