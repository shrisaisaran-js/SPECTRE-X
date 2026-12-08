import "node:process";
import { createServer } from "node:http";
import mongoose from "mongoose";
import { loadEnv } from "./config/env";
import { createApp } from "./app";
import { EventPipeline } from "./services/eventPipeline";
import { EventModel } from "./models";
import { WsHub } from "./ws/hub";

const env = loadEnv();
const hub = new WsHub();
const pipeline = new EventPipeline({ insertMany: async (evs) => { await EventModel.insertMany(evs.map(e => ({ ...e, timestamp: new Date(e.timestamp) })), { ordered: false }); } }, hub);
const server = createServer(createApp(env, pipeline));
hub.attach(server, env.JWT_SECRET);

await mongoose.connect(env.MONGO_URI);
server.listen(env.PORT, () => console.log(`[spectre-x] backend listening on :${env.PORT}`));
const shutdown = async () => { hub.close(); server.close(); await mongoose.disconnect(); process.exit(0); };
process.on("SIGINT", shutdown); process.on("SIGTERM", shutdown);
