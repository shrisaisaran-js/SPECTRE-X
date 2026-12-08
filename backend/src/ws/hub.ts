import type { Server as HttpServer, IncomingMessage } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import { verifyToken } from "../services/tokens";
import { hasPermission } from "../middleware/auth";
import type { EventPublisher } from "../services/eventPipeline";

/** Authenticated WebSocket hub. JWT travels in Sec-WebSocket-Protocol ("bearer, <jwt>"), keeping it out of URLs and logs. */
export class WsHub implements EventPublisher {
  private wss?: WebSocketServer;
  attach(server: HttpServer, secret: string) {
    this.wss = new WebSocketServer({
      server, path: "/ws", maxPayload: 64 * 1024,
      verifyClient: (info: { req: IncomingMessage }, cb: (ok: boolean, code?: number, msg?: string) => void) => {
        try {
          const proto = String(info.req.headers["sec-websocket-protocol"] ?? "").split(",").map(s => s.trim());
          const claims = verifyToken(proto[1] ?? "", secret);
          if (!hasPermission(claims.role, "event:read")) return cb(false, 403, "forbidden");
          cb(true);
        } catch { cb(false, 401, "unauthorized"); }
      },
      handleProtocols: (protocols) => (protocols.has("bearer") ? "bearer" : false),
    });
  }
  publish(channel: string, payload: unknown) {
    if (!this.wss) return;
    const msg = JSON.stringify({ channel, payload });
    for (const c of this.wss.clients) if (c.readyState === WebSocket.OPEN) c.send(msg);
  }
  close() { this.wss?.close(); }
}
