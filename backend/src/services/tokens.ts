import jwt from "jsonwebtoken";
import type { Role } from "@spectre-x/shared";

export interface AuthClaims { sub: string; email: string; role: Role }

export function signToken(claims: AuthClaims, secret: string, expiresIn: string): string {
  return jwt.sign(claims, secret, { algorithm: "HS256", expiresIn } as jwt.SignOptions);
}
export function verifyToken(token: string, secret: string): AuthClaims {
  // Pin the algorithm: rejects "alg: none" and algorithm-confusion tokens.
  const p = jwt.verify(token, secret, { algorithms: ["HS256"] }) as jwt.JwtPayload;
  return { sub: String(p.sub), email: String(p.email), role: p.role as Role };
}
