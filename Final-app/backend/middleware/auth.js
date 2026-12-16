import jwt from "jsonwebtoken";
import { readSecret } from "../config/secrets.js";

// The signing secret is read from /run/secrets/jwt_secret (Docker) or JWT_SECRET env (local/CI).
function getSecret() {
  const secret = readSecret("jwt_secret", "JWT_SECRET");
  if (!secret) {
    throw new Error("JWT_SECRET is not set");
  }
  return secret;
}

export function signToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, getSecret(), {
    algorithm: "HS256",
    expiresIn: "1h"
  });
}

function extractCookie(req, name) {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, bearerToken] = header.split(" ");
  const token = (scheme === "Bearer" && bearerToken) ? bearerToken : extractCookie(req, "token");

  if (!token) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  try {
    const decoded = jwt.verify(token, getSecret(), { algorithms: ["HS256"] });
    req.user = { id: decoded.id, email: decoded.email };
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}
