import jwt from "jsonwebtoken";

// The signing secret is read from the environment (backend/.env), never hardcoded.
function getSecret() {
  const secret = process.env.JWT_SECRET;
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

export function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");

  if (scheme !== "Bearer" || !token) {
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
