import jwt from "jsonwebtoken";

// NOTE (baseline): synthetic classroom value used for the secret-detection exercise.
// It is NOT a real credential.
const jwtSecret = "FAKE_CLASSROOM_SECRET";

export function signToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, jwtSecret, {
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
    const decoded = jwt.verify(token, jwtSecret);
    req.user = { id: decoded.id, email: decoded.email };
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}
