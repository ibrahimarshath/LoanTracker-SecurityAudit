import "dotenv/config";
import dns from "node:dns";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import { connectDB, sanitizeMongoError, validateMongoUri } from "./config/db.js";
import { readSecret } from "./config/secrets.js";
import authRoutes from "./routes/auth.js";
import loanRoutes from "./routes/loans.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";

function isPlaceholderSecret(value) {
  const trimmed = value.trim();
  return /^(replace_with_|your_|changeme)/i.test(trimmed) || trimmed.includes("<") || trimmed.includes(">");
}

const jwtSecret = readSecret("jwt_secret", "JWT_SECRET");
if (!jwtSecret) {
  console.error(
    "JWT_SECRET is missing. Provide /run/secrets/jwt_secret (Docker Compose) or JWT_SECRET in .env (local)."
  );
  process.exit(1);
}
if (isPlaceholderSecret(jwtSecret)) {
  console.error("JWT_SECRET is still using a placeholder value. Replace it with a real random secret.");
  process.exit(1);
}

const mongoUri = readSecret("mongo_uri", "MONGO_URI");
try {
  validateMongoUri(mongoUri);
} catch (err) {
  console.error("Invalid database configuration:", err.message);
  process.exit(1);
}

const app = express();
app.set("trust proxy", 1);

app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5174", credentials: true }));
app.use(express.json({ limit: "10kb" }));

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

app.use("/api/auth", authRoutes);
app.use("/api/loans", loanRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

const PORT = process.env.PORT || 5001;

// Prefer system/AWS VPC-provided DNS resolver (.2 in VPC); allow explicit opt-in override only if needed locally.
const customDnsServers = (process.env.DNS_SERVERS || "")
  .split(",")
  .map((entry) => entry.trim())
  .filter(Boolean);
if (customDnsServers.length > 0 && mongoUri.toLowerCase().startsWith("mongodb+srv://")) {
  dns.setServers(customDnsServers);
}

connectDB()
  .then(() => {
    app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
  })
  .catch((err) => {
    console.error("Database connection failed:", sanitizeMongoError(err.message));
    process.exit(1);
  });
