import "dotenv/config";
import dns from "node:dns";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import { connectDB, sanitizeMongoError, validateMongoUri } from "./config/db.js";
import authRoutes from "./routes/auth.js";
import loanRoutes from "./routes/loans.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";

function isPlaceholderSecret(value) {
  const trimmed = value.trim();
  return /^(replace_with_|your_|changeme)/i.test(trimmed) || trimmed.includes("<") || trimmed.includes(">");
}

const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret || !jwtSecret.trim()) {
  console.error(
    "JWT_SECRET is missing. Set a strong random secret in root .env (Docker Compose) or Final-app/backend/.env (local)."
  );
  process.exit(1);
}
if (isPlaceholderSecret(jwtSecret)) {
  console.error("JWT_SECRET is still using a placeholder value. Replace it in .env with a real random secret.");
  process.exit(1);
}

try {
  validateMongoUri(process.env.MONGO_URI);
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

if (process.env.MONGO_URI.trim().toLowerCase().startsWith("mongodb+srv://")) {
  dns.setServers(["8.8.8.8", "8.8.4.4"]);
}

connectDB()
  .then(() => {
    app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
  })
  .catch((err) => {
    console.error("Database connection failed:", sanitizeMongoError(err.message));
    process.exit(1);
  });
