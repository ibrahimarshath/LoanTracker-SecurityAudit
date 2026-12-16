import mongoose from "mongoose";
import { readSecret } from "./secrets.js";

const PLACEHOLDER_URI_PATTERN = /<(username|password|cluster)>|replace_with_/i;

/**
 * Strip embedded credentials or full URIs from error messages before logging.
 */
export function sanitizeMongoError(message) {
  return String(message || "Unknown database error").replace(
    /mongodb(\+srv)?:\/\/[^\s]+/gi,
    "mongodb$1://<redacted>"
  );
}

/**
 * Validate that MONGO_URI is present, uses a supported scheme, and has no template placeholders.
 */
export function validateMongoUri(uri) {
  if (!uri || typeof uri !== "string" || !uri.trim()) {
    throw new Error(
      "MONGO_URI is missing. Set a valid MongoDB URI in root .env (Docker Compose) or Final-app/backend/.env (local)."
    );
  }

  const trimmed = uri.trim();
  if (!/^mongodb(\+srv)?:\/\//i.test(trimmed)) {
    throw new Error("MONGO_URI is malformed. Expected a URI starting with mongodb:// or mongodb+srv://.");
  }

  if (PLACEHOLDER_URI_PATTERN.test(trimmed)) {
    throw new Error(
      "MONGO_URI contains placeholder values (such as <cluster>, <username>, or <password>). Replace them in .env with your real MongoDB URI."
    );
  }

  const afterScheme = trimmed.replace(/^mongodb(?:\+srv)?:\/\//i, "");
  const authority = afterScheme.split(/[/?]/)[0];
  const atIndex = authority.lastIndexOf("@");
  const hostPart = atIndex >= 0 ? authority.slice(atIndex + 1) : authority;

  if (!hostPart || hostPart.includes("<") || hostPart.includes(">") || /\s/.test(hostPart)) {
    throw new Error("MONGO_URI has a missing or invalid cluster hostname.");
  }
}

export async function connectDB() {
  const mongoUri = readSecret("mongo_uri", "MONGO_URI");
  validateMongoUri(mongoUri);
  // DB_NAME keeps the final app's data separate from the initial app's data
  const options = process.env.DB_NAME ? { dbName: process.env.DB_NAME } : {};
  await mongoose.connect(mongoUri, options);
  console.log("MongoDB connected");
}
