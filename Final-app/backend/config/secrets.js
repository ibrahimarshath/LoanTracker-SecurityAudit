import fs from "node:fs";

/**
 * Resolve a runtime secret from Docker Compose's mounted /run/secrets file first,
 * falling back to an environment variable for local development and CI execution.
 */
export function readSecret(secretName, envVarName) {
  let secretPath = null;
  if (secretName === "jwt_secret") {
    secretPath = "/run/secrets/jwt_secret";
  } else if (secretName === "mongo_uri") {
    secretPath = "/run/secrets/mongo_uri";
  }

  if (secretPath && fs.existsSync(secretPath)) {
    const value = fs.readFileSync(secretPath, "utf8").trim();
    if (value) {
      return value;
    }
  }

  const envValue = envVarName ? process.env[envVarName] : undefined;
  return typeof envValue === "string" ? envValue.trim() : "";
}
