import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Security headers for the frontend server (dev and preview).
// Strict CSP is used for the production build served by `vite preview`.
// The dev server needs a relaxed CSP so Vite hot reload keeps working.
const baseHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cache-Control": "no-store"
};

const strictCsp = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' http://localhost:5001",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'"
].join("; ");

const devCsp = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self' http://localhost:5001 ws://localhost:5174",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'"
].join("; ");

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    headers: { ...baseHeaders, "Content-Security-Policy": devCsp }
  },
  preview: {
    port: 5174,
    strictPort: true,
    headers: { ...baseHeaders, "Content-Security-Policy": strictCsp }
  }
});
