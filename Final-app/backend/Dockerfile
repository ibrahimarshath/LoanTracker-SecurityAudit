FROM node:22-alpine AS build

WORKDIR /app/Final-app/backend

# Satisfy the local file:../.. reference in package-lock.json without copying repo root files.
RUN echo '{"name":"loan-tracker-security-audit","version":"1.0.0"}' > /app/package.json

COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && rm -f /app/package.json node_modules/loan-tracker-security-audit

FROM node:22-alpine

WORKDIR /app/Final-app/backend

RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /opt/yarn*

COPY --from=build /app/Final-app/backend/node_modules ./node_modules
COPY . .

RUN chown -R node:node /app/Final-app/backend
USER node

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:5001/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
