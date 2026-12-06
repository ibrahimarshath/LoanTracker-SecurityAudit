FROM node:22-alpine

WORKDIR /app/Final-app/backend

# Satisfy the local file:../.. reference in package-lock.json without copying repo root files.
RUN echo '{"name":"loan-tracker-security-audit","version":"1.0.0"}' > /app/package.json

COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && rm -f /app/package.json node_modules/loan-tracker-security-audit

COPY . .

RUN chown -R node:node /app/Final-app/backend
USER node

EXPOSE 5001

CMD ["npm", "start"]
