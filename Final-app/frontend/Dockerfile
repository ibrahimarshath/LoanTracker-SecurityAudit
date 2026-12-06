FROM node:22-alpine AS build

WORKDIR /app/Final-app/frontend

# Satisfy the local file:../.. reference in package-lock.json without copying repo root files.
RUN echo '{"name":"loan-tracker-security-audit","version":"1.0.0"}' > /app/package.json

COPY package*.json ./
RUN npm ci --no-audit --no-fund \
    && rm -f /app/package.json node_modules/loan-tracker-security-audit

COPY . .

ARG VITE_API_BASE_URL=/api
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine

COPY --from=build /app/Final-app/frontend/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
