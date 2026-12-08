FROM node:26-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY api/package.json api/package-lock.json ./
RUN npm ci --omit=dev
COPY api/src ./src
COPY api/sql ./sql
COPY api/assets ./assets
COPY html/quality.css ./assets/quality.css
ENV NODE_ENV=production
EXPOSE 3000
USER node
CMD ["node", "src/server.js"]
