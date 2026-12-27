FROM node:24-alpine

ENV NODE_ENV=production
WORKDIR /app

# Zero runtime dependencies: nothing to install, nothing to audit in node_modules.
COPY package.json ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts

RUN mkdir -p /data && chown -R node:node /data /app
USER node

ENV DATABASE_PATH=/data/chainwatch.db
VOLUME ["/data"]
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1

CMD ["node", "src/server.js"]
