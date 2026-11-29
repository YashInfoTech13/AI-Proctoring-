# ProctorX — no npm install step: the app has zero dependencies.
FROM node:22-alpine
ENV NODE_ENV=production PORT=8080 DATA_DIR=/data
WORKDIR /app
COPY --chown=root:root server.js runner.js package.json ./
COPY --chown=root:root lib ./lib
COPY --chown=root:root public ./public
COPY --chown=root:root scripts ./scripts
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "--no-warnings", "server.js"]
