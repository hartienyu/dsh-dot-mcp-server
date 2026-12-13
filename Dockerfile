FROM node:22-alpine

WORKDIR /app

COPY package.json server.js ./
COPY lib ./lib

ENV HOST=0.0.0.0
ENV PORT=18795
ENV DATA_DIR=/data
ENV MCP_PATH=/mcp

VOLUME ["/data"]
EXPOSE 18795

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 18795) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
