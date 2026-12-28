# MCPMark's filesystem server (BEN-002), at the version MCPMark cd45b7f pins
# (src/agents/base_agent.py: @modelcontextprotocol/server-filesystem@2025.12.18),
# installed from the committed package-lock.json. The runner starts it with
# `docker run --network none --user <uid>:<gid>` and the task's state at /work,
# which is the one directory it serves.
FROM node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d
WORKDIR /opt/server
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
ENTRYPOINT ["node", "/opt/server/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"]
