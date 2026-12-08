# LiveMCPBench 36a51a1's 69 verified servers (BEN-002; ruling 2 on #259), each
# at the version resolve.py pinned: the newest release before the suite's
# commit date, or the version its all_config.json names. npm servers come from
# the committed package-lock.json (`npm ci`, with the packages' install
# scripts, which fetch playwright's browsers, ripgrep and native modules);
# each Python server gets a venv of its own from py/<server>.txt, every
# package pinned by hash (a git source by its commit). `livemcp-server
# <name>` runs one server as all_config.json does. The runner starts it with
# --user <uid>:<gid>, the attempt's copy of annotated_data at /root, and the
# egress proxy as its only way out.
FROM node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS node
FROM ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 AS uv
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=uv /uv /usr/local/bin/uv
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates build-essential \
 && rm -rf /var/lib/apt/lists/*

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/livemcp/browsers \
    UV_PYTHON_INSTALL_DIR=/opt/livemcp/python \
    UV_NO_CACHE=1 \
    npm_config_update_notifier=false
WORKDIR /opt/livemcp
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force \
 && node_modules/.bin/playwright install-deps chromium \
 && rm -rf /var/lib/apt/lists/*
# What the Python servers' native packages build against: pycairo (okppt).
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libcairo2-dev \
 && rm -rf /var/lib/apt/lists/*
COPY py/ py/
COPY servers.json install.py livemcp-server ./
RUN python3 -I install.py && chmod 755 livemcp-server \
 && ln -s /opt/livemcp/livemcp-server /usr/local/bin/livemcp-server \
 && mkdir -p /LiveMCPBench && ln -s /root /LiveMCPBench/annotated_data \
 && chmod 755 /root

# Node's own fetch honours HTTP(S)_PROXY only with NODE_USE_ENV_PROXY.
ENV HOME=/tmp/home PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NODE_USE_ENV_PROXY=1
WORKDIR /LiveMCPBench
