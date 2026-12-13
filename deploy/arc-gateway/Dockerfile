# Standalone ARC image built from the same locked workspace, not a BRC runtime image.
ARG NODE_BASE_IMAGE=node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
FROM ${NODE_BASE_IMAGE} AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NODE_OPTIONS=--max-old-space-size=320
RUN corepack enable
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/tsconfig.json packages/shared/
COPY packages/relay/package.json packages/relay/
COPY packages/agent/package.json packages/agent/
COPY deploy/arc-gateway/package.json deploy/arc-gateway/
RUN pnpm install --frozen-lockfile --filter brc-arc-relay... --config.confirmModulesPurge=false
COPY packages/shared/src packages/shared/src
COPY deploy/arc-gateway/arc-relay.mjs deploy/arc-gateway/mcp.mjs deploy/arc-gateway/reverse-hub.mjs deploy/arc-gateway/status-snapshot.mjs deploy/arc-gateway/android-tools.json deploy/arc-gateway/
RUN pnpm --filter brc-shared build && pnpm --filter brc-arc-relay --prod deploy --legacy /out
FROM ${NODE_BASE_IMAGE}
ARG SOURCE_REVISION=unknown
ARG SOURCE_TREE=unknown
LABEL org.opencontainers.image.revision="${SOURCE_REVISION}" io.brc.source.tree="${SOURCE_TREE}"
ENV NODE_ENV=production
RUN addgroup -S rdp && adduser -S rdp -G rdp
WORKDIR /app/arc-relay
COPY --from=build --chown=rdp:rdp /out/ .
USER rdp
RUN node --check arc-relay.mjs && node --check mcp.mjs && node --check reverse-hub.mjs && node --input-type=module -e "import 'brc-shared/maintenance'; import 'brc-shared/oauth-access'; import 'ws'"
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s CMD node -e "fetch('http://127.0.0.1:8889/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node","/app/arc-relay/arc-relay.mjs"]
