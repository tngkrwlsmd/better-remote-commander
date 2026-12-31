# Standalone ARC image built from the same locked workspace, not a BRC runtime image.
ARG NODE_BASE_IMAGE=node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
FROM ${NODE_BASE_IMAGE} AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NODE_OPTIONS=--max-old-space-size=320
RUN corepack enable
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc tsconfig.base.json ./
COPY patches/ patches/
COPY packages/shared/package.json packages/shared/tsconfig.json packages/shared/
COPY packages/relay/package.json packages/relay/tsconfig.json packages/relay/
COPY packages/agent/package.json packages/agent/
COPY deploy/arc-gateway/package.json deploy/arc-gateway/
RUN pnpm install --frozen-lockfile --filter brc-relay... --filter brc-arc-relay... --config.confirmModulesPurge=false
COPY packages/shared/src packages/shared/src
COPY packages/relay/src packages/relay/src
RUN pnpm --filter brc-shared build && pnpm --filter brc-relay build
COPY deploy/arc-gateway/arc-relay.mjs deploy/arc-gateway/mcp.mjs deploy/arc-gateway/reverse-hub.mjs deploy/arc-gateway/status-snapshot.mjs deploy/arc-gateway/audit.mjs deploy/arc-gateway/access-db.mjs deploy/arc-gateway/android-tools.json deploy/arc-gateway/
RUN mkdir -p /out/packages/shared /out/packages/relay /out/packages/agent /out/deploy/arc-gateway \
 && cp package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc /out/ \
 && cp -a patches /out/ \
 && cp packages/shared/package.json /out/packages/shared/ \
 && cp packages/relay/package.json /out/packages/relay/ \
 && cp packages/agent/package.json /out/packages/agent/ \
 && cp deploy/arc-gateway/package.json /out/deploy/arc-gateway/ \
 && cd /out && pnpm install --prod --offline --frozen-lockfile --filter brc-arc-relay... --filter brc-relay... --config.confirmModulesPurge=false \
 && cp -a /src/packages/relay/dist packages/relay/ \
 && cp -a /src/packages/shared/dist packages/shared/ \
 && cp /src/deploy/arc-gateway/*.mjs /src/deploy/arc-gateway/android-tools.json deploy/arc-gateway/ \
 && ln -s deploy/arc-gateway arc-relay
FROM ${NODE_BASE_IMAGE}
ARG SOURCE_REVISION=unknown
ARG SOURCE_TREE=unknown
LABEL org.opencontainers.image.revision="${SOURCE_REVISION}" io.brc.source.tree="${SOURCE_TREE}"
ENV NODE_ENV=production
# rdp must keep uid 100 / gid 101 (state tmpfs owner). busybox >= 1.38.0-r13
# creates klogd with those IDs from its trigger when free, so upgrade busybox last.
RUN addgroup -S rdp && adduser -S rdp -G rdp && apk upgrade --no-cache busybox
WORKDIR /app
COPY --from=build --chown=rdp:rdp /out/ .
WORKDIR /app/arc-relay
USER rdp
RUN node --check arc-relay.mjs && node --check mcp.mjs && node --check reverse-hub.mjs && node --input-type=module -e "import 'brc-shared/maintenance'; import 'brc-shared/oauth-access'; import 'ws'"
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s CMD node -e "fetch('http://127.0.0.1:8889/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node","/app/arc-relay/arc-relay.mjs"]
