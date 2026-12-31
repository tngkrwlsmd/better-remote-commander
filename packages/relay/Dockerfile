# BRC relay image (multi-stage, pnpm workspace, node 24 for node:sqlite)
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
RUN pnpm --filter brc-shared build
COPY packages/relay/src packages/relay/src
RUN pnpm --filter brc-relay build
# Reuse the frozen install store, without re-resolving the complete workspace.
RUN mkdir -p /out/packages/shared /out/packages/relay /out/packages/agent /out/deploy/arc-gateway \
 && cp package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc /out/ \
 && cp -a patches /out/ \
 && cp packages/shared/package.json /out/packages/shared/ \
 && cp packages/relay/package.json /out/packages/relay/ \
 && cp packages/agent/package.json /out/packages/agent/ \
 && cp deploy/arc-gateway/package.json /out/deploy/arc-gateway/ \
 && cd /out && pnpm install --prod --offline --frozen-lockfile --filter brc-relay... --config.confirmModulesPurge=false \
 && cp -a /src/packages/shared/dist packages/shared/ \
 && cp -a /src/packages/relay/dist packages/relay/ \
 && ln -s packages/relay/dist dist

FROM ${NODE_BASE_IMAGE}
ARG SOURCE_REVISION=unknown
ARG SOURCE_TREE=unknown
LABEL org.opencontainers.image.revision="${SOURCE_REVISION}" io.brc.source.tree="${SOURCE_TREE}"
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0 BRC_DB=/data/relay.sqlite
# rdp must keep uid 100 / gid 101 (existing /data volume owner). busybox >= 1.38.0-r13
# creates klogd with those IDs from its trigger when free, so upgrade busybox last.
RUN addgroup -S rdp && adduser -S rdp -G rdp && mkdir -p /data && chown rdp:rdp /data && apk upgrade --no-cache busybox
WORKDIR /app
COPY --from=build --chown=rdp:rdp /out .
USER rdp
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:3000/health >/dev/null 2>&1 || exit 1
CMD ["node", "dist/cli.js"]
