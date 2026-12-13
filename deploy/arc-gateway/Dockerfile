ARG BRC_BASE_IMAGE=brc-relay-local:2.0.18-session-ux-20261212
FROM ${BRC_BASE_IMAGE}
COPY --chown=rdp:rdp arc-relay.mjs mcp.mjs reverse-hub.mjs status-snapshot.mjs android-tools.json /app/arc-relay/
RUN node --check /app/arc-relay/arc-relay.mjs && node --check /app/arc-relay/mcp.mjs && node --check /app/arc-relay/reverse-hub.mjs
ENTRYPOINT ["node","/app/arc-relay/arc-relay.mjs"]
