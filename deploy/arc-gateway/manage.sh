#!/bin/bash
set -euo pipefail
case "${1:-}" in
 list) access=:ro; extra=() ;;
 register|rotate-token) access=; extra=(-i -v /etc/arc-oauth-gateway/db-key:/arc-key:ro) ;;
 grant|revoke|enable|disable|update|delete) access=; extra=(-v /etc/arc-oauth-gateway/db-key:/arc-key:ro) ;;
 *) echo 'Usage: manage.sh list | register | grant | revoke | enable | disable | update | delete | rotate-token' >&2; exit 2 ;;
esac
exec docker run --rm --network none --memory 128m --cpus .5 --user 100:101 --read-only --cap-drop ALL --security-opt no-new-privileges \
 -v /etc/arc-oauth-gateway/db-code:/gateway:ro \
 -v "better-remote-commander_relay-data:/data${access}" "${extra[@]}" \
 --entrypoint node brc-relay-local:2.0.18-session-ux-20261212 /gateway/manage.mjs "$@"
