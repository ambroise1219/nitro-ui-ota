# Control Plane image: Node runs the server, Bun runs migrations and provisioning scripts.
FROM oven/bun:1.4.5 AS bun

FROM node:22-bookworm-slim
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /app
COPY . .
RUN bun install --frozen-lockfile \
 && bun run --filter @ota/protocol build \
 && bun run --filter @ota/security build \
 && bun run --filter @ota/storage build \
 && bun run --filter @ota/attestation build \
 && bun run --filter @ota/nitroui-adapter build \
 && bun run --filter @ota/control-plane build \
 && install -d -m 0700 -o node -g node /var/lib/ota/artifacts
# The filesystem store refuses an artifact root that is not owner-only (0700); a new named volume copies this mode.
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080
USER node
EXPOSE 8080
CMD ["node", "apps/control-plane/dist/index.js"]
