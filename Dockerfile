# HeatMap 360 web app (upload API, results pages, .mhtml results, case review PDF). The bot does NOT run here: it runs on the admin's desktop as a
# GitHub Actions self-hosted runner job in hm-360-data. Its matching code (bot/) is copied in because "Are we affected?"
# reuses the same KEV and CVE version checks. Settings and the GitHub token come from Container Apps env vars
# and secret refs at run time, never from the image.
#
# Two stages: npm installs the packages in "deps", and the final image gets only the installed packages. The final image
# has npm, npx and corepack removed (the app never calls them, and the npm CLI carries its own vulnerable packages), and
# takes the Debian security fixes the base image is still missing.
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

FROM node:22-bookworm-slim
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
ENV NODE_ENV=production PORT=3460 HM360_BIND=0.0.0.0
WORKDIR /app
COPY package.json package-lock.json ./
COPY --from=deps /app/node_modules ./node_modules
COPY server ./server
COPY bot ./bot
COPY public ./public
COPY client ./client
USER node
EXPOSE 3460
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:3460/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server/index.mjs"]
