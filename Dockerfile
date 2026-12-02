# NetPulse AI (by Zytron) — Lightweight Linux Cloud Worker + Next.js Backend
# Pre-installs real Nmap & Wireshark (tshark) for zero-install public target & PCAP analysis.

FROM node:22-bookworm-slim AS base

# Install real nmap and tshark (Wireshark CLI) in a lightweight Debian slim layer
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      nmap \
      tshark \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

FROM base AS deps
COPY package.json package-lock.json ./
RUN npm ci

FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM base AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

COPY --from=builder /app/public ./public
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/companion ./companion

EXPOSE 3000

CMD ["npm", "run", "start"]
