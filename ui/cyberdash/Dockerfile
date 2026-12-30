# Dashboard CyberDash (Next.js) in produzione, con l'output "standalone".
# Il browser parla solo con questo container; il backend resta sulla rete interna (CYBERDASH_API_URL).

# 1. Dipendenze (in cache finché package-lock.json non cambia)
FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# 2. Build: next/font scarica qui i font, a runtime non servono richieste esterne (RNF-4)
FROM node:24-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

# 3. Esecuzione: solo server.js e i file tracciati, utente senza privilegi
FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -q --spider http://127.0.0.1:3000/login || exit 1
CMD ["node", "server.js"]
