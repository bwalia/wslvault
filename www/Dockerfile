# WSLVault marketing site as a Node server (blog + contact form need one).
# Build: docker build -t wslvault-www www/
# Run:   docker run -p 3000:3000 -e OPSAPI_NAMESPACE=wslvault -e REVALIDATE_SECRET=... wslvault-www
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG NEXT_PUBLIC_SITE_VERSION=dev
ARG NEXT_PUBLIC_SITE_SHA=
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY --from=build /app/public ./public
USER node
EXPOSE 3000
CMD ["node", "server.js"]
