FROM node:22-alpine AS builder
WORKDIR /app

ARG VITE_VOICE_BFF_WS_URL
ENV VITE_VOICE_BFF_WS_URL=${VITE_VOICE_BFF_WS_URL}

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npx tsc --noEmit && npm run build

FROM nginx:1.27-alpine AS runtime
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]