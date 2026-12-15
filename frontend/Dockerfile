FROM node:22-alpine AS builder
WORKDIR /app

ARG VITE_VOICE_BFF_URL=""
ENV VITE_VOICE_BFF_URL=${VITE_VOICE_BFF_URL}

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

FROM nginx:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]