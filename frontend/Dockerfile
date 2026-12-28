
# Stage 1: Build React frontend
FROM node:22-alpine AS builder

WORKDIR /app/frontend

COPY frontend/package.json ./

RUN npm install

COPY frontend/ ./

RUN npm run build


# Stage 2: Nginx production server
FROM nginx:alpine

# Remove default nginx configuration
RUN rm -f /etc/nginx/conf.d/default.conf

# Copy custom nginx configuration
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf

# Copy React production build
COPY --from=builder /app/frontend/dist /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
