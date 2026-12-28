
FROM node:22-alpine

WORKDIR /app

# Backend package dependencies
COPY backend/package.json ./backend/package.json

WORKDIR /app/backend

RUN npm install --include=dev

# Backend source code
COPY backend/ ./

# Shared database and root source files
WORKDIR /app

COPY database/ ./database/
COPY src/ ./src/

WORKDIR /app/backend

ENV NODE_ENV=production
ENV PORT=3002

EXPOSE 3002

CMD ["npm", "start"]
