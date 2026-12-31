FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --no-audit
COPY . .
CMD ["node", "index.js"]
