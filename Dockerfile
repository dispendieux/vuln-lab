# VULN-07 : image non épinglée et ancienne, conteneur exécuté en root.
FROM node:18
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
EXPOSE 3000
CMD ["node", "src/server.js"]
