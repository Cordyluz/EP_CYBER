FROM node:20-alpine

WORKDIR /app

COPY lab/package.json lab/tsconfig.json ./
RUN npm install

COPY lab/server.ts ./server.ts
COPY lab/index.html ./index.html
COPY poc/pwnd.js ./expected-pwnd.js

ARG CDN_SERVICE_PATH
COPY ${CDN_SERVICE_PATH} ./cdn.service.ts

EXPOSE 8080
CMD ["npm", "start"]
