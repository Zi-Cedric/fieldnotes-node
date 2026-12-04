FROM node:20-alpine
WORKDIR /app
COPY package.json server.js config.json index.html ./
EXPOSE 3000
CMD ["node", "server.js"]
