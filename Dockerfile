FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY server.js ./server.js
COPY public ./public
RUN mkdir -p /app/data/uploads
ENV NODE_ENV=production
ENV HOST=0.0.0.0
EXPOSE 3000
CMD ["node", "server.js"]
