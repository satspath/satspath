FROM docker.io/node:24-alpine
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8353 DATA_DIR=/data
COPY package.json package-lock.json ./
COPY vendor ./vendor
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY public ./public
RUN mkdir /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 8353
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8353/health || exit 1
CMD ["node", "src/index.mjs"]
