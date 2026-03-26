FROM node:20-bookworm-slim

ENV NODE_ENV=production

WORKDIR /app

COPY --chown=node:node package.json ./package.json
COPY --chown=node:node src ./src

USER node

EXPOSE 8080

CMD ["node", "src/index.js"]
