FROM node:22-slim
WORKDIR /app
COPY package.json ./
COPY shared ./shared
COPY backend ./backend
RUN npm install --no-audit --no-fund
USER node
CMD ["npm", "-w", "backend", "run", "start"]
