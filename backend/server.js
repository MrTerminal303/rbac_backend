require('dotenv').config();
const mongoose = require('mongoose');
const app = require('./app');
const { connectDatabase } = require('./db');

async function start() {
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET must contain at least 32 characters.');
  }

  // Connect before accepting local requests. Vercel imports app.js directly and
  // uses the lazy connection middleware in app.js instead of this local listener.
  await connectDatabase();
  const port = Number(process.env.PORT || 3001);
  const server = app.listen(port, () => console.log(`RBAC API listening on port ${port}`));

  const shutdown = async (signal) => {
    console.log(`${signal} received; closing server.`);
    server.close(async () => {
      await mongoose.disconnect();
      process.exit(0);
    });
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

start().catch((error) => {
  console.error('Startup failed:', error.message);
  process.exit(1);
});
