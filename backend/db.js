const mongoose = require('mongoose');

let connectionPromise = null;

async function connectDatabase() {
  // Reuse an already-open connection in local development, tests, and warm Vercel instances.
  if (mongoose.connection.readyState === 1) return mongoose.connection;

  const uri = process.env.MONGODB_URI;
  if (!uri) throw new Error('MONGODB_URI is required.');

  if (!connectionPromise) {
    connectionPromise = mongoose.connect(uri, {
      maxPoolSize: Number(process.env.MONGODB_MAX_POOL_SIZE || 5),
      minPoolSize: 0,
      serverSelectionTimeoutMS: 10000,
      connectTimeoutMS: 10000,
      socketTimeoutMS: 45000,
    }).catch((error) => {
      // Permit a later request to retry after a failed initial connection.
      connectionPromise = null;
      throw error;
    });
  }

  await connectionPromise;
  return mongoose.connection;
}

mongoose.connection.on('disconnected', () => {
  connectionPromise = null;
});

module.exports = { connectDatabase };
