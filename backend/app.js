const express = require('express');
const cors = require('cors');
const { fail, detail } = require('./utils/http');
const { connectDatabase } = require('./db');

const app = express();
const defaultOrigins = process.env.NODE_ENV === 'production'
  ? ''
  : 'http://127.0.0.1:5500,http://localhost:5500';
const allowedOrigins = (process.env.CORS_ORIGINS ?? defaultOrigins)
  .split(',').map((origin) => origin.trim()).filter(Boolean);

app.disable('x-powered-by');
app.use(cors({
  origin: (origin, callback) => callback(null, !origin || allowedOrigins.includes(origin)),
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Authorization', 'Content-Type', 'X-Request-Id'],
  exposedHeaders: ['Location'],
  maxAge: 600,
}));
app.use(express.json({ limit: '100kb', strict: true }));

// Liveness endpoint: confirms the Function is running without exposing database details.
app.get('/health', (req, res) => res.status(200).json({ status: 'ok' }));

// Readiness endpoint: verifies the API can establish its database connection.
app.get('/ready', async (req, res, next) => {
  try {
    await connectDatabase();
    return res.status(200).json({ status: 'ready', database: 'connected' });
  } catch (error) {
    return next(error);
  }
});

// Connect on demand before application API routes. The helper reuses a warm connection.
app.use('/api', async (req, res, next) => {
  try {
    await connectDatabase();
    return next();
  } catch (error) {
    return next(error);
  }
});

app.use('/api/v1', require('./routes/auth'));
app.use('/api/v1/users', require('./routes/users'));
app.use('/api/v1/roles', require('./routes/roles'));
app.use('/api/v1/permissions', require('./routes/permissions'));

app.use((req, res) => fail(res, 404, 'ENDPOINT_NOT_FOUND', `Không có endpoint ${req.method} ${req.path}.`));

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error?.type === 'entity.parse.failed') {
    return fail(res, 400, 'MALFORMED_JSON', 'Body không phải JSON hợp lệ.');
  }
  if (error?.type === 'entity.too.large') {
    return fail(res, 400, 'VALIDATION_ERROR', 'Body vượt quá giới hạn 100KB.', [detail('_body', 'TOO_LARGE', 'Body vượt quá giới hạn 100KB.')]);
  }
  if (error?.name === 'ValidationError') {
    const details = Object.values(error.errors).map((item) => detail(
      item.path,
      item.kind === 'required' ? 'REQUIRED' : 'INVALID_VALUE',
      item.message,
    ));
    return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);
  }
  if (error?.code === 11000) {
    if (error.keyPattern?.email || error.keyValue?.email) {
      return fail(res, 409, 'EMAIL_ALREADY_EXISTS', 'Email đã được sử dụng.');
    }
    if (error.keyPattern?.code || error.keyValue?.code) {
      return fail(res, 409, 'ROLE_CODE_EXISTS', 'Mã vai trò đã được sử dụng.');
    }
    return fail(res, 409, 'CONFLICT', 'Dữ liệu bị trùng.');
  }
  if (error?.name === 'CastError') {
    return fail(res, 404, 'USER_NOT_FOUND', 'Không tìm thấy tài nguyên.');
  }
  console.error(error);
  return fail(res, 500, 'INTERNAL_ERROR', 'Đã có lỗi phía server. Vui lòng thử lại sau.');
});

module.exports = app;
