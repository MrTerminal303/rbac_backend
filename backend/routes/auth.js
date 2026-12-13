const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { authenticate } = require('../middleware/auth');
const { fail, detail, userView } = require('../utils/http');

const router = express.Router();
const ACCESS_TTL = Number(process.env.ACCESS_TOKEN_TTL || 3600);
const LOGIN_FIELDS = ['grantType', 'email', 'password'];

router.post('/auth/tokens', async (req, res) => {
  const body = req.body || {};
  const details = [];
  for (const key of Object.keys(body)) {
    if (!LOGIN_FIELDS.includes(key)) details.push(detail(key, 'FIELD_NOT_ALLOWED', `Trường '${key}' không được phép gửi lên.`));
  }
  if (body.grantType !== 'password') details.push(detail('grantType', 'UNSUPPORTED', "grantType phải là 'password'."));
  if (typeof body.email !== 'string' || !body.email.trim()) details.push(detail('email', 'REQUIRED', 'Thiếu email.'));
  if (typeof body.password !== 'string' || !body.password) details.push(detail('password', 'REQUIRED', 'Thiếu mật khẩu.'));
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);

  const email = body.email.trim().toLowerCase();
  const user = await User.findOne({ email, status: { $ne: 'deleted' } }).select('+passwordHash');
  const validPassword = user ? await bcrypt.compare(body.password, user.passwordHash) : false;
  if (!validPassword) return fail(res, 401, 'INVALID_CREDENTIALS', 'Email hoặc mật khẩu không đúng.');
  if (user.status === 'locked') return fail(res, 403, 'ACCOUNT_LOCKED', 'Tài khoản đã bị khóa.');

  user.lastLoginAt = new Date();
  await user.save();
  const accessToken = jwt.sign({ sub: String(user._id) }, process.env.JWT_SECRET, { expiresIn: ACCESS_TTL });
  res.set('Cache-Control', 'no-store');
  return res.status(200).json({ tokenType: 'Bearer', accessToken, expiresIn: ACCESS_TTL });
});

router.get('/me', authenticate, (req, res) => {
  return res.status(200).json({ ...userView(req.user), permissions: [...req.permissions].sort() });
});

module.exports = router;
