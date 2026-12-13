const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { fail } = require('../utils/http');

async function authenticate(req, res, next) {
  const match = (req.get('Authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (!match) return fail(res, 401, 'UNAUTHENTICATED', 'Thiếu access token. Gửi header Authorization: Bearer <token>.');

  let payload;
  try {
    payload = jwt.verify(match[1], process.env.JWT_SECRET);
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return fail(res, 401, 'TOKEN_EXPIRED', 'Access token đã hết hạn. Vui lòng đăng nhập lại.');
    }
    return fail(res, 401, 'INVALID_TOKEN', 'Access token không hợp lệ.');
  }

  if (!payload || typeof payload.sub !== 'string') {
    return fail(res, 401, 'INVALID_TOKEN', 'Access token không hợp lệ.');
  }

  const user = await User.findById(payload.sub).populate('roles');
  if (!user || user.status === 'deleted') {
    return fail(res, 401, 'INVALID_TOKEN', 'Phiên đăng nhập không còn hiệu lực.');
  }
  if (user.status === 'locked') {
    return fail(res, 403, 'ACCOUNT_LOCKED', 'Tài khoản đã bị khóa.');
  }

  // BR-07: tra quyền từ MongoDB ở mọi request, không nhúng permissions vào JWT.
  req.user = user;
  req.permissions = new Set(user.roles.filter(Boolean).flatMap((role) => role.permissions || []));
  return next();
}

function requirePermission(...codes) {
  return (req, res, next) => {
    const missing = codes.filter((code) => !req.permissions?.has(code));
    if (missing.length) {
      return fail(res, 403, 'FORBIDDEN', `Bạn không có quyền thực hiện thao tác này (cần: ${missing.join(', ')}).`);
    }
    return next();
  };
}

module.exports = { authenticate, requirePermission };
