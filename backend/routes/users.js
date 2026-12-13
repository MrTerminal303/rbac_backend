const express = require('express');
const bcrypt = require('bcryptjs');
const User = require('../models/User');
const Role = require('../models/Role');
const { authenticate, requirePermission } = require('../middleware/auth');
const { missingPermissions, isLastSuperAdmin } = require('../utils/rbac');
const {
  fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
  escapeRegex, pageMeta, userView, roleSummary, validateQueryKeys,
} = require('../utils/http');

const router = express.Router();
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
const USER_SORT_FIELDS = ['fullName', 'email', 'createdAt', 'lastLoginAt'];

router.use(authenticate);

async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: 'deleted' } }).populate('roles')
    : null;
  if (!user) return fail(res, 404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
  req.targetUser = user;
  return next();
}

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, 'ROLE_NOT_FOUND', 'Không tìm thấy vai trò.');
  req.targetRole = role;
  return next();
}

router.get('/', requirePermission('users:read'), async (req, res) => {
  const query = req.query;
  const details = [];
  validateQueryKeys(query, ['q', 'status', 'roleId', 'sort', 'page', 'limit'], details);
  const { page, limit } = parsePaging(query, details);
  const sort = parseSort(query.sort || '-createdAt', USER_SORT_FIELDS, details, { createdAt: -1 });
  if (query.status && !['active', 'locked'].includes(query.status)) {
    details.push(detail('status', 'INVALID_VALUE', 'status phải là active hoặc locked.'));
  }
  if (query.roleId && !isObjectId(query.roleId)) {
    details.push(detail('roleId', 'INVALID_VALUE', 'roleId không phải ObjectId hợp lệ.'));
  }
  const search = typeof query.q === 'string' ? query.q.trim() : '';
  if (query.q !== undefined && search.length > 0 && search.length < 2) {
    details.push(detail('q', 'TOO_SHORT', 'q phải có ít nhất 2 ký tự.'));
  }
  if (details.length) return fail(res, 400, 'INVALID_QUERY_PARAMETER', 'Tham số truy vấn không hợp lệ.', details);

  const filter = { status: query.status || { $ne: 'deleted' } };
  if (query.roleId) filter.roles = query.roleId;
  if (search.length >= 2) {
    const regex = { $regex: escapeRegex(search), $options: 'i' };
    filter.$or = [{ fullName: regex }, { email: regex }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate('roles'),
    User.countDocuments(filter),
  ]);
  return res.status(200).json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

router.post('/', requirePermission('users:create'), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ['email', 'fullName', 'phone', 'password', 'roleIds']);
  if (typeof body.password !== 'string' || !body.password) {
    details.push(detail('password', 'REQUIRED', 'Mật khẩu không được để trống.'));
  } else if (!PASSWORD_RE.test(body.password)) {
    details.push(detail('password', 'WEAK_PASSWORD', 'Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt.'));
  }
  if (body.roleIds !== undefined && (!Array.isArray(body.roleIds) || body.roleIds.some((id) => !isObjectId(id)))) {
    details.push(detail('roleIds', 'INVALID_VALUE', 'roleIds phải là mảng ObjectId hợp lệ.'));
  }
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);

  const roleIds = [...new Set(body.roleIds || [])];
  let roles = [];
  if (roleIds.length) {
    if (!req.permissions.has('roles:assign')) return fail(res, 403, 'FORBIDDEN', 'Gán vai trò khi tạo người dùng cần quyền roles:assign.');
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) return fail(res, 400, 'ROLE_NOT_FOUND', 'Có role không tồn tại trong roleIds.');
    const missing = missingPermissions(roles.flatMap((role) => role.permissions), req.permissions);
    if (missing.length) return fail(res, 403, 'PRIVILEGE_ESCALATION', `Không thể gán vai trò có quyền vượt quá quyền của bạn: ${missing.join(', ')}.`);
  } else {
    const member = await Role.findOne({ code: 'member' });
    if (!member) return fail(res, 500, 'INTERNAL_ERROR', 'Thiếu vai trò member trong dữ liệu seed.');
    roles = [member];
  }

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : body.email;
  if (email && await User.exists({ email })) return fail(res, 409, 'EMAIL_ALREADY_EXISTS', 'Email đã được sử dụng.');

  const user = await User.create({
    email,
    fullName: typeof body.fullName === 'string' ? body.fullName.trim() : body.fullName,
    phone: typeof body.phone === 'string' && !body.phone.trim() ? null : (body.phone ?? null),
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((role) => role._id),
  });
  await user.populate('roles');
  return res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

router.get('/:userId/roles', requirePermission('users:read'), loadUser, (req, res) => {
  const roles = req.targetUser.roles.map(roleSummary);
  return res.status(200).json({ data: roles, meta: { totalItems: roles.length } });
});

router.put('/:userId/roles/:roleId', requirePermission('roles:assign'), loadUser, loadRole, async (req, res) => {
  const missing = missingPermissions(req.targetRole.permissions, req.permissions);
  if (missing.length) return fail(res, 403, 'PRIVILEGE_ESCALATION', `Không thể gán role '${req.targetRole.code}' vì bạn không có quyền: ${missing.join(', ')}.`);
  await User.updateOne({ _id: req.targetUser._id }, { $addToSet: { roles: req.targetRole._id } });
  return res.status(204).end();
});

router.delete('/:userId/roles/:roleId', requirePermission('roles:assign'), loadUser, loadRole, async (req, res) => {
  const isSelf = String(req.targetUser._id) === String(req.user._id);
  const currentlyAssigned = req.targetUser.roles.some((role) => String(role._id) === String(req.targetRole._id));
  if (isSelf && currentlyAssigned) return fail(res, 403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự gỡ vai trò của chính mình.');
  const missing = missingPermissions(req.targetRole.permissions, req.permissions);
  if (missing.length) return fail(res, 403, 'PRIVILEGE_ESCALATION', `Không thể gỡ role '${req.targetRole.code}' vì bạn không có quyền: ${missing.join(', ')}.`);
  if (req.targetRole.code === 'super-admin' && await isLastSuperAdmin(req.targetUser)) {
    return fail(res, 409, 'LAST_SUPER_ADMIN', 'Không thể gỡ vai trò super-admin của người dùng super-admin active cuối cùng.');
  }
  await User.updateOne({ _id: req.targetUser._id }, { $pull: { roles: req.targetRole._id } });
  return res.status(204).end();
});

router.get('/:userId', requirePermission('users:read'), loadUser, (req, res) => {
  return res.status(200).json(userView(req.targetUser));
});

router.patch('/:userId', requirePermission('users:update'), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ['fullName', 'phone', 'email', 'status']);
  if (Object.keys(body).length === 0) details.push(detail('_body', 'REQUIRED', 'Cần gửi ít nhất một trường để cập nhật.'));
  if (body.status !== undefined && !['active', 'locked'].includes(body.status)) {
    details.push(detail('status', 'INVALID_VALUE', 'status chỉ nhận active hoặc locked.'));
  }
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);

  const target = req.targetUser;
  if (body.status === 'locked' && String(target._id) === String(req.user._id)) {
    return fail(res, 403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự khóa tài khoản của chính mình.');
  }
  if (body.status === 'locked' && target.status === 'active' && await isLastSuperAdmin(target)) {
    return fail(res, 409, 'LAST_SUPER_ADMIN', 'Hệ thống phải luôn còn ít nhất một super-admin active.');
  }
  if (body.email !== undefined) {
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : body.email;
    if (await User.exists({ email, _id: { $ne: target._id } })) {
      return fail(res, 409, 'EMAIL_ALREADY_EXISTS', 'Email đã được sử dụng.');
    }
    target.email = email;
  }
  for (const key of ['fullName', 'phone', 'status']) {
    if (key in body) {
      target[key] = key === 'phone' && typeof body[key] === 'string' && !body[key].trim()
        ? null
        : (key === 'fullName' && typeof body[key] === 'string' ? body[key].trim() : body[key]);
    }
  }
  await target.save();
  await target.populate('roles');
  return res.status(200).json(userView(target));
});

router.delete('/:userId', requirePermission('users:delete'), loadUser, async (req, res) => {
  const target = req.targetUser;
  if (String(target._id) === String(req.user._id)) {
    return fail(res, 403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự xóa tài khoản của chính mình.');
  }
  if (await isLastSuperAdmin(target)) {
    return fail(res, 409, 'LAST_SUPER_ADMIN', 'Hệ thống phải luôn còn ít nhất một super-admin active.');
  }
  target.status = 'deleted';
  await target.save();
  return res.status(204).end();
});

module.exports = router;
