const express = require('express');
const Role = require('../models/Role');
const User = require('../models/User');
const Permission = require('../models/Permission');
const { authenticate, requirePermission } = require('../middleware/auth');
const { missingPermissions } = require('../utils/rbac');
const {
  fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
  escapeRegex, pageMeta, roleView, validateQueryKeys,
} = require('../utils/http');

const router = express.Router();
const ROLE_CODE_RE = /^[a-z][a-z0-9-]{2,49}$/;

router.use(authenticate);

async function loadRole(req, res, next) {
  const role = isObjectId(req.params.roleId) ? await Role.findById(req.params.roleId) : null;
  if (!role) return fail(res, 404, 'ROLE_NOT_FOUND', 'Không tìm thấy vai trò.');
  req.targetRole = role;
  return next();
}

async function countUsers(roleId) {
  return User.countDocuments({ roles: roleId, status: { $ne: 'deleted' } });
}

async function validatePermissionList(permissions) {
  if (!Array.isArray(permissions) || !permissions.every((permission) => typeof permission === 'string')) {
    return {
      status: 400,
      code: 'VALIDATION_ERROR',
      message: 'Dữ liệu đầu vào không hợp lệ.',
      details: [detail('permissions', 'INVALID_TYPE', 'permissions phải là mảng mã quyền.')],
    };
  }
  const unique = [...new Set(permissions)];
  const known = new Set((await Permission.find({ code: { $in: unique } }).select('code')).map((item) => item.code));
  const unknown = unique.filter((code) => !known.has(code));
  if (unknown.length) {
    return {
      status: 400,
      code: 'PERMISSION_NOT_FOUND',
      message: 'Danh sách chứa mã quyền không tồn tại.',
      details: unknown.map((code) => detail('permissions', 'NOT_FOUND', `Quyền '${code}' không tồn tại.`)),
    };
  }
  return { permissions: unique };
}

router.get('/', requirePermission('roles:read'), async (req, res) => {
  const query = req.query;
  const details = [];
  validateQueryKeys(query, ['q', 'page', 'limit', 'sort'], details);
  const { page, limit } = parsePaging(query, details);
  const sort = parseSort(query.sort || 'name', ['name', 'code', 'createdAt'], details, { name: 1 });
  const search = typeof query.q === 'string' ? query.q.trim() : '';
  if (query.q !== undefined && search.length > 0 && search.length < 2) {
    details.push(detail('q', 'TOO_SHORT', 'q phải có ít nhất 2 ký tự.'));
  }
  if (details.length) return fail(res, 400, 'INVALID_QUERY_PARAMETER', 'Tham số truy vấn không hợp lệ.', details);

  const filter = {};
  if (search.length >= 2) {
    const regex = { $regex: escapeRegex(search), $options: 'i' };
    filter.$or = [{ name: regex }, { code: regex }];
  }
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const data = await Promise.all(roles.map(async (role) => roleView(role, await countUsers(role._id))));
  return res.status(200).json({ data, meta: pageMeta(page, limit, totalItems) });
});

router.post('/', requirePermission('roles:create'), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ['code', 'name', 'description', 'permissions']);
  if (typeof body.code !== 'string' || !ROLE_CODE_RE.test(body.code.trim())) {
    details.push(detail('code', 'INVALID_VALUE', 'Mã role phải khớp ^[a-z][a-z0-9-]{2,49}$.'));
  }
  if (typeof body.name !== 'string' || body.name.trim().length < 2 || body.name.trim().length > 100) {
    details.push(detail('name', 'INVALID_VALUE', 'Tên role phải có 2-100 ký tự.'));
  }
  if (body.description !== undefined && body.description !== null && typeof body.description !== 'string') {
    details.push(detail('description', 'INVALID_TYPE', 'description phải là chuỗi hoặc null.'));
  }
  if (body.permissions !== undefined && (!Array.isArray(body.permissions) || !body.permissions.every((item) => typeof item === 'string'))) {
    details.push(detail('permissions', 'INVALID_TYPE', 'permissions phải là mảng mã quyền.'));
  }
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);

  const code = body.code.trim().toLowerCase();
  if (await Role.exists({ code })) return fail(res, 409, 'ROLE_CODE_EXISTS', 'Mã vai trò đã được sử dụng.');
  const checked = await validatePermissionList(body.permissions ?? []);
  if (checked.status) return fail(res, checked.status, checked.code, checked.message, checked.details);
  const missing = missingPermissions(checked.permissions, req.permissions);
  if (missing.length) return fail(res, 403, 'PRIVILEGE_ESCALATION', `Bạn không thể cấp quyền mà mình không có: ${missing.join(', ')}.`);

  const role = await Role.create({
    code,
    name: body.name.trim(),
    description: typeof body.description === 'string' ? body.description.trim() : null,
    isSystem: false,
    permissions: checked.permissions,
  });
  return res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

router.get('/:roleId/permissions', requirePermission('roles:read'), loadRole, async (req, res) => {
  const data = await Permission.find({ code: { $in: req.targetRole.permissions } })
    .sort({ resource: 1, code: 1 })
    .select({ _id: 0, code: 1, resource: 1, action: 1, description: 1 });
  return res.status(200).json({ data, meta: { totalItems: data.length } });
});

router.put('/:roleId/permissions', requirePermission('roles:update'), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ['permissions']);
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);
  if (req.targetRole.isSystem) {
    return fail(res, 409, 'SYSTEM_ROLE_PROTECTED', 'Không được thay đổi bộ quyền của vai trò hệ thống.');
  }
  const checked = await validatePermissionList(body.permissions);
  if (checked.status) return fail(res, checked.status, checked.code, checked.message, checked.details);

  const oldPermissions = req.targetRole.permissions || [];
  const changed = [...new Set([
    ...oldPermissions.filter((code) => !checked.permissions.includes(code)),
    ...checked.permissions.filter((code) => !oldPermissions.includes(code)),
  ])];
  const missing = missingPermissions(changed, req.permissions);
  if (missing.length) return fail(res, 403, 'PRIVILEGE_ESCALATION', `Bạn không thể thay đổi quyền mà mình không có: ${missing.join(', ')}.`);

  req.targetRole.permissions = checked.permissions;
  await req.targetRole.save();
  return res.status(200).json(roleView(req.targetRole, await countUsers(req.targetRole._id)));
});

router.get('/:roleId', requirePermission('roles:read'), loadRole, async (req, res) => {
  return res.status(200).json(roleView(req.targetRole, await countUsers(req.targetRole._id)));
});

router.patch('/:roleId', requirePermission('roles:update'), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ['name', 'description']);
  if (Object.keys(body).length === 0) details.push(detail('_body', 'REQUIRED', 'Cần gửi ít nhất một trường để cập nhật.'));
  if (body.name !== undefined && (typeof body.name !== 'string' || body.name.trim().length < 2 || body.name.trim().length > 100)) {
    details.push(detail('name', 'INVALID_VALUE', 'Tên role phải có 2-100 ký tự.'));
  }
  if (body.description !== undefined && body.description !== null && typeof body.description !== 'string') {
    details.push(detail('description', 'INVALID_TYPE', 'description phải là chuỗi hoặc null.'));
  }
  if (details.length) return fail(res, 400, 'VALIDATION_ERROR', 'Dữ liệu đầu vào không hợp lệ.', details);
  if (body.name !== undefined) req.targetRole.name = body.name.trim();
  if (body.description !== undefined) req.targetRole.description = typeof body.description === 'string' ? body.description.trim() : null;
  await req.targetRole.save();
  return res.status(200).json(roleView(req.targetRole, await countUsers(req.targetRole._id)));
});

router.delete('/:roleId', requirePermission('roles:delete'), loadRole, async (req, res) => {
  if (req.targetRole.isSystem) return fail(res, 409, 'SYSTEM_ROLE_PROTECTED', 'Không thể xóa vai trò hệ thống.');
  if (await countUsers(req.targetRole._id) > 0) return fail(res, 409, 'ROLE_IN_USE', 'Không thể xóa vai trò đang được gán cho người dùng.');
  await Role.deleteOne({ _id: req.targetRole._id });
  return res.status(204).end();
});

module.exports = router;
