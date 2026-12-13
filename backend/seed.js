require('dotenv').config();
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const Permission = require('./models/Permission');
const Role = require('./models/Role');
const User = require('./models/User');

const PERMISSIONS = [
  ['users:read', 'Xem danh sách và chi tiết người dùng'],
  ['users:create', 'Tạo người dùng'],
  ['users:update', 'Sửa thông tin, khóa/mở khóa người dùng'],
  ['users:delete', 'Xóa người dùng'],
  ['roles:read', 'Xem vai trò và quyền của vai trò'],
  ['roles:create', 'Tạo vai trò'],
  ['roles:update', 'Sửa vai trò, thay bộ quyền của vai trò'],
  ['roles:delete', 'Xóa vai trò'],
  ['roles:assign', 'Gán / gỡ vai trò cho người dùng'],
  ['permissions:read', 'Xem danh mục quyền'],
].map(([code, description]) => ({
  code,
  resource: code.split(':')[0],
  action: code.split(':')[1],
  description,
}));

const all = PERMISSIONS.map((item) => item.code);
const ROLE_DEFINITIONS = [
  { code: 'super-admin', name: 'Quản trị viên tối cao', isSystem: true, permissions: all },
  { code: 'user-manager', name: 'Quản lý người dùng', isSystem: true,
    permissions: ['users:read', 'users:create', 'users:update', 'roles:read', 'roles:assign', 'permissions:read'] },
  { code: 'auditor', name: 'Kiểm toán viên', isSystem: true,
    permissions: ['users:read', 'roles:read', 'permissions:read'] },
  { code: 'member', name: 'Thành viên', isSystem: true, permissions: [] },
  { code: 'support-viewer', name: 'Người xem hỗ trợ', isSystem: false,
    permissions: ['users:read', 'roles:read'] },
];

const accountDefinitions = () => [
  { role: 'super-admin', email: process.env.SEED_ADMIN_EMAIL || 'gv.admin@localhost.test',
    password: process.env.SEED_ADMIN_PASSWORD || 'Admin@2026', name: process.env.SEED_FULL_NAME || 'Sinh viên Demo' },
  { role: 'user-manager', email: process.env.SEED_MANAGER_EMAIL || 'gv.manager@localhost.test',
    password: process.env.SEED_MANAGER_PASSWORD || 'Manager@2026', name: process.env.SEED_MANAGER_NAME || 'Giảng viên Quản lý' },
  { role: 'auditor', email: process.env.SEED_AUDITOR_EMAIL || 'gv.auditor@localhost.test',
    password: process.env.SEED_AUDITOR_PASSWORD || 'Auditor@2026', name: process.env.SEED_AUDITOR_NAME || 'Giảng viên Kiểm toán' },
  { role: 'member', email: process.env.SEED_MEMBER_EMAIL || 'gv.member@localhost.test',
    password: process.env.SEED_MEMBER_PASSWORD || 'Member@2026', name: process.env.SEED_MEMBER_NAME || 'Giảng viên Thành viên' },
  { role: 'support-viewer', email: process.env.SEED_CUSTOM_EMAIL || 'support.viewer@localhost.test',
    password: process.env.SEED_CUSTOM_PASSWORD || 'Support@2026', name: 'Người dùng vai trò tùy chỉnh' },
];

async function seed() {
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required.');
  await mongoose.connect(process.env.MONGODB_URI);
  await Promise.all([Permission.init(), Role.init(), User.init()]);

  for (const permission of PERMISSIONS) {
    await Permission.updateOne({ code: permission.code }, { $set: permission }, { upsert: true });
  }
  const roleMap = new Map();
  for (const definition of ROLE_DEFINITIONS) {
    const role = await Role.findOneAndUpdate(
      { code: definition.code },
      { $set: { name: definition.name, isSystem: definition.isSystem, permissions: definition.permissions } },
      { upsert: true, new: true, setDefaultsOnInsert: true },
    );
    roleMap.set(definition.code, role);
  }

  for (const account of accountDefinitions()) {
    const email = account.email.trim().toLowerCase();
    let user = await User.findOne({ email });
    if (!user) {
      user = await User.create({
        email,
        fullName: account.name,
        phone: null,
        passwordHash: await bcrypt.hash(account.password, 10),
        status: 'active',
        roles: [roleMap.get(account.role)._id],
      });
    } else if (!user.roles.some((id) => String(id) === String(roleMap.get(account.role)._id))) {
      user.roles.addToSet(roleMap.get(account.role)._id);
      await user.save();
    }
  }

  console.log(`Seeded ${PERMISSIONS.length} permissions, ${ROLE_DEFINITIONS.length} roles and ${accountDefinitions().length} demo accounts.`);
  console.log('Seed is non-destructive: existing users and unrelated data are preserved.');
  await mongoose.disconnect();
}

seed().catch(async (error) => {
  console.error(error);
  await mongoose.disconnect().catch(() => {});
  process.exit(1);
});
