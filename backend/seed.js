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

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

function requiredSeedValue(name) {
  const value = process.env[name];
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`${name} is required before running the seed script.`);
  }
  return value.trim();
}

const accountDefinitions = () => {
  const accounts = [
    { role: 'super-admin', email: requiredSeedValue('SEED_ADMIN_EMAIL'),
      password: requiredSeedValue('SEED_ADMIN_PASSWORD'), name: requiredSeedValue('SEED_FULL_NAME') },
    { role: 'user-manager', email: requiredSeedValue('SEED_MANAGER_EMAIL'),
      password: requiredSeedValue('SEED_MANAGER_PASSWORD'), name: requiredSeedValue('SEED_MANAGER_NAME') },
    { role: 'auditor', email: requiredSeedValue('SEED_AUDITOR_EMAIL'),
      password: requiredSeedValue('SEED_AUDITOR_PASSWORD'), name: requiredSeedValue('SEED_AUDITOR_NAME') },
    { role: 'member', email: requiredSeedValue('SEED_MEMBER_EMAIL'),
      password: requiredSeedValue('SEED_MEMBER_PASSWORD'), name: requiredSeedValue('SEED_MEMBER_NAME') },
    { role: 'support-viewer', email: requiredSeedValue('SEED_CUSTOM_EMAIL'),
      password: requiredSeedValue('SEED_CUSTOM_PASSWORD'), name: requiredSeedValue('SEED_CUSTOM_NAME') },
  ];

  const emails = accounts.map((account) => account.email.toLowerCase());
  if (new Set(emails).size !== emails.length) {
    throw new Error('Each SEED_* account must use a different email address.');
  }
  for (const account of accounts) {
    if (!PASSWORD_RE.test(account.password)) {
      throw new Error(`Password for ${account.role} must be at least 8 characters and contain uppercase, number, and special character.`);
    }
  }
  return accounts;
};

async function seed() {
  // Validate every credential before making any database changes.
  const accounts = accountDefinitions();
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

  for (const account of accounts) {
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

  console.log(`Seeded ${PERMISSIONS.length} permissions, ${ROLE_DEFINITIONS.length} roles and ${accounts.length} seed accounts.`);
  console.log('Seed is non-destructive: existing users and unrelated data are preserved.');
  await mongoose.disconnect();
}

seed().catch(async (error) => {
  console.error(error);
  await mongoose.disconnect().catch(() => {});
  process.exit(1);
});
