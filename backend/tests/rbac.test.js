process.env.JWT_SECRET = 'integration-test-secret-at-least-32-characters-long';
process.env.ACCESS_TOKEN_TTL = '3600';
process.env.CORS_ORIGINS = 'http://127.0.0.1:5500,http://localhost:5500';

const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const { MongoMemoryServer } = require('mongodb-memory-server');
const request = require('supertest');
const app = require('../app');
const Permission = require('../models/Permission');
const Role = require('../models/Role');
const User = require('../models/User');

let mongo;
let tokens = {};
let ids = {};
let createdEmail;
let createdUserId;

const permissionDefinitions = [
  ['users:read', 'Xem người dùng'], ['users:create', 'Tạo người dùng'],
  ['users:update', 'Sửa người dùng'], ['users:delete', 'Xóa người dùng'],
  ['roles:read', 'Xem vai trò'], ['roles:create', 'Tạo vai trò'],
  ['roles:update', 'Sửa vai trò'], ['roles:delete', 'Xóa vai trò'],
  ['roles:assign', 'Gán vai trò'], ['permissions:read', 'Xem danh mục quyền'],
].map(([code, description]) => ({ code, resource: code.split(':')[0], action: code.split(':')[1], description }));
const ALL = permissionDefinitions.map((item) => item.code);

async function createAccount(email, fullName, roleId, password = 'Test@2026') {
  return User.create({ email, fullName, passwordHash: await bcrypt.hash(password, 10), roles: [roleId], status: 'active' });
}

async function login(email, password = 'Test@2026') {
  const response = await request(app).post('/api/v1/auth/tokens').send({ grantType: 'password', email, password });
  assert.equal(response.status, 200, `Login failed for ${email}: ${JSON.stringify(response.body)}`);
  return response.body.accessToken;
}

async function setup() {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all([Permission.init(), Role.init(), User.init()]);
  await Permission.insertMany(permissionDefinitions);
  const definitions = [
    ['super-admin', 'Quản trị viên tối cao', true, ALL],
    ['user-manager', 'Quản lý người dùng', true, ['users:read', 'users:create', 'users:update', 'roles:read', 'roles:assign', 'permissions:read']],
    ['auditor', 'Kiểm toán viên', true, ['users:read', 'roles:read', 'permissions:read']],
    ['member', 'Thành viên', true, []],
    ['support-viewer', 'Người xem hỗ trợ', false, ['users:read', 'roles:read']],
  ];
  for (const [code, name, isSystem, permissions] of definitions) {
    const role = await Role.create({ code, name, isSystem, permissions });
    ids[`${code.replaceAll('-', '_')}Role`] = String(role._id);
  }
  const admin = await createAccount('admin@test.local', 'Admin Test', ids.super_adminRole);
  const manager = await createAccount('manager@test.local', 'Manager Test', ids.user_managerRole);
  const auditor = await createAccount('auditor@test.local', 'Auditor Test', ids.auditorRole);
  const member = await createAccount('member@test.local', 'Member Test', ids.memberRole);
  const custom = await createAccount('custom@test.local', 'Custom User', ids.support_viewerRole);
  ids.admin = String(admin._id);
  ids.manager = String(manager._id);
  ids.auditor = String(auditor._id);
  ids.member = String(member._id);
  ids.custom = String(custom._id);
  tokens.admin = await login('admin@test.local');
  tokens.manager = await login('manager@test.local');
  tokens.auditor = await login('auditor@test.local');
  tokens.member = await login('member@test.local');
}

async function teardown() {
  await mongoose.disconnect();
  if (mongo) await mongo.stop();
}

test('RBAC integration - T01 to T24 against a live Express app and in-memory MongoDB', async (t) => {
  await setup();
  try {
    await t.test('T01 - unauthenticated GET /users returns 401 UNAUTHENTICATED', async () => {
      const r = await request(app).get('/api/v1/users');
      assert.equal(r.status, 401); assert.equal(r.body.error.code, 'UNAUTHENTICATED');
    });
    await t.test('T02 - member cannot read users: 403 FORBIDDEN', async () => {
      const r = await request(app).get('/api/v1/users').set('Authorization', `Bearer ${tokens.member}`);
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'FORBIDDEN');
    });
    await t.test('T03 - auditor can paginate users and receives required meta', async () => {
      const r = await request(app).get('/api/v1/users?page=2&limit=3&sort=fullName').set('Authorization', `Bearer ${tokens.auditor}`);
      assert.equal(r.status, 200); assert.deepEqual(Object.keys(r.body.meta).sort(), ['limit', 'page', 'totalItems', 'totalPages']);
      assert.equal(r.body.meta.page, 2); assert.equal(r.body.meta.limit, 3);
    });
    await t.test('T04 - search and active filter return only matching records', async () => {
      const r = await request(app).get('/api/v1/users?q=manager&status=active').set('Authorization', `Bearer ${tokens.auditor}`);
      assert.equal(r.status, 200); assert.ok(r.body.data.length >= 1);
      assert.ok(r.body.data.every((user) => user.status === 'active' && /manager/i.test(`${user.fullName} ${user.email}`)));
    });
    await t.test('T05 - invalid limit returns 400 INVALID_QUERY_PARAMETER', async () => {
      const r = await request(app).get('/api/v1/users?limit=500').set('Authorization', `Bearer ${tokens.auditor}`);
      assert.equal(r.status, 400); assert.equal(r.body.error.code, 'INVALID_QUERY_PARAMETER');
    });
    await t.test('T06 - manager creates user with Location and no passwordHash', async () => {
      createdEmail = `created-${Date.now()}@test.local`;
      const r = await request(app).post('/api/v1/users').set('Authorization', `Bearer ${tokens.manager}`).send({ email: createdEmail, fullName: 'Newly Created', phone: '+84912345678', password: 'Strong@2026' });
      assert.equal(r.status, 201); assert.match(r.headers.location, /\/api\/v1\/users\//);
      assert.equal(r.body.email, createdEmail); assert.ok(!Object.hasOwn(r.body, 'passwordHash'));
      assert.equal(r.body.roles[0].code, 'member'); createdUserId = r.body.id;
    });
    await t.test('T07 - duplicate email returns 409 EMAIL_ALREADY_EXISTS', async () => {
      const r = await request(app).post('/api/v1/users').set('Authorization', `Bearer ${tokens.manager}`).send({ email: createdEmail, fullName: 'Duplicate User', password: 'Strong@2026' });
      assert.equal(r.status, 409); assert.equal(r.body.error.code, 'EMAIL_ALREADY_EXISTS');
    });
    await t.test('T08 - weak password returns 400 and WEAK_PASSWORD issue', async () => {
      const r = await request(app).post('/api/v1/users').set('Authorization', `Bearer ${tokens.manager}`).send({ email: 'weak@test.local', fullName: 'Weak Pass', password: '123' });
      assert.equal(r.status, 400); assert.equal(r.body.error.code, 'VALIDATION_ERROR');
      assert.ok(r.body.error.details.some((item) => item.issue === 'WEAK_PASSWORD'));
    });
    await t.test('T09 - manager cannot assign super-admin: PRIVILEGE_ESCALATION', async () => {
      const r = await request(app).post('/api/v1/users').set('Authorization', `Bearer ${tokens.manager}`).send({ email: 'escalate@test.local', fullName: 'Escalation User', password: 'Strong@2026', roleIds: [ids.super_adminRole] });
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'PRIVILEGE_ESCALATION');
    });
    await t.test('T10 - PATCH phone changes only phone and preserves other values', async () => {
      const before = await User.findById(createdUserId).lean();
      const r = await request(app).patch(`/api/v1/users/${createdUserId}`).set('Authorization', `Bearer ${tokens.manager}`).send({ phone: '+84911222333' });
      assert.equal(r.status, 200); assert.equal(r.body.phone, '+84911222333');
      assert.equal(r.body.fullName, before.fullName); assert.equal(r.body.email, before.email);
    });
    await t.test('T11 - PATCH rejects roles field with FIELD_NOT_ALLOWED', async () => {
      const r = await request(app).patch(`/api/v1/users/${createdUserId}`).set('Authorization', `Bearer ${tokens.manager}`).send({ roles: [ids.super_adminRole] });
      assert.equal(r.status, 400); assert.ok(r.body.error.details.some((item) => item.issue === 'FIELD_NOT_ALLOWED'));
    });
    await t.test('T12 - manager cannot lock their own account', async () => {
      const r = await request(app).patch(`/api/v1/users/${ids.manager}`).set('Authorization', `Bearer ${tokens.manager}`).send({ status: 'locked' });
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'SELF_ACTION_FORBIDDEN');
    });
    await t.test('T13 - assigning auditor twice is idempotent', async () => {
      const first = await request(app).put(`/api/v1/users/${createdUserId}/roles/${ids.auditorRole}`).set('Authorization', `Bearer ${tokens.manager}`);
      const second = await request(app).put(`/api/v1/users/${createdUserId}/roles/${ids.auditorRole}`).set('Authorization', `Bearer ${tokens.manager}`);
      assert.equal(first.status, 204); assert.equal(second.status, 204);
      const user = await User.findById(createdUserId); assert.equal(user.roles.filter((id) => String(id) === ids.auditorRole).length, 1);
    });
    await t.test('T14 - manager cannot assign super-admin directly', async () => {
      const r = await request(app).put(`/api/v1/users/${createdUserId}/roles/${ids.super_adminRole}`).set('Authorization', `Bearer ${tokens.manager}`);
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'PRIVILEGE_ESCALATION');
    });
    await t.test('T15 - permission revocation takes effect on the very next request', async () => {
      const revoke = await request(app).delete(`/api/v1/users/${ids.manager}/roles/${ids.user_managerRole}`).set('Authorization', `Bearer ${tokens.admin}`);
      assert.equal(revoke.status, 204);
      const next = await request(app).get('/api/v1/users').set('Authorization', `Bearer ${tokens.manager}`);
      assert.equal(next.status, 403); assert.equal(next.body.error.code, 'FORBIDDEN');
    });
    await t.test('T16 - member cannot delete users', async () => {
      const r = await request(app).delete(`/api/v1/users/${createdUserId}`).set('Authorization', `Bearer ${tokens.member}`);
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'FORBIDDEN');
    });
    await t.test('T17 - admin soft-deletes user; detail gives 404 and login fails', async () => {
      const del = await request(app).delete(`/api/v1/users/${createdUserId}`).set('Authorization', `Bearer ${tokens.admin}`);
      assert.equal(del.status, 204); assert.equal(del.text, '');
      const get = await request(app).get(`/api/v1/users/${createdUserId}`).set('Authorization', `Bearer ${tokens.admin}`);
      assert.equal(get.status, 404); assert.equal(get.body.error.code, 'USER_NOT_FOUND');
      const loginAfterDelete = await request(app).post('/api/v1/auth/tokens').send({ grantType: 'password', email: createdEmail, password: 'Strong@2026' });
      assert.equal(loginAfterDelete.status, 401); assert.equal(loginAfterDelete.body.error.code, 'INVALID_CREDENTIALS');
    });
    await t.test('T18 - malformed ObjectId returns 404 USER_NOT_FOUND, not 500', async () => {
      const r = await request(app).get('/api/v1/users/abc').set('Authorization', `Bearer ${tokens.admin}`);
      assert.equal(r.status, 404); assert.equal(r.body.error.code, 'USER_NOT_FOUND');
    });
    await t.test('T19 - duplicate role code returns 409 ROLE_CODE_EXISTS', async () => {
      const r = await request(app).post('/api/v1/roles').set('Authorization', `Bearer ${tokens.admin}`).send({ code: 'auditor', name: 'Duplicate Auditor', permissions: [] });
      assert.equal(r.status, 409); assert.equal(r.body.error.code, 'ROLE_CODE_EXISTS');
    });
    await t.test('T20 - system role permission set is protected', async () => {
      const r = await request(app).put(`/api/v1/roles/${ids.memberRole}/permissions`).set('Authorization', `Bearer ${tokens.admin}`).send({ permissions: ['users:read'] });
      assert.equal(r.status, 409); assert.equal(r.body.error.code, 'SYSTEM_ROLE_PROTECTED');
    });
    await t.test('T21 - deleting a role in use returns 409 ROLE_IN_USE', async () => {
      const r = await request(app).delete(`/api/v1/roles/${ids.support_viewerRole}`).set('Authorization', `Bearer ${tokens.admin}`);
      assert.equal(r.status, 409); assert.equal(r.body.error.code, 'ROLE_IN_USE');
    });
    await t.test('T22 - unknown permission code returns 400 PERMISSION_NOT_FOUND', async () => {
      const r = await request(app).put(`/api/v1/roles/${ids.support_viewerRole}/permissions`).set('Authorization', `Bearer ${tokens.admin}`).send({ permissions: ['users:fly'] });
      assert.equal(r.status, 400); assert.equal(r.body.error.code, 'PERMISSION_NOT_FOUND');
    });
    await t.test('T23 - client-supplied X-User-Role cannot grant permissions', async () => {
      const r = await request(app).get('/api/v1/users').set('Authorization', `Bearer ${tokens.member}`).set('X-User-Role', 'admin');
      assert.equal(r.status, 403); assert.equal(r.body.error.code, 'FORBIDDEN');
    });
    await t.test('T24 - malformed JSON body returns 400 MALFORMED_JSON', async () => {
      const r = await request(app).post('/api/v1/users').set('Authorization', `Bearer ${tokens.admin}`).set('Content-Type', 'application/json').send('{"email":');
      assert.equal(r.status, 400); assert.equal(r.body.error.code, 'MALFORMED_JSON');
    });
    await t.test('Additional - CORS preflight allows only configured frontend origin', async () => {
      const ok = await request(app).options('/api/v1/users').set('Origin', 'http://127.0.0.1:5500').set('Access-Control-Request-Method', 'PATCH').set('Access-Control-Request-Headers', 'authorization,content-type');
      assert.equal(ok.status, 204); assert.equal(ok.headers['access-control-allow-origin'], 'http://127.0.0.1:5500');
      const denied = await request(app).options('/api/v1/users').set('Origin', 'https://evil.example').set('Access-Control-Request-Method', 'PATCH');
      assert.equal(denied.headers['access-control-allow-origin'], undefined);
    });
    await t.test('Additional - last active super-admin cannot be locked or deleted', async () => {
      const opsRole = await Role.create({ code: 'ops-all', name: 'Operations All Permissions', isSystem: false, permissions: ALL });
      const operator = await createAccount('operator@test.local', 'Operations Operator', opsRole._id);
      const operatorToken = await login('operator@test.local');
      const secondAdmin = await createAccount('admin-two@test.local', 'Second Admin', ids.super_adminRole);
      const thirdAdmin = await createAccount('admin-three@test.local', 'Third Admin', ids.super_adminRole);
      const deleteSecond = await request(app).delete(`/api/v1/users/${secondAdmin._id}`).set('Authorization', `Bearer ${operatorToken}`);
      assert.equal(deleteSecond.status, 204);
      const lockThird = await request(app).patch(`/api/v1/users/${thirdAdmin._id}`).set('Authorization', `Bearer ${operatorToken}`).send({ status: 'locked' });
      assert.equal(lockThird.status, 200);
      const lockLast = await request(app).patch(`/api/v1/users/${ids.admin}`).set('Authorization', `Bearer ${operatorToken}`).send({ status: 'locked' });
      assert.equal(lockLast.status, 409); assert.equal(lockLast.body.error.code, 'LAST_SUPER_ADMIN');
      const deleteLast = await request(app).delete(`/api/v1/users/${ids.admin}`).set('Authorization', `Bearer ${operatorToken}`);
      assert.equal(deleteLast.status, 409); assert.equal(deleteLast.body.error.code, 'LAST_SUPER_ADMIN');
    });
  } finally {
    await teardown();
  }
});
