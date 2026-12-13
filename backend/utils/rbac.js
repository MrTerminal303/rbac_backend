const Role = require('../models/Role');
const User = require('../models/User');

const missingPermissions = (codes, myPermissions) => [...new Set(codes)]
  .filter((code) => !myPermissions.has(code));

async function isLastSuperAdmin(user) {
  if (!user || user.status !== 'active') return false;
  const superAdmin = await Role.findOne({ code: 'super-admin' }).select('_id');
  if (!superAdmin) return false;
  const hasRole = (user.roles || []).some((role) => String(role._id || role) === String(superAdmin._id));
  if (!hasRole) return false;
  const activeAdmins = await User.countDocuments({ status: 'active', roles: superAdmin._id });
  return activeAdmins <= 1;
}

module.exports = { missingPermissions, isLastSuperAdmin };
