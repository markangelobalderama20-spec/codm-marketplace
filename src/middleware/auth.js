/**
 * Authentication and strict role-based authorization middleware.
 * Customers can never access /api/admin/* endpoints.
 */
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Authentication required. Please sign in.' });
  }
  return next();
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Admin authentication required.' });
  }
  if (req.session.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden. Admin privileges required.' });
  }
  return next();
}

module.exports = { requireAuth, requireAdmin };
