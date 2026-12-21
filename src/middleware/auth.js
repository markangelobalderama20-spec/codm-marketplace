function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Authentication required. Please sign in.' });
  }
  return next();
}

function requireOwner(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Owner authentication required.' });
  }
  if (req.session.role !== 'owner') {
    return res.status(403).json({ error: 'Forbidden. Owner privileges required.' });
  }
  return next();
}

function requireStaff(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Staff authentication required.' });
  }
  if (!['owner', 'seller'].includes(req.session.role)) {
    return res.status(403).json({ error: 'Forbidden. Owner or Seller privileges required.' });
  }
  return next();
}

module.exports = { requireAuth, requireOwner, requireStaff };
