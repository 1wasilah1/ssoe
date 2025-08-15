const jwt = require('jsonwebtoken');
const { hasPermission, canAccessOPDData } = require('../config/roles');
const { getRealClientIP } = require('./proxy');

// Verify JWT token from HTTP-only cookie
const verifyToken = (req, res, next) => {
  try {
    // Get token from HTTP-only cookie
    const token = req.cookies.accessToken;
    
    if (!token) {
      return res.status(401).json({
        success: false,
        message: 'Access token tidak ditemukan. Silakan login kembali.'
      });
    }

    // Verify token
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    // Add user info to request
    req.user = {
      id: decoded.id,
      username: decoded.username,
      email: decoded.email,
      role: decoded.role,
      opd: decoded.opd,
      fullName: decoded.fullName,
      isActive: decoded.isActive
    };

    // Check if user is still active
    if (!req.user.isActive) {
      return res.status(401).json({
        success: false,
        message: 'Akun Anda telah dinonaktifkan. Hubungi administrator.'
      });
    }

    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        message: 'Token telah expired. Silakan login kembali.',
        code: 'TOKEN_EXPIRED'
      });
    }
    
    if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({
        success: false,
        message: 'Token tidak valid. Silakan login kembali.',
        code: 'INVALID_TOKEN'
      });
    }

    console.error('Auth middleware error:', error);
    return res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan pada sistem autentikasi.'
    });
  }
};

// Check if user has specific permission
const requirePermission = (permission) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Unauthorized. User tidak ditemukan.'
      });
    }

    if (!hasPermission(req.user.role, permission)) {
      return res.status(403).json({
        success: false,
        message: 'Forbidden. Anda tidak memiliki izin untuk mengakses resource ini.',
        requiredPermission: permission,
        userRole: req.user.role
      });
    }

    next();
  };
};

// Check if user can access specific OPD data
const requireOPDAccess = (req, res, next) => {
  if (!req.user) {
    return res.status(401).json({
      success: false,
      message: 'Unauthorized. User tidak ditemukan.'
    });
  }

  // Get target OPD from request params, query, or body
  const targetOPD = req.params.opdId || req.query.opdId || req.body.opdId;
  
  if (!targetOPD) {
    return res.status(400).json({
      success: false,
      message: 'OPD ID diperlukan untuk mengakses data ini.'
    });
  }

  if (!canAccessOPDData(req.user.role, req.user.opd, targetOPD)) {
    return res.status(403).json({
      success: false,
      message: 'Forbidden. Anda tidak memiliki izin untuk mengakses data OPD ini.',
      userOPD: req.user.opd,
      targetOPD: targetOPD,
      userRole: req.user.role
    });
  }

  next();
};

// Check if user has specific role
const requireRole = (roles) => {
  // Convert single role to array
  const allowedRoles = Array.isArray(roles) ? roles : [roles];
  
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Unauthorized. User tidak ditemukan.'
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        message: 'Forbidden. Role Anda tidak memiliki akses ke resource ini.',
        requiredRoles: allowedRoles,
        userRole: req.user.role
      });
    }

    next();
  };
};

// Optional authentication - doesn't fail if no token
const optionalAuth = (req, res, next) => {
  try {
    const token = req.cookies.accessToken;
    
    if (token) {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = {
        id: decoded.id,
        username: decoded.username,
        email: decoded.email,
        role: decoded.role,
        opd: decoded.opd,
        fullName: decoded.fullName,
        isActive: decoded.isActive
      };
    }
    
    next();
  } catch (error) {
    // Continue without user info if token is invalid
    next();
  }
};

// Refresh token verification
const verifyRefreshToken = (req, res, next) => {
  try {
    const refreshToken = req.cookies.refreshToken;
    
    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: 'Refresh token tidak ditemukan.'
      });
    }

    const decoded = jwt.verify(refreshToken, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: 'Refresh token tidak valid atau telah expired.'
    });
  }
};

// Audit log middleware
const auditLog = (action) => {
  return (req, res, next) => {
    // Store original json method
    const originalJson = res.json;
    
    // Override json method to capture response
    res.json = function(data) {
      // Log the action to database
      const authService = require('../services/authService');
      authService.logAudit({
        userId: req.user?.id,
        username: req.user?.username,
        role: req.user?.role,
        opd: req.user?.opd,
        action: action,
        method: req.method,
        url: req.originalUrl,
        ip: req.ip,
        userAgent: req.get('User-Agent'),
        success: data.success !== false,
        statusCode: res.statusCode,
        details: data.success === false ? { error: data.message } : null
      }).catch(error => {
        console.error('Audit log error:', error);
      });
      
      // Call original json method
      return originalJson.call(this, data);
    };
    
    next();
  };
};

module.exports = {
  verifyToken,
  requirePermission,
  requireOPDAccess,
  requireRole,
  optionalAuth,
  verifyRefreshToken,
  auditLog
};