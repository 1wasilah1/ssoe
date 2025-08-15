const express = require('express');
const { body, validationResult } = require('express-validator');
const rateLimit = require('express-rate-limit');
const authService = require('../services/authService');
const { verifyToken, verifyRefreshToken, auditLog } = require('../middleware/auth');
const { getRolePermissions } = require('../config/roles');

const router = express.Router();

// Rate limiting for login attempts
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // limit each IP to 5 requests per windowMs
  message: {
    success: false,
    message: 'Terlalu banyak percobaan login. Coba lagi dalam 15 menit.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Validation rules
const loginValidation = [
  body('username')
    .trim()
    .notEmpty()
    .withMessage('Username diperlukan')
    .isLength({ min: 3, max: 50 })
    .withMessage('Username harus antara 3-50 karakter'),
  body('password')
    .notEmpty()
    .withMessage('Password diperlukan')
    .isLength({ min: 6 })
    .withMessage('Password minimal 6 karakter')
];

const refreshTokenValidation = [
  body('refreshToken')
    .optional()
    .notEmpty()
    .withMessage('Refresh token tidak boleh kosong')
];

// Helper function to set HTTP-only cookies
const setAuthCookies = (res, tokens, sessionId) => {
  const cookieOptions = {
    httpOnly: true,
    secure: process.env.COOKIE_SECURE === 'true',
    sameSite: process.env.COOKIE_SAME_SITE || 'lax',
    domain: process.env.NODE_ENV === 'production' ? process.env.COOKIE_DOMAIN : undefined
  };

  // Set access token cookie (shorter expiry)
  res.cookie('accessToken', tokens.accessToken, {
    ...cookieOptions,
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  });

  // Set refresh token cookie (longer expiry)
  res.cookie('refreshToken', tokens.refreshToken, {
    ...cookieOptions,
    maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
  });

  // Set session ID cookie
  res.cookie('sessionId', sessionId, {
    ...cookieOptions,
    maxAge: parseInt(process.env.SESSION_MAX_AGE)
  });
};

// Helper function to clear auth cookies
const clearAuthCookies = (res) => {
  const cookieOptions = {
    httpOnly: true,
    secure: process.env.COOKIE_SECURE === 'true',
    sameSite: process.env.COOKIE_SAME_SITE || 'lax',
    domain: process.env.NODE_ENV === 'production' ? process.env.COOKIE_DOMAIN : undefined
  };

  res.clearCookie('accessToken', cookieOptions);
  res.clearCookie('refreshToken', cookieOptions);
  res.clearCookie('sessionId', cookieOptions);
};

// POST /auth/login
router.post('/login', loginLimiter, loginValidation, auditLog('LOGIN'), async (req, res) => {
  try {
    // Check validation errors
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({
        success: false,
        message: 'Data tidak valid',
        errors: errors.array()
      });
    }

    const { username, password } = req.body;

    // Attempt login
    const result = await authService.login(username, password, req);

    // Set HTTP-only cookies
    setAuthCookies(res, result.tokens, result.sessionId);

    // Get user permissions
    const permissions = getRolePermissions(result.user.role);

    res.json({
      success: true,
      message: 'Login berhasil',
      data: {
        user: result.user,
        permissions: permissions,
        sessionId: result.sessionId
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(401).json({
      success: false,
      message: error.message || 'Login gagal'
    });
  }
});

// POST /auth/refresh
router.post('/refresh', refreshTokenValidation, auditLog('REFRESH_TOKEN'), async (req, res) => {
  try {
    // Check validation errors
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({
        success: false,
        message: 'Data tidak valid',
        errors: errors.array()
      });
    }

    // Get refresh token from cookie or body
    const refreshToken = req.cookies.refreshToken || req.body.refreshToken;

    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: 'Refresh token tidak ditemukan'
      });
    }

    // Refresh access token
    const result = await authService.refreshToken(refreshToken);

    // Update access token cookie
    const cookieOptions = {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: process.env.COOKIE_SAME_SITE || 'lax',
      domain: process.env.NODE_ENV === 'production' ? process.env.COOKIE_DOMAIN : undefined,
      maxAge: 24 * 60 * 60 * 1000 // 24 hours
    };

    res.cookie('accessToken', result.accessToken, cookieOptions);

    res.json({
      success: true,
      message: 'Token berhasil diperbarui',
      data: {
        accessToken: result.accessToken
      }
    });

  } catch (error) {
    console.error('Refresh token error:', error);
    
    // Clear cookies if refresh token is invalid
    clearAuthCookies(res);
    
    res.status(401).json({
      success: false,
      message: error.message || 'Refresh token tidak valid'
    });
  }
});

// POST /auth/logout
router.post('/logout', auditLog('LOGOUT'), async (req, res) => {
  try {
    const sessionId = req.cookies.sessionId;

    // Logout user
    await authService.logout(sessionId);

    // Clear HTTP-only cookies
    clearAuthCookies(res);

    res.json({
      success: true,
      message: 'Logout berhasil'
    });

  } catch (error) {
    console.error('Logout error:', error);
    
    // Clear cookies anyway
    clearAuthCookies(res);
    
    res.json({
      success: true,
      message: 'Logout berhasil'
    });
  }
});

// GET /auth/me
router.get('/me', verifyToken, auditLog('GET_PROFILE'), async (req, res) => {
  try {
    const user = authService.getUserById(req.user.id);
    
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User tidak ditemukan'
      });
    }

    const permissions = getRolePermissions(user.role);

    res.json({
      success: true,
      message: 'Data user berhasil diambil',
      data: {
        user: user,
        permissions: permissions
      }
    });

  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan saat mengambil data user'
    });
  }
});

// GET /auth/validate
router.get('/validate', verifyToken, (req, res) => {
  res.json({
    success: true,
    message: 'Token valid',
    data: {
      user: req.user,
      permissions: getRolePermissions(req.user.role)
    }
  });
});

// POST /auth/change-password
router.post('/change-password', verifyToken, [
  body('currentPassword')
    .notEmpty()
    .withMessage('Password saat ini diperlukan'),
  body('newPassword')
    .isLength({ min: 6 })
    .withMessage('Password baru minimal 6 karakter'),
  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.newPassword) {
        throw new Error('Konfirmasi password tidak cocok');
      }
      return true;
    })
], auditLog('CHANGE_PASSWORD'), async (req, res) => {
  try {
    // Check validation errors
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({
        success: false,
        message: 'Data tidak valid',
        errors: errors.array()
      });
    }

    const { currentPassword, newPassword } = req.body;
    const user = authService.getUserById(req.user.id);

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User tidak ditemukan'
      });
    }

    // Verify current password
    const bcrypt = require('bcryptjs');
    const isValidPassword = await bcrypt.compare(currentPassword, user.password);
    
    if (!isValidPassword) {
      return res.status(400).json({
        success: false,
        message: 'Password saat ini salah'
      });
    }

    // Update password
    await authService.updateUser(req.user.id, { password: newPassword });

    res.json({
      success: true,
      message: 'Password berhasil diubah'
    });

  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan saat mengubah password'
    });
  }
});

module.exports = router;