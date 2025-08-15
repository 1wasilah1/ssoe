const express = require('express');
const { body, validationResult } = require('express-validator');
const authService = require('../services/authService');
const { verifyToken, requirePermission, requireRole, auditLog } = require('../middleware/auth');
const { ROLES, PERMISSIONS, canManageUser } = require('../config/roles');

const router = express.Router();

// Validation rules
const createUserValidation = [
  body('username')
    .trim()
    .notEmpty()
    .withMessage('Username diperlukan')
    .isLength({ min: 3, max: 50 })
    .withMessage('Username harus antara 3-50 karakter')
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage('Username hanya boleh mengandung huruf, angka, dan underscore'),
  body('email')
    .isEmail()
    .withMessage('Format email tidak valid')
    .normalizeEmail(),
  body('password')
    .isLength({ min: 6 })
    .withMessage('Password minimal 6 karakter'),
  body('role')
    .isIn(Object.values(ROLES))
    .withMessage('Role tidak valid'),
  body('fullName')
    .trim()
    .notEmpty()
    .withMessage('Nama lengkap diperlukan')
    .isLength({ min: 2, max: 100 })
    .withMessage('Nama lengkap harus antara 2-100 karakter'),
  body('opd')
    .optional()
    .trim()
    .isLength({ max: 50 })
    .withMessage('Kode OPD maksimal 50 karakter')
];

const updateUserValidation = [
  body('username')
    .optional()
    .trim()
    .isLength({ min: 3, max: 50 })
    .withMessage('Username harus antara 3-50 karakter')
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage('Username hanya boleh mengandung huruf, angka, dan underscore'),
  body('email')
    .optional()
    .isEmail()
    .withMessage('Format email tidak valid')
    .normalizeEmail(),
  body('password')
    .optional()
    .isLength({ min: 6 })
    .withMessage('Password minimal 6 karakter'),
  body('role')
    .optional()
    .isIn(Object.values(ROLES))
    .withMessage('Role tidak valid'),
  body('fullName')
    .optional()
    .trim()
    .isLength({ min: 2, max: 100 })
    .withMessage('Nama lengkap harus antara 2-100 karakter'),
  body('opd')
    .optional()
    .trim()
    .isLength({ max: 50 })
    .withMessage('Kode OPD maksimal 50 karakter'),
  body('isActive')
    .optional()
    .isBoolean()
    .withMessage('Status aktif harus berupa boolean')
];

// GET /users - Get all users (Master Admin) or OPD users (Admin OPD)
router.get('/', verifyToken, auditLog('GET_USERS'), async (req, res) => {
  try {
    let users = [];

    if (req.user.role === ROLES.MASTER_ADMIN) {
      // Master Admin can see all users
      users = authService.getAllUsers();
    } else if (req.user.role === ROLES.ADMIN_OPD && req.user.opd) {
      // Admin OPD can only see users from their OPD
      users = authService.getUsersByOPD(req.user.opd);
    } else {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk melihat daftar pengguna'
      });
    }

    // Filter sensitive information
    const filteredUsers = users.map(user => ({
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
      opd: user.opd,
      fullName: user.fullName,
      isActive: user.isActive,
      createdAt: user.createdAt,
      lastLogin: user.lastLogin
    }));

    res.json({
      success: true,
      message: 'Daftar pengguna berhasil diambil',
      data: {
        users: filteredUsers,
        total: filteredUsers.length
      }
    });

  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan saat mengambil daftar pengguna'
    });
  }
});

// GET /users/:id - Get user by ID
router.get('/:id', verifyToken, auditLog('GET_USER'), async (req, res) => {
  try {
    const { id } = req.params;
    const user = authService.getUserById(id);

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'Pengguna tidak ditemukan'
      });
    }

    // Check if user can access this user's data
    const canAccess = req.user.role === ROLES.MASTER_ADMIN ||
                     (req.user.role === ROLES.ADMIN_OPD && req.user.opd === user.opd) ||
                     req.user.id === user.id;

    if (!canAccess) {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk melihat data pengguna ini'
      });
    }

    // Filter sensitive information
    const filteredUser = {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
      opd: user.opd,
      fullName: user.fullName,
      isActive: user.isActive,
      createdAt: user.createdAt,
      lastLogin: user.lastLogin
    };

    res.json({
      success: true,
      message: 'Data pengguna berhasil diambil',
      data: {
        user: filteredUser
      }
    });

  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan saat mengambil data pengguna'
    });
  }
});

// POST /users - Create new user
router.post('/', verifyToken, createUserValidation, auditLog('CREATE_USER'), async (req, res) => {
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

    const { username, email, password, role, opd, fullName } = req.body;

    // Check if user can create users with this role
    const canCreate = canManageUser(req.user.role, req.user.opd, role, opd);
    
    if (!canCreate) {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk membuat pengguna dengan role ini'
      });
    }

    // For Admin OPD, ensure they can only create users in their OPD
    if (req.user.role === ROLES.ADMIN_OPD && req.user.opd !== opd) {
      return res.status(403).json({
        success: false,
        message: 'Anda hanya dapat membuat pengguna untuk OPD Anda sendiri'
      });
    }

    // Create user
    const newUser = await authService.createUser({
      username,
      email,
      password,
      role,
      opd,
      fullName
    });

    res.status(201).json({
      success: true,
      message: 'Pengguna berhasil dibuat',
      data: {
        user: newUser
      }
    });

  } catch (error) {
    console.error('Create user error:', error);
    res.status(400).json({
      success: false,
      message: error.message || 'Terjadi kesalahan saat membuat pengguna'
    });
  }
});

// PUT /users/:id - Update user
router.put('/:id', verifyToken, updateUserValidation, auditLog('UPDATE_USER'), async (req, res) => {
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

    const { id } = req.params;
    const updateData = req.body;

    // Get existing user
    const existingUser = authService.getUserById(id);
    if (!existingUser) {
      return res.status(404).json({
        success: false,
        message: 'Pengguna tidak ditemukan'
      });
    }

    // Check if user can manage this user
    const canManage = canManageUser(req.user.role, req.user.opd, existingUser.role, existingUser.opd);
    
    if (!canManage && req.user.id !== id) {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk mengubah data pengguna ini'
      });
    }

    // If changing role, check permissions
    if (updateData.role && updateData.role !== existingUser.role) {
      const canChangeRole = canManageUser(req.user.role, req.user.opd, updateData.role, updateData.opd || existingUser.opd);
      
      if (!canChangeRole) {
        return res.status(403).json({
          success: false,
          message: 'Anda tidak memiliki izin untuk mengubah role pengguna ini'
        });
      }
    }

    // For Admin OPD, ensure they can only manage users in their OPD
    if (req.user.role === ROLES.ADMIN_OPD) {
      if (updateData.opd && req.user.opd !== updateData.opd) {
        return res.status(403).json({
          success: false,
          message: 'Anda hanya dapat mengelola pengguna untuk OPD Anda sendiri'
        });
      }
    }

    // Update user
    const updatedUser = await authService.updateUser(id, updateData);

    res.json({
      success: true,
      message: 'Data pengguna berhasil diperbarui',
      data: {
        user: updatedUser
      }
    });

  } catch (error) {
    console.error('Update user error:', error);
    res.status(400).json({
      success: false,
      message: error.message || 'Terjadi kesalahan saat memperbarui data pengguna'
    });
  }
});

// DELETE /users/:id - Delete user
router.delete('/:id', verifyToken, auditLog('DELETE_USER'), async (req, res) => {
  try {
    const { id } = req.params;

    // Get existing user
    const existingUser = authService.getUserById(id);
    if (!existingUser) {
      return res.status(404).json({
        success: false,
        message: 'Pengguna tidak ditemukan'
      });
    }

    // Prevent self-deletion
    if (req.user.id === id) {
      return res.status(400).json({
        success: false,
        message: 'Anda tidak dapat menghapus akun Anda sendiri'
      });
    }

    // Check if user can manage this user
    const canManage = canManageUser(req.user.role, req.user.opd, existingUser.role, existingUser.opd);
    
    if (!canManage) {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk menghapus pengguna ini'
      });
    }

    // Delete user
    await authService.deleteUser(id);

    res.json({
      success: true,
      message: 'Pengguna berhasil dihapus'
    });

  } catch (error) {
    console.error('Delete user error:', error);
    res.status(400).json({
      success: false,
      message: error.message || 'Terjadi kesalahan saat menghapus pengguna'
    });
  }
});

// GET /users/opd/:opdId - Get users by OPD
router.get('/opd/:opdId', verifyToken, auditLog('GET_USERS_BY_OPD'), async (req, res) => {
  try {
    const { opdId } = req.params;

    // Check if user can access this OPD's users
    const canAccess = req.user.role === ROLES.MASTER_ADMIN ||
                     req.user.role === ROLES.BAPPEDA ||
                     (req.user.role === ROLES.ADMIN_OPD && req.user.opd === opdId);

    if (!canAccess) {
      return res.status(403).json({
        success: false,
        message: 'Anda tidak memiliki izin untuk melihat pengguna OPD ini'
      });
    }

    const users = authService.getUsersByOPD(opdId);

    // Filter sensitive information
    const filteredUsers = users.map(user => ({
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
      opd: user.opd,
      fullName: user.fullName,
      isActive: user.isActive,
      createdAt: user.createdAt,
      lastLogin: user.lastLogin
    }));

    res.json({
      success: true,
      message: 'Daftar pengguna OPD berhasil diambil',
      data: {
        users: filteredUsers,
        total: filteredUsers.length,
        opd: opdId
      }
    });

  } catch (error) {
    console.error('Get users by OPD error:', error);
    res.status(500).json({
      success: false,
      message: 'Terjadi kesalahan saat mengambil daftar pengguna OPD'
    });
  }
});

module.exports = router;