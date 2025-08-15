const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const database = require('../config/database');

class AuthService {
  constructor() {
    this.loginAttempts = new Map(); // Keep in memory for rate limiting
  }

  // Generate JWT tokens
  generateTokens(user) {
    const payload = {
      id: user.ID,
      username: user.USERNAME,
      email: user.EMAIL,
      role: user.ROLE,
      opd: user.OPD,
      fullName: user.FULL_NAME,
      isActive: user.IS_ACTIVE === 1
    };

    const accessToken = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRES_IN
    });

    const refreshToken = jwt.sign(
      { id: user.ID, username: user.USERNAME },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_REFRESH_EXPIRES_IN }
    );

    return { accessToken, refreshToken };
  }

  // Check login attempts and lockout
  checkLoginAttempts(username) {
    const attempts = this.loginAttempts.get(username);
    if (!attempts) return true;

    const { count, lastAttempt } = attempts;
    const lockoutTime = parseInt(process.env.LOCKOUT_TIME);
    const maxAttempts = parseInt(process.env.MAX_LOGIN_ATTEMPTS);

    // Check if user is locked out
    if (count >= maxAttempts) {
      const timeSinceLastAttempt = Date.now() - lastAttempt;
      if (timeSinceLastAttempt < lockoutTime) {
        const remainingTime = Math.ceil((lockoutTime - timeSinceLastAttempt) / 60000);
        throw new Error(`Akun terkunci. Coba lagi dalam ${remainingTime} menit.`);
      } else {
        // Reset attempts after lockout period
        this.loginAttempts.delete(username);
      }
    }

    return true;
  }

  // Record failed login attempt
  recordFailedAttempt(username) {
    const attempts = this.loginAttempts.get(username) || { count: 0, lastAttempt: 0 };
    attempts.count += 1;
    attempts.lastAttempt = Date.now();
    this.loginAttempts.set(username, attempts);
  }

  // Clear login attempts on successful login
  clearLoginAttempts(username) {
    this.loginAttempts.delete(username);
  }

  // Get real IP address considering proxy
  getRealIP(req) {
    return req.realIP || req.ip || req.connection.remoteAddress;
  }

  // Record login attempt in database
  async recordLoginAttempt(username, ipAddress, success, errorMessage = null) {
    try {
      await database.execute(`
        INSERT INTO SSO_LOGIN_ATTEMPTS (
          ID, USERNAME, IP_ADDRESS, ATTEMPT_TIME, SUCCESS, ERROR_MESSAGE
        ) VALUES (
          :id, :username, :ipAddress, CURRENT_TIMESTAMP, :success, :errorMessage
        )
      `, {
        id: uuidv4(),
        username,
        ipAddress,
        success: success ? 1 : 0,
        errorMessage
      });
    } catch (error) {
      console.error('Error recording login attempt:', error);
    }
  }

  // Login user
  async login(username, password, req) {
    try {
      // Check login attempts
      this.checkLoginAttempts(username);

      // Get real IP address
      const realIP = this.getRealIP(req);

      // Find user in database
      const result = await database.execute(
        'SELECT * FROM SSO_USERS WHERE USERNAME = :username AND IS_ACTIVE = 1',
        { username }
      );

      if (result.rows.length === 0) {
        this.recordFailedAttempt(username);
        await this.recordLoginAttempt(username, realIP, false, 'User not found or inactive');
        throw new Error('Username atau password salah.');
      }

      const user = result.rows[0];

      // Verify password
      const isValidPassword = await bcrypt.compare(password, user.PASSWORD_HASH);
      if (!isValidPassword) {
        this.recordFailedAttempt(username);
        await this.recordLoginAttempt(username, realIP, false, 'Invalid password');
        throw new Error('Username atau password salah.');
      }

      // Clear login attempts
      this.clearLoginAttempts(username);

      // Update last login
      await database.execute(
        'UPDATE SSO_USERS SET LAST_LOGIN = CURRENT_TIMESTAMP WHERE ID = :id',
        { id: user.ID }
      );

      // Generate tokens
      const { accessToken, refreshToken } = this.generateTokens(user);

      // Create session
      const sessionId = uuidv4();
      await database.execute(`
        INSERT INTO SSO_SESSIONS (
          SESSION_ID, USER_ID, USERNAME, ROLE, OPD, CREATED_AT, LAST_ACTIVITY, 
          IP_ADDRESS, USER_AGENT, IS_ACTIVE
        ) VALUES (
          :sessionId, :userId, :username, :role, :opd, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
          :ipAddress, :userAgent, 1
        )
      `, {
        sessionId,
        userId: user.ID,
        username: user.USERNAME,
        role: user.ROLE,
        opd: user.OPD,
        ipAddress: realIP,
        userAgent: req.get('User-Agent')
      });

      // Record successful login attempt
      await this.recordLoginAttempt(username, realIP, true);

      return {
        user: {
          id: user.ID,
          username: user.USERNAME,
          email: user.EMAIL,
          role: user.ROLE,
          opd: user.OPD,
          fullName: user.FULL_NAME,
          lastLogin: new Date()
        },
        tokens: { accessToken, refreshToken },
        sessionId
      };
    } catch (error) {
      throw error;
    }
  }

  // Refresh access token
  async refreshToken(refreshToken) {
    try {
      const decoded = jwt.verify(refreshToken, process.env.JWT_SECRET);
      
      const result = await database.execute(
        'SELECT * FROM SSO_USERS WHERE ID = :id AND IS_ACTIVE = 1',
        { id: decoded.id }
      );
      
      if (result.rows.length === 0) {
        throw new Error('User tidak ditemukan atau tidak aktif.');
      }

      const user = result.rows[0];
      const { accessToken: newAccessToken } = this.generateTokens(user);
      return { accessToken: newAccessToken };
    } catch (error) {
      throw new Error('Refresh token tidak valid atau telah expired.');
    }
  }

  // Logout user
  async logout(sessionId) {
    try {
      if (sessionId) {
        await database.execute(
          'UPDATE SSO_SESSIONS SET IS_ACTIVE = 0 WHERE SESSION_ID = :sessionId',
          { sessionId }
        );
      }
      return true;
    } catch (error) {
      console.error('Logout error:', error);
      return true; // Don't fail logout even if session update fails
    }
  }

  // Get user by username
  async getUserByUsername(username) {
    try {
      const result = await database.execute(
        'SELECT * FROM SSO_USERS WHERE USERNAME = :username',
        { username }
      );

      if (result.rows.length === 0) {
        return null;
      }

      const user = result.rows[0];
      return {
        id: user.ID,
        username: user.USERNAME,
        email: user.EMAIL,
        role: user.ROLE,
        opd: user.OPD,
        fullName: user.FULL_NAME,
        isActive: user.IS_ACTIVE === 1,
        createdAt: user.CREATED_AT,
        lastLogin: user.LAST_LOGIN
      };
    } catch (error) {
      console.error('Error getting user by username:', error);
      return null;
    }
  }

  // Get user by ID
  async getUserById(id) {
    try {
      const result = await database.execute(
        'SELECT * FROM SSO_USERS WHERE ID = :id',
        { id }
      );

      if (result.rows.length === 0) {
        return null;
      }

      const user = result.rows[0];
      return {
        id: user.ID,
        username: user.USERNAME,
        email: user.EMAIL,
        role: user.ROLE,
        opd: user.OPD,
        fullName: user.FULL_NAME,
        isActive: user.IS_ACTIVE === 1,
        createdAt: user.CREATED_AT,
        lastLogin: user.LAST_LOGIN
      };
    } catch (error) {
      console.error('Error getting user by ID:', error);
      return null;
    }
  }

  // Create new user
  async createUser(userData) {
    try {
      const { username, email, password, role, opd, fullName } = userData;

      // Check if username already exists
      const existingUsername = await database.execute(
        'SELECT COUNT(*) as COUNT FROM SSO_USERS WHERE USERNAME = :username',
        { username }
      );

      if (existingUsername.rows[0].COUNT > 0) {
        throw new Error('Username sudah digunakan.');
      }

      // Check if email already exists
      const existingEmail = await database.execute(
        'SELECT COUNT(*) as COUNT FROM SSO_USERS WHERE EMAIL = :email',
        { email }
      );

      if (existingEmail.rows[0].COUNT > 0) {
        throw new Error('Email sudah digunakan.');
      }

      // Hash password
      const hashedPassword = await bcrypt.hash(password, parseInt(process.env.BCRYPT_ROUNDS));

      // Create user
      const userId = uuidv4();
      await database.execute(`
        INSERT INTO SSO_USERS (
          ID, USERNAME, EMAIL, PASSWORD_HASH, ROLE, OPD, FULL_NAME, IS_ACTIVE, CREATED_AT
        ) VALUES (
          :id, :username, :email, :password, :role, :opd, :fullName, 1, CURRENT_TIMESTAMP
        )
      `, {
        id: userId,
        username,
        email,
        password: hashedPassword,
        role,
        opd,
        fullName
      });

      return {
        id: userId,
        username,
        email,
        role,
        opd,
        fullName,
        isActive: true,
        createdAt: new Date()
      };
    } catch (error) {
      throw error;
    }
  }

  // Update user
  async updateUser(userId, updateData) {
    try {
      const user = await this.getUserById(userId);
      if (!user) {
        throw new Error('User tidak ditemukan.');
      }

      const updateFields = [];
      const binds = { id: userId };

      // Build dynamic update query
      Object.keys(updateData).forEach(key => {
        if (key === 'password') {
          updateFields.push('PASSWORD_HASH = :password');
          binds.password = bcrypt.hashSync(updateData[key], parseInt(process.env.BCRYPT_ROUNDS));
        } else if (key === 'username') {
          updateFields.push('USERNAME = :username');
          binds.username = updateData[key];
        } else if (key === 'email') {
          updateFields.push('EMAIL = :email');
          binds.email = updateData[key];
        } else if (key === 'role') {
          updateFields.push('ROLE = :role');
          binds.role = updateData[key];
        } else if (key === 'opd') {
          updateFields.push('OPD = :opd');
          binds.opd = updateData[key];
        } else if (key === 'fullName') {
          updateFields.push('FULL_NAME = :fullName');
          binds.fullName = updateData[key];
        } else if (key === 'isActive') {
          updateFields.push('IS_ACTIVE = :isActive');
          binds.isActive = updateData[key] ? 1 : 0;
        }
      });

      if (updateFields.length === 0) {
        return user;
      }

      updateFields.push('UPDATED_AT = CURRENT_TIMESTAMP');

      const sql = `UPDATE SSO_USERS SET ${updateFields.join(', ')} WHERE ID = :id`;
      await database.execute(sql, binds);

      return await this.getUserById(userId);
    } catch (error) {
      throw error;
    }
  }

  // Delete user
  async deleteUser(userId) {
    try {
      const result = await database.execute(
        'DELETE FROM SSO_USERS WHERE ID = :id',
        { id: userId }
      );

      if (result.rowsAffected === 0) {
        throw new Error('User tidak ditemukan.');
      }

      // Also deactivate all sessions for this user
      await database.execute(
        'UPDATE SSO_SESSIONS SET IS_ACTIVE = 0 WHERE USER_ID = :userId',
        { userId }
      );

      return true;
    } catch (error) {
      throw error;
    }
  }

  // Get all users (for admin)
  async getAllUsers() {
    try {
      const result = await database.execute(`
        SELECT ID, USERNAME, EMAIL, ROLE, OPD, FULL_NAME, IS_ACTIVE, CREATED_AT, UPDATED_AT, LAST_LOGIN
        FROM SSO_USERS
        ORDER BY CREATED_AT DESC
      `);

      return result.rows.map(user => ({
        id: user.ID,
        username: user.USERNAME,
        email: user.EMAIL,
        role: user.ROLE,
        opd: user.OPD,
        fullName: user.FULL_NAME,
        isActive: user.IS_ACTIVE === 1,
        createdAt: user.CREATED_AT,
        updatedAt: user.UPDATED_AT,
        lastLogin: user.LAST_LOGIN
      }));
    } catch (error) {
      console.error('Error getting all users:', error);
      return [];
    }
  }

  // Get users by OPD
  async getUsersByOPD(opd) {
    try {
      const result = await database.execute(`
        SELECT ID, USERNAME, EMAIL, ROLE, OPD, FULL_NAME, IS_ACTIVE, CREATED_AT, UPDATED_AT, LAST_LOGIN
        FROM SSO_USERS
        WHERE OPD = :opd
        ORDER BY CREATED_AT DESC
      `, { opd });

      return result.rows.map(user => ({
        id: user.ID,
        username: user.USERNAME,
        email: user.EMAIL,
        role: user.ROLE,
        opd: user.OPD,
        fullName: user.FULL_NAME,
        isActive: user.IS_ACTIVE === 1,
        createdAt: user.CREATED_AT,
        updatedAt: user.UPDATED_AT,
        lastLogin: user.LAST_LOGIN
      }));
    } catch (error) {
      console.error('Error getting users by OPD:', error);
      return [];
    }
  }

  // Validate session
  async validateSession(sessionId) {
    try {
      const result = await database.execute(`
        SELECT s.*, u.IS_ACTIVE as USER_ACTIVE
        FROM SSO_SESSIONS s
        JOIN SSO_USERS u ON s.USER_ID = u.ID
        WHERE s.SESSION_ID = :sessionId AND s.IS_ACTIVE = 1
      `, { sessionId });

      if (result.rows.length === 0) {
        return null;
      }

      const session = result.rows[0];
      
      // Check if user is still active
      if (session.USER_ACTIVE !== 1) {
        return null;
      }

      // Update last activity
      await database.execute(
        'UPDATE SSO_SESSIONS SET LAST_ACTIVITY = CURRENT_TIMESTAMP WHERE SESSION_ID = :sessionId',
        { sessionId }
      );

      return {
        userId: session.USER_ID,
        username: session.USERNAME,
        role: session.ROLE,
        opd: session.OPD,
        createdAt: session.CREATED_AT,
        lastActivity: new Date(),
        ip: session.IP_ADDRESS,
        userAgent: session.USER_AGENT
      };
    } catch (error) {
      console.error('Error validating session:', error);
      return null;
    }
  }

  // Clean expired sessions
  async cleanExpiredSessions() {
    try {
      const maxAge = parseInt(process.env.SESSION_MAX_AGE);
      const cutoffTime = new Date(Date.now() - maxAge);

      await database.execute(`
        UPDATE SSO_SESSIONS 
        SET IS_ACTIVE = 0 
        WHERE LAST_ACTIVITY < :cutoffTime AND IS_ACTIVE = 1
      `, { cutoffTime });

      console.log('Expired sessions cleaned');
    } catch (error) {
      console.error('Error cleaning expired sessions:', error);
    }
  }

  // Log audit trail
  async logAudit(auditData) {
    try {
      await database.execute(`
        INSERT INTO SSO_AUDIT_LOGS (
          ID, USER_ID, USERNAME, ROLE, OPD, ACTION, METHOD, URL, 
          IP_ADDRESS, USER_AGENT, SUCCESS, STATUS_CODE, TIMESTAMP, DETAILS
        ) VALUES (
          :id, :userId, :username, :role, :opd, :action, :method, :url,
          :ipAddress, :userAgent, :success, :statusCode, CURRENT_TIMESTAMP, :details
        )
      `, {
        id: uuidv4(),
        userId: auditData.userId,
        username: auditData.username,
        role: auditData.role,
        opd: auditData.opd,
        action: auditData.action,
        method: auditData.method,
        url: auditData.url,
        ipAddress: auditData.ip,
        userAgent: auditData.userAgent,
        success: auditData.success ? 1 : 0,
        statusCode: auditData.statusCode,
        details: auditData.details ? JSON.stringify(auditData.details) : null
      });
    } catch (error) {
      console.error('Error logging audit:', error);
    }
  }
}

module.exports = new AuthService();