const oracledb = require('oracledb');

// Oracle database configuration
const dbConfig = {
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  connectString: process.env.DB_CONNECT_STRING,
  poolMin: 2,
  poolMax: 10,
  poolIncrement: 1,
  poolTimeout: 60,
  stmtCacheSize: 23,
  // Enable auto commit for better performance
  autoCommit: true
};

class Database {
  constructor() {
    this.pool = null;
    this.isInitialized = false;
  }

  async initialize() {
    try {
      console.log('🔌 Connecting to Oracle Database...');
      
      // Create connection pool
      this.pool = await oracledb.createPool(dbConfig);
      this.isInitialized = true;
      
      console.log('✅ Oracle Database connected successfully');
      console.log(`📊 Pool created with ${dbConfig.poolMin}-${dbConfig.poolMax} connections`);
      
      // Create tables if they don't exist
      await this.createTables();
      
      return true;
    } catch (error) {
      console.error('❌ Oracle Database connection failed:', error);
      throw error;
    }
  }

  async getConnection() {
    if (!this.isInitialized) {
      throw new Error('Database not initialized. Call initialize() first.');
    }
    
    try {
      return await this.pool.getConnection();
    } catch (error) {
      console.error('Error getting database connection:', error);
      throw error;
    }
  }

  async execute(sql, binds = [], options = {}) {
    let connection;
    try {
      connection = await this.getConnection();
      const result = await connection.execute(sql, binds, {
        outFormat: oracledb.OUT_FORMAT_OBJECT,
        autoCommit: true,
        ...options
      });
      return result;
    } catch (error) {
      console.error('Database execute error:', error);
      throw error;
    } finally {
      if (connection) {
        try {
          await connection.close();
        } catch (error) {
          console.error('Error closing connection:', error);
        }
      }
    }
  }

  async createTables() {
    try {
      console.log('📋 Creating database tables...');

      // Create USERS table
      const createUsersTable = `
        BEGIN
          EXECUTE IMMEDIATE 'CREATE TABLE SSO_USERS (
            ID VARCHAR2(36) PRIMARY KEY,
            USERNAME VARCHAR2(50) UNIQUE NOT NULL,
            EMAIL VARCHAR2(100) UNIQUE NOT NULL,
            PASSWORD_HASH VARCHAR2(255) NOT NULL,
            ROLE VARCHAR2(50) NOT NULL,
            OPD VARCHAR2(50),
            FULL_NAME VARCHAR2(100) NOT NULL,
            IS_ACTIVE NUMBER(1) DEFAULT 1,
            CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UPDATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            LAST_LOGIN TIMESTAMP
          )';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN -- Table already exists
              RAISE;
            END IF;
        END;
      `;

      await this.execute(createUsersTable);

      // Create SESSIONS table
      const createSessionsTable = `
        BEGIN
          EXECUTE IMMEDIATE 'CREATE TABLE SSO_SESSIONS (
            SESSION_ID VARCHAR2(36) PRIMARY KEY,
            USER_ID VARCHAR2(36) NOT NULL,
            USERNAME VARCHAR2(50) NOT NULL,
            ROLE VARCHAR2(50) NOT NULL,
            OPD VARCHAR2(50),
            CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            LAST_ACTIVITY TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            IP_ADDRESS VARCHAR2(45),
            USER_AGENT VARCHAR2(500),
            IS_ACTIVE NUMBER(1) DEFAULT 1,
            CONSTRAINT FK_SESSION_USER FOREIGN KEY (USER_ID) REFERENCES SSO_USERS(ID)
          )';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN -- Table already exists
              RAISE;
            END IF;
        END;
      `;

      await this.execute(createSessionsTable);

      // Create LOGIN_ATTEMPTS table
      const createLoginAttemptsTable = `
        BEGIN
          EXECUTE IMMEDIATE 'CREATE TABLE SSO_LOGIN_ATTEMPTS (
            ID VARCHAR2(36) PRIMARY KEY,
            USERNAME VARCHAR2(50) NOT NULL,
            IP_ADDRESS VARCHAR2(45),
            ATTEMPT_TIME TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            SUCCESS NUMBER(1) DEFAULT 0,
            ERROR_MESSAGE VARCHAR2(500)
          )';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN -- Table already exists
              RAISE;
            END IF;
        END;
      `;

      await this.execute(createLoginAttemptsTable);

      // Create AUDIT_LOGS table
      const createAuditLogsTable = `
        BEGIN
          EXECUTE IMMEDIATE 'CREATE TABLE SSO_AUDIT_LOGS (
            ID VARCHAR2(36) PRIMARY KEY,
            USER_ID VARCHAR2(36),
            USERNAME VARCHAR2(50),
            ROLE VARCHAR2(50),
            OPD VARCHAR2(50),
            ACTION VARCHAR2(100) NOT NULL,
            METHOD VARCHAR2(10),
            URL VARCHAR2(500),
            IP_ADDRESS VARCHAR2(45),
            USER_AGENT VARCHAR2(500),
            SUCCESS NUMBER(1) DEFAULT 1,
            STATUS_CODE NUMBER(3),
            TIMESTAMP TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            DETAILS CLOB
          )';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN -- Table already exists
              RAISE;
            END IF;
        END;
      `;

      await this.execute(createAuditLogsTable);

      // Create indexes for better performance
      const createIndexes = [
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_USERS_USERNAME ON SSO_USERS(USERNAME)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_USERS_EMAIL ON SSO_USERS(EMAIL)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_USERS_ROLE ON SSO_USERS(ROLE)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_USERS_OPD ON SSO_USERS(OPD)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_SESSIONS_USER_ID ON SSO_SESSIONS(USER_ID)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_SESSIONS_ACTIVE ON SSO_SESSIONS(IS_ACTIVE)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_LOGIN_ATTEMPTS_USERNAME ON SSO_LOGIN_ATTEMPTS(USERNAME)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`,
        
        `BEGIN
          EXECUTE IMMEDIATE 'CREATE INDEX IDX_AUDIT_USER_ID ON SSO_AUDIT_LOGS(USER_ID)';
        EXCEPTION
          WHEN OTHERS THEN
            IF SQLCODE != -955 THEN
              RAISE;
            END IF;
        END;`
      ];

      for (const indexSql of createIndexes) {
        await this.execute(indexSql);
      }

      console.log('✅ Database tables created successfully');
      
      // Insert default users if they don't exist
      await this.insertDefaultUsers();
      
    } catch (error) {
      console.error('❌ Error creating database tables:', error);
      throw error;
    }
  }

  async insertDefaultUsers() {
    try {
      console.log('👥 Inserting default users...');
      
      const bcrypt = require('bcryptjs');
      const { v4: uuidv4 } = require('uuid');
      
      const defaultUsers = [
        {
          id: uuidv4(),
          username: 'admin',
          email: 'admin@dprkp.jakarta.go.id',
          password: await bcrypt.hash('admin123', 12),
          role: 'MASTER_ADMIN',
          opd: null,
          fullName: 'Master Administrator'
        },
        {
          id: uuidv4(),
          username: 'bappeda',
          email: 'bappeda@dprkp.jakarta.go.id',
          password: await bcrypt.hash('bappeda123', 12),
          role: 'BAPPEDA',
          opd: 'BAPPEDA',
          fullName: 'Kepala Bappeda'
        },
        {
          id: uuidv4(),
          username: 'admin_opd1',
          email: 'admin.opd1@dprkp.jakarta.go.id',
          password: await bcrypt.hash('opd123', 12),
          role: 'ADMIN_OPD',
          opd: 'OPD_001',
          fullName: 'Admin OPD Dinas Pendidikan'
        },
        {
          id: uuidv4(),
          username: 'operator_opd1',
          email: 'operator.opd1@dprkp.jakarta.go.id',
          password: await bcrypt.hash('operator123', 12),
          role: 'OPERATOR_OPD',
          opd: 'OPD_001',
          fullName: 'Operator OPD Dinas Pendidikan'
        },
        {
          id: uuidv4(),
          username: 'publik',
          email: 'publik@dprkp.jakarta.go.id',
          password: await bcrypt.hash('publik123', 12),
          role: 'PUBLIK',
          opd: null,
          fullName: 'User Publik'
        }
      ];

      for (const user of defaultUsers) {
        // Check if user already exists
        const existingUser = await this.execute(
          'SELECT COUNT(*) as COUNT FROM SSO_USERS WHERE USERNAME = :username',
          { username: user.username }
        );

        if (existingUser.rows[0].COUNT === 0) {
          await this.execute(`
            INSERT INTO SSO_USERS (
              ID, USERNAME, EMAIL, PASSWORD_HASH, ROLE, OPD, FULL_NAME, IS_ACTIVE, CREATED_AT
            ) VALUES (
              :id, :username, :email, :password, :role, :opd, :fullName, 1, CURRENT_TIMESTAMP
            )
          `, {
            id: user.id,
            username: user.username,
            email: user.email,
            password: user.password,
            role: user.role,
            opd: user.opd,
            fullName: user.fullName
          });
          
          console.log(`✅ Created default user: ${user.username}`);
        }
      }
      
      console.log('✅ Default users setup completed');
    } catch (error) {
      console.error('❌ Error inserting default users:', error);
      throw error;
    }
  }

  async close() {
    try {
      if (this.pool) {
        await this.pool.close(10); // 10 seconds timeout
        console.log('🔌 Database connection pool closed');
      }
    } catch (error) {
      console.error('Error closing database pool:', error);
    }
  }

  // Health check
  async healthCheck() {
    try {
      const result = await this.execute('SELECT 1 as HEALTH FROM DUAL');
      return result.rows[0].HEALTH === 1;
    } catch (error) {
      console.error('Database health check failed:', error);
      return false;
    }
  }
}

// Create singleton instance
const database = new Database();

module.exports = database;