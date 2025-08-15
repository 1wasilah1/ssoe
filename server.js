require('dotenv').config();
const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

// Import routes
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');

// Import services
const authService = require('./services/authService');
const database = require('./config/database');

// Import proxy middleware
const { 
  handleProxyHeaders, 
  preserveProxyCookies, 
  handleSessionAffinity, 
  logProxyInfo,
  handleProxyHealthCheck 
} = require('./middleware/proxy');

const app = express();
const PORT = process.env.PORT || 5300;

// Security middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
    },
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }
}));

// CORS configuration
const corsOptions = {
  origin: function (origin, callback) {
    const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:3000'];
    
    // Allow requests with no origin (like mobile apps or curl requests)
    if (!origin) return callback(null, true);
    
    if (allowedOrigins.indexOf(origin) !== -1) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true, // Important for cookies
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  exposedHeaders: ['Set-Cookie']
};

app.use(cors(corsOptions));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: {
    success: false,
    message: 'Terlalu banyak request dari IP ini. Coba lagi dalam 15 menit.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use(limiter);

// Body parsing middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Cookie parsing middleware
app.use(cookieParser());

// Trust proxy (important for rate limiting and IP detection)
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? true : 1);

// Proxy middleware - MUST be applied before other middleware
app.use(handleProxyHeaders);
app.use(preserveProxyCookies);
app.use(handleSessionAffinity);
app.use(handleProxyHealthCheck);

// Development logging for proxy info
if (process.env.NODE_ENV === 'development') {
  app.use(logProxyInfo);
}

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({
    success: true,
    message: 'SSO Service is running',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV || 'development',
    proxy: {
      realIP: req.realIP,
      proxyCookie: req.proxyCookie?.name,
      behindProxy: process.env.BEHIND_PROXY === 'true'
    }
  });
});

// Ping endpoint for load balancer
app.get('/ping', (req, res) => {
  res.status(200).send('pong');
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);

// Demo endpoint to show role-based access
app.get('/api/demo/public', (req, res) => {
  res.json({
    success: true,
    message: 'This is a public endpoint accessible to everyone',
    data: {
      publicInfo: 'Some public information',
      timestamp: new Date().toISOString()
    }
  });
});

// Protected demo endpoints
const { verifyToken, requirePermission, requireRole } = require('./middleware/auth');
const { ROLES, PERMISSIONS } = require('./config/roles');

app.get('/api/demo/protected', verifyToken, (req, res) => {
  res.json({
    success: true,
    message: 'This is a protected endpoint',
    data: {
      user: req.user,
      timestamp: new Date().toISOString()
    }
  });
});

app.get('/api/demo/admin-only', verifyToken, requireRole([ROLES.MASTER_ADMIN]), (req, res) => {
  res.json({
    success: true,
    message: 'This endpoint is only accessible by Master Admin',
    data: {
      user: req.user,
      timestamp: new Date().toISOString()
    }
  });
});

app.get('/api/demo/create-data', verifyToken, requirePermission(PERMISSIONS.CREATE_DATA), (req, res) => {
  res.json({
    success: true,
    message: 'This endpoint requires CREATE_DATA permission',
    data: {
      user: req.user,
      permission: PERMISSIONS.CREATE_DATA,
      timestamp: new Date().toISOString()
    }
  });
});

// Serve static files for demo frontend
app.use(express.static('public'));

// Default route
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'SSO System with HTTP-only Cookies and RBAC',
    version: '1.0.0',
    endpoints: {
      auth: {
        login: 'POST /api/auth/login',
        logout: 'POST /api/auth/logout',
        refresh: 'POST /api/auth/refresh',
        profile: 'GET /api/auth/me',
        validate: 'GET /api/auth/validate',
        changePassword: 'POST /api/auth/change-password'
      },
      users: {
        list: 'GET /api/users',
        get: 'GET /api/users/:id',
        create: 'POST /api/users',
        update: 'PUT /api/users/:id',
        delete: 'DELETE /api/users/:id',
        byOPD: 'GET /api/users/opd/:opdId'
      },
      demo: {
        public: 'GET /api/demo/public',
        protected: 'GET /api/demo/protected',
        adminOnly: 'GET /api/demo/admin-only',
        createData: 'GET /api/demo/create-data'
      }
    },
    defaultUsers: {
      masterAdmin: { username: 'admin', password: 'admin123' },
      bappeda: { username: 'bappeda', password: 'bappeda123' },
      adminOPD: { username: 'admin_opd1', password: 'opd123' },
      operatorOPD: { username: 'operator_opd1', password: 'operator123' },
      publik: { username: 'publik', password: 'publik123' }
    }
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Error:', err);

  // CORS error
  if (err.message === 'Not allowed by CORS') {
    return res.status(403).json({
      success: false,
      message: 'CORS: Origin tidak diizinkan'
    });
  }

  // JWT errors
  if (err.name === 'JsonWebTokenError') {
    return res.status(401).json({
      success: false,
      message: 'Token tidak valid'
    });
  }

  if (err.name === 'TokenExpiredError') {
    return res.status(401).json({
      success: false,
      message: 'Token telah expired'
    });
  }

  // Validation errors
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({
      success: false,
      message: 'Format JSON tidak valid'
    });
  }

  // Default error
  res.status(err.status || 500).json({
    success: false,
    message: err.message || 'Terjadi kesalahan pada server',
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
  });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({
    success: false,
    message: 'Endpoint tidak ditemukan',
    path: req.originalUrl
  });
});

// Clean expired sessions periodically
setInterval(() => {
  authService.cleanExpiredSessions();
}, 60 * 60 * 1000); // Every hour

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('SIGTERM received. Shutting down gracefully...');
  process.exit(0);
});

process.on('SIGINT', () => {
  console.log('SIGINT received. Shutting down gracefully...');
  process.exit(0);
});

// Initialize database and start server
async function startServer() {
  try {
    // Initialize database connection
    await database.initialize();
    
    // Start server
    app.listen(PORT, () => {
      console.log(`🚀 SSO Server running on port ${PORT}`);
      console.log(`📝 Environment: ${process.env.NODE_ENV || 'development'}`);
      console.log(`🔐 JWT Secret: ${process.env.JWT_SECRET ? 'Set' : 'Not Set'}`);
      console.log(`🍪 Cookies: ${process.env.COOKIE_SECURE === 'true' ? 'Secure' : 'Not Secure'}`);
      console.log(`🗄️  Database: Oracle (${process.env.DB_CONNECT_STRING})`);
      console.log(`\n📚 API Documentation available at: http://localhost:${PORT}`);
      console.log(`\n👥 Default Users:`);
      console.log(`   Master Admin: admin / admin123`);
      console.log(`   Bappeda: bappeda / bappeda123`);
      console.log(`   Admin OPD: admin_opd1 / opd123`);
      console.log(`   Operator OPD: operator_opd1 / operator123`);
      console.log(`   Publik: publik / publik123`);
    });
  } catch (error) {
    console.error('❌ Failed to start server:', error);
    process.exit(1);
  }
}

startServer();

module.exports = app;