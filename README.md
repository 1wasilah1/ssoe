# SSO System with HTTP-only Cookies and RBAC

Sistem Single Sign-On (SSO) dengan HTTP-only cookies dan Role-Based Access Control (RBAC) untuk DPRKP Jakarta menggunakan Oracle Database.

## 🚀 Features

- **Single Sign-On (SSO)** dengan HTTP-only cookies untuk keamanan maksimal
- **Role-Based Access Control (RBAC)** dengan 7 level pengguna
- **Oracle Database** integration dengan connection pooling
- **JWT Authentication** dengan refresh token mechanism
- **Audit Trail** untuk semua aktivitas pengguna
- **Rate Limiting** untuk mencegah brute force attacks
- **Session Management** dengan automatic cleanup
- **CORS Support** untuk cross-origin requests
- **Security Headers** dengan Helmet.js

## 🏗️ Architecture

### Database Schema
- `SSO_USERS` - Data pengguna
- `SSO_SESSIONS` - Session management
- `SSO_LOGIN_ATTEMPTS` - Log percobaan login
- `SSO_AUDIT_LOGS` - Audit trail aktivitas

### Role Hierarchy
1. **MASTER_ADMIN** - Akses penuh ke seluruh sistem
2. **BAPPEDA** - Monitoring & rekap lintas OPD
3. **ADMIN_OPD** - Administrator level OPD
4. **OPERATOR_OPD** - Petugas input data OPD
5. **KEPALA_OPD** - Monitoring level OPD
6. **PJ_PROYEK** - Penanggung jawab proyek
7. **PUBLIK** - Akses data publik saja

## 📋 Prerequisites

- Node.js 16+ 
- Oracle Database 12c+
- Oracle Instant Client (untuk oracledb package)

## 🛠️ Installation

1. Clone repository:
```bash
git clone <repository-url>
cd ssoe
```

2. Install dependencies:
```bash
npm install
```

3. Setup environment variables:
```bash
cp .env.example .env
# Edit .env dengan konfigurasi yang sesuai
```

4. Install Oracle Instant Client (jika belum ada):
   - Download dari Oracle website
   - Extract dan set environment variables
   - Atau gunakan Docker dengan Oracle image

5. Start server:
```bash
# Development
npm run dev

# Production
npm start
```

## ⚙️ Configuration

### Environment Variables

```env
# Server Configuration
PORT=5300
NODE_ENV=production

# JWT Configuration
JWT_SECRET=supersecret
JWT_EXPIRES_IN=24h
JWT_REFRESH_EXPIRES_IN=7d

# Session Configuration
SESSION_SECRET=supersecret-session-key-dprkp-2025
SESSION_MAX_AGE=86400000

# Cookie Configuration
COOKIE_DOMAIN=.dprkp.jakarta.go.id
COOKIE_SECURE=true
COOKIE_SAME_SITE=lax

# Oracle Database Configuration
DB_USER=system
DB_PASSWORD=Pusd4t1n2025
DB_CONNECT_STRING=10.15.38.162:1539/FREEPDB1

# Security
BCRYPT_ROUNDS=12
MAX_LOGIN_ATTEMPTS=5
LOCKOUT_TIME=900000

# CORS
ALLOWED_ORIGINS=https://app.dprkp.jakarta.go.id,https://admin.dprkp.jakarta.go.id
```

### Database Setup

Database tables akan dibuat otomatis saat server pertama kali dijalankan. Default users juga akan di-insert otomatis:

- **admin** / admin123 (Master Admin)
- **bappeda** / bappeda123 (Bappeda)
- **admin_opd1** / opd123 (Admin OPD)
- **operator_opd1** / operator123 (Operator OPD)
- **publik** / publik123 (Publik)

## 📚 API Documentation

### Authentication Endpoints

#### POST /api/auth/login
Login pengguna dan set HTTP-only cookies.

**Request:**
```json
{
  "username": "admin",
  "password": "admin123"
}
```

**Response:**
```json
{
  "success": true,
  "message": "Login berhasil",
  "data": {
    "user": {
      "id": "uuid",
      "username": "admin",
      "role": "MASTER_ADMIN",
      "fullName": "Master Administrator"
    },
    "permissions": ["view_public_data", "manage_users_global", ...],
    "sessionId": "session-uuid"
  }
}
```

#### POST /api/auth/logout
Logout pengguna dan clear cookies.

#### POST /api/auth/refresh
Refresh access token menggunakan refresh token.

#### GET /api/auth/me
Get informasi pengguna yang sedang login.

#### GET /api/auth/validate
Validasi token dan return user info + permissions.

### User Management Endpoints

#### GET /api/users
Get daftar pengguna (sesuai role dan OPD).

#### POST /api/users
Buat pengguna baru.

**Request:**
```json
{
  "username": "newuser",
  "email": "user@dprkp.jakarta.go.id",
  "password": "password123",
  "role": "OPERATOR_OPD",
  "opd": "OPD_001",
  "fullName": "Nama Lengkap"
}
```

#### PUT /api/users/:id
Update data pengguna.

#### DELETE /api/users/:id
Hapus pengguna.

#### GET /api/users/opd/:opdId
Get pengguna berdasarkan OPD.

### Demo Endpoints

#### GET /api/demo/public
Endpoint publik tanpa autentikasi.

#### GET /api/demo/protected
Endpoint yang memerlukan login.

#### GET /api/demo/admin-only
Endpoint khusus Master Admin.

#### GET /api/demo/create-data
Endpoint yang memerlukan permission CREATE_DATA.

## 🔐 Security Features

### HTTP-only Cookies
- Access token disimpan dalam HTTP-only cookie
- Refresh token juga dalam HTTP-only cookie
- Secure flag untuk HTTPS
- SameSite protection

### Rate Limiting
- Global rate limit: 100 requests per 15 minutes
- Login rate limit: 5 attempts per 15 minutes
- Account lockout: 5 failed attempts = 15 minutes lockout

### Password Security
- BCrypt hashing dengan 12 rounds
- Password minimum 6 karakter
- Password change endpoint tersedia

### Audit Trail
- Semua aktivitas dicatat dalam database
- Include user info, IP address, user agent
- Success/failure status tracking

## 🎯 Role-Based Permissions

### Permission Matrix

| Permission | Master Admin | Bappeda | Admin OPD | Operator OPD | Kepala OPD | PJ Proyek | Publik |
|------------|--------------|---------|-----------|--------------|------------|-----------|--------|
| View Public Data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| View Detail Data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| Create Data | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ | ❌ |
| Edit Data | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ | ❌ |
| Delete Data | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ |
| Manage Users (Global) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Manage Users (OPD) | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ |

### OPD Data Access
- Master Admin: Akses semua OPD
- Bappeda: Lihat semua OPD (read-only)
- Admin/Operator/Kepala OPD: Hanya OPD sendiri
- PJ Proyek: Berdasarkan assignment proyek

## 🚀 Deployment

### Production Checklist

1. **Environment Variables**
   - Set `NODE_ENV=production`
   - Use strong `JWT_SECRET`
   - Configure proper `COOKIE_DOMAIN`
   - Set `COOKIE_SECURE=true`

2. **Database**
   - Ensure Oracle DB is accessible
   - Configure connection pooling
   - Set up backup strategy

3. **Security**
   - Configure CORS origins
   - Set up reverse proxy (nginx)
   - Enable HTTPS
   - Configure firewall

4. **Monitoring**
   - Set up logging
   - Monitor database connections
   - Track audit logs
   - Set up alerts

### Docker Deployment

```dockerfile
FROM node:18-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production

COPY . .
EXPOSE 5300

CMD ["npm", "start"]
```

### Nginx Configuration

```nginx
server {
    listen 443 ssl;
    server_name sso.dprkp.jakarta.go.id;
    
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    location / {
        proxy_pass http://localhost:5300;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## 🧪 Testing

### Manual Testing
1. Akses `http://localhost:5300` untuk demo interface
2. Test login dengan default users
3. Test role-based access ke berbagai endpoints

### API Testing dengan curl

```bash
# Login
curl -X POST http://localhost:5300/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' \
  -c cookies.txt

# Test protected endpoint
curl -X GET http://localhost:5300/api/demo/protected \
  -b cookies.txt

# Logout
curl -X POST http://localhost:5300/api/auth/logout \
  -b cookies.txt
```

## 📝 Logging

### Audit Logs
Semua aktivitas pengguna dicatat dalam tabel `SSO_AUDIT_LOGS`:
- User ID dan info
- Action yang dilakukan
- HTTP method dan URL
- IP address dan User Agent
- Success/failure status
- Timestamp

### Application Logs
- Database connection status
- Authentication attempts
- Error messages
- Performance metrics

## 🔧 Troubleshooting

### Common Issues

1. **Oracle Connection Error**
   - Check Oracle Instant Client installation
   - Verify connection string format
   - Ensure database is accessible

2. **Cookie Issues**
   - Check COOKIE_DOMAIN setting
   - Verify HTTPS configuration
   - Check SameSite policy

3. **CORS Errors**
   - Configure ALLOWED_ORIGINS properly
   - Check preflight requests
   - Verify credentials setting

4. **JWT Token Issues**
   - Check JWT_SECRET configuration
   - Verify token expiration settings
   - Check system clock synchronization

## 📞 Support

Untuk support dan pertanyaan:
- Email: support@dprkp.jakarta.go.id
- Internal: Tim PUSDATIN DPRKP

## 📄 License

Copyright © 2025 DPRKP Jakarta. All rights reserved.