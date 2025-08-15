# Proxy Header Cookie Handling - TS019fd955

Dokumentasi untuk menangani proxy header cookie `TS019fd955` dari server `dprkp.jakarta.go.id`.

## 🔍 Problem

Server `dprkp.jakarta.go.id` menggunakan load balancer atau proxy yang mengembalikan cookie `TS019fd955`. Cookie ini perlu ditangani dengan benar untuk memastikan:

1. Session affinity (sticky sessions)
2. Load balancer health checks
3. Proper cookie preservation
4. Real IP address detection

## 🛠️ Solution Implemented

### 1. Environment Configuration

```env
# Proxy Configuration
PROXY_COOKIE_NAME=TS019fd955
TRUST_PROXY=true
BEHIND_PROXY=true

# CORS Origins
ALLOWED_ORIGINS=https://dprkp.jakarta.go.id,https://www.dprkp.jakarta.go.id,https://app.dprkp.jakarta.go.id,https://admin.dprkp.jakarta.go.id

# Cookie Configuration
COOKIE_DOMAIN=.dprkp.jakarta.go.id
COOKIE_SECURE=true
COOKIE_SAME_SITE=lax
```

### 2. Proxy Middleware (`middleware/proxy.js`)

#### Features:
- **Proxy Cookie Handling**: Detects and preserves `TS019fd955` cookie
- **Real IP Detection**: Extracts real client IP from proxy headers
- **Cookie Preservation**: Ensures proxy cookies are maintained in responses
- **Session Affinity**: Handles load balancer session stickiness
- **Health Check Support**: Proper handling for load balancer health checks

#### Key Functions:

```javascript
// Handle proxy headers and cookies
handleProxyHeaders(req, res, next)

// Preserve proxy cookies in responses
preserveProxyCookies(req, res, next)

// Handle session affinity for load balancer
handleSessionAffinity(req, res, next)

// Health check support
handleProxyHealthCheck(req, res, next)
```

### 3. Real IP Address Detection

The system now properly detects real client IP addresses considering proxy headers:

```javascript
// Priority order for IP detection:
1. req.realIP (set by proxy middleware)
2. X-Forwarded-For header (first IP)
3. X-Real-IP header
4. req.ip (Express default)
```

### 4. Cookie Management

#### Proxy Cookie Preservation:
- Automatically detects `TS019fd955` cookie
- Preserves it in all responses
- Maintains proper cookie attributes for proxy environment

#### SSO Cookie Configuration:
- `accessToken`: HTTP-only, Secure, SameSite=lax
- `refreshToken`: HTTP-only, Secure, SameSite=lax
- `sessionId`: HTTP-only, Secure, SameSite=lax
- Domain: `.dprkp.jakarta.go.id`

### 5. Load Balancer Support

#### Health Check Endpoints:
- `GET /health` - Detailed health check with proxy info
- `GET /ping` - Simple ping/pong for load balancer

#### Session Affinity:
- Preserves proxy cookies for sticky sessions
- Handles session routing properly
- Maintains user session consistency

## 🔧 Implementation Details

### Server Configuration

```javascript
// Trust proxy settings
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? true : 1);

// Apply proxy middleware BEFORE other middleware
app.use(handleProxyHeaders);
app.use(preserveProxyCookies);
app.use(handleSessionAffinity);
app.use(handleProxyHealthCheck);
```

### Database Logging

All login attempts and audit logs now use real IP addresses:

```javascript
// Login attempts logged with real IP
await this.recordLoginAttempt(username, realIP, success, errorMessage);

// Sessions created with real IP
await database.execute(`
  INSERT INTO SSO_SESSIONS (
    SESSION_ID, USER_ID, USERNAME, ROLE, OPD, 
    IP_ADDRESS, USER_AGENT, ...
  ) VALUES (
    :sessionId, :userId, :username, :role, :opd,
    :ipAddress, :userAgent, ...
  )
`, {
  // ...
  ipAddress: realIP,
  // ...
});
```

### CORS Configuration

Updated CORS to support dprkp.jakarta.go.id domains:

```javascript
const corsOptions = {
  origin: function (origin, callback) {
    const allowedOrigins = [
      'https://dprkp.jakarta.go.id',
      'https://www.dprkp.jakarta.go.id',
      'https://app.dprkp.jakarta.go.id',
      'https://admin.dprkp.jakarta.go.id'
    ];
    // ... validation logic
  },
  credentials: true, // Important for cookies
  // ...
};
```

## 🧪 Testing

### 1. Health Check Test

```bash
curl -X GET https://your-sso-server.dprkp.jakarta.go.id/health \
  -H "Cookie: TS019fd955=your-proxy-cookie-value" \
  -v
```

Expected response includes proxy information:
```json
{
  "success": true,
  "message": "SSO Service is running",
  "proxy": {
    "realIP": "client-real-ip",
    "proxyCookie": "TS019fd955",
    "behindProxy": true
  }
}
```

### 2. Login Test with Proxy

```bash
curl -X POST https://your-sso-server.dprkp.jakarta.go.id/api/auth/login \
  -H "Content-Type: application/json" \
  -H "Cookie: TS019fd955=your-proxy-cookie-value" \
  -H "X-Forwarded-For: 192.168.1.100" \
  -H "X-Forwarded-Proto: https" \
  -d '{"username":"admin","password":"admin123"}' \
  -c cookies.txt \
  -v
```

### 3. Verify Cookie Preservation

Check that both SSO cookies and proxy cookies are set:
- `accessToken` (HTTP-only)
- `refreshToken` (HTTP-only)
- `sessionId` (HTTP-only)
- `TS019fd955` (preserved from proxy)

## 🚀 Deployment Considerations

### 1. Nginx Configuration

If using Nginx as reverse proxy:

```nginx
server {
    listen 443 ssl;
    server_name sso.dprkp.jakarta.go.id;
    
    # SSL configuration
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    location / {
        proxy_pass http://localhost:5300;
        
        # Proxy headers
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        
        # Cookie handling
        proxy_cookie_domain localhost .dprkp.jakarta.go.id;
        proxy_cookie_path / /;
        
        # WebSocket support (if needed)
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_cache_bypass $http_upgrade;
    }
}
```

### 2. Load Balancer Configuration

For load balancer with session affinity:

```yaml
# Example for cloud load balancer
sessionAffinity:
  type: "cookie"
  cookieName: "TS019fd955"
  cookieTTL: 86400 # 24 hours

healthCheck:
  path: "/ping"
  interval: 30
  timeout: 5
  healthyThreshold: 2
  unhealthyThreshold: 3
```

### 3. Environment Variables

Production environment:

```env
NODE_ENV=production
PORT=5300

# Proxy settings
PROXY_COOKIE_NAME=TS019fd955
TRUST_PROXY=true
BEHIND_PROXY=true

# Security
COOKIE_SECURE=true
COOKIE_DOMAIN=.dprkp.jakarta.go.id

# Database
DB_USER=system
DB_PASSWORD=Pusd4t1n2025
DB_CONNECT_STRING=10.15.38.162:1539/FREEPDB1

# CORS
ALLOWED_ORIGINS=https://dprkp.jakarta.go.id,https://www.dprkp.jakarta.go.id,https://app.dprkp.jakarta.go.id,https://admin.dprkp.jakarta.go.id
```

## 🔍 Monitoring

### Log Analysis

Monitor these log entries for proxy-related issues:

```javascript
// Proxy info logging (development)
console.log('Proxy Info:', {
  originalIP: req.ip,
  realIP: req.realIP,
  xForwardedFor: req.headers['x-forwarded-for'],
  xRealIP: req.headers['x-real-ip'],
  proxyCookie: req.proxyCookie,
  userAgent: req.headers['user-agent']
});
```

### Database Queries

Check real IP addresses in audit logs:

```sql
-- Check login attempts with real IPs
SELECT USERNAME, IP_ADDRESS, ATTEMPT_TIME, SUCCESS 
FROM SSO_LOGIN_ATTEMPTS 
ORDER BY ATTEMPT_TIME DESC;

-- Check active sessions with real IPs
SELECT USERNAME, IP_ADDRESS, CREATED_AT, LAST_ACTIVITY
FROM SSO_SESSIONS 
WHERE IS_ACTIVE = 1;
```

## 🛡️ Security Considerations

1. **IP Validation**: Validate that X-Forwarded-For headers come from trusted proxies
2. **Cookie Security**: Ensure proxy cookies don't contain sensitive information
3. **Session Hijacking**: Monitor for suspicious IP changes within sessions
4. **Rate Limiting**: Apply rate limiting based on real IP addresses

## 📞 Troubleshooting

### Common Issues:

1. **Proxy Cookie Not Preserved**
   - Check `PROXY_COOKIE_NAME` environment variable
   - Verify middleware order in server.js
   - Check cookie attributes in browser dev tools

2. **Wrong IP Address Logged**
   - Verify `TRUST_PROXY` setting
   - Check proxy headers in request
   - Ensure middleware is applied before auth routes

3. **CORS Issues**
   - Update `ALLOWED_ORIGINS` with correct domains
   - Check `credentials: true` in CORS config
   - Verify Origin header in requests

4. **Session Affinity Problems**
   - Check load balancer configuration
   - Verify proxy cookie is maintained
   - Monitor session consistency across requests

This implementation ensures proper handling of the `TS019fd955` proxy cookie while maintaining security and functionality of the SSO system.