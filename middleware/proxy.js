// Proxy middleware to handle load balancer/proxy server cookies and headers

const handleProxyHeaders = (req, res, next) => {
  // Handle proxy cookie (TS019fd955)
  const proxyCookieName = process.env.PROXY_COOKIE_NAME || 'TS019fd955';
  
  // Store proxy cookie if it exists
  if (req.cookies[proxyCookieName]) {
    req.proxyCookie = {
      name: proxyCookieName,
      value: req.cookies[proxyCookieName]
    };
  }

  // Handle X-Forwarded headers from proxy
  if (req.headers['x-forwarded-for']) {
    req.realIP = req.headers['x-forwarded-for'].split(',')[0].trim();
  } else if (req.headers['x-real-ip']) {
    req.realIP = req.headers['x-real-ip'];
  } else {
    req.realIP = req.ip;
  }

  // Handle X-Forwarded-Proto for HTTPS detection behind proxy
  if (req.headers['x-forwarded-proto']) {
    req.protocol = req.headers['x-forwarded-proto'];
    req.secure = req.protocol === 'https';
  }

  // Handle X-Forwarded-Host
  if (req.headers['x-forwarded-host']) {
    req.hostname = req.headers['x-forwarded-host'];
  }

  // Store original response cookie method
  const originalCookie = res.cookie;
  
  // Override cookie method to handle proxy environment
  res.cookie = function(name, value, options = {}) {
    // Adjust cookie options for proxy environment
    const proxyOptions = {
      ...options,
      secure: process.env.NODE_ENV === 'production' ? true : options.secure,
      sameSite: options.sameSite || 'lax',
      domain: options.domain || process.env.COOKIE_DOMAIN,
      httpOnly: options.httpOnly !== false // Default to true unless explicitly set to false
    };

    // Call original cookie method with adjusted options
    return originalCookie.call(this, name, value, proxyOptions);
  };

  // Store original response clearCookie method
  const originalClearCookie = res.clearCookie;
  
  // Override clearCookie method
  res.clearCookie = function(name, options = {}) {
    const proxyOptions = {
      ...options,
      secure: process.env.NODE_ENV === 'production' ? true : options.secure,
      sameSite: options.sameSite || 'lax',
      domain: options.domain || process.env.COOKIE_DOMAIN,
      httpOnly: options.httpOnly !== false
    };

    return originalClearCookie.call(this, name, proxyOptions);
  };

  next();
};

// Middleware to preserve proxy cookies in responses
const preserveProxyCookies = (req, res, next) => {
  // Store original json method
  const originalJson = res.json;
  
  // Override json method to preserve proxy cookies
  res.json = function(data) {
    // If we have a proxy cookie, ensure it's preserved
    if (req.proxyCookie && !res.getHeader('Set-Cookie')?.includes(req.proxyCookie.name)) {
      // Re-set the proxy cookie to ensure it's maintained
      res.cookie(req.proxyCookie.name, req.proxyCookie.value, {
        httpOnly: false, // Proxy cookies are usually not httpOnly
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
      });
    }
    
    // Call original json method
    return originalJson.call(this, data);
  };
  
  next();
};

// Middleware to handle proxy session affinity
const handleSessionAffinity = (req, res, next) => {
  const proxyCookieName = process.env.PROXY_COOKIE_NAME || 'TS019fd955';
  
  // If this is a login request and we don't have a proxy cookie, 
  // we might need to handle session affinity
  if (req.path === '/api/auth/login' && req.method === 'POST') {
    // Store the proxy cookie value for session affinity
    if (req.cookies[proxyCookieName]) {
      req.sessionAffinity = req.cookies[proxyCookieName];
    }
  }
  
  next();
};

// Middleware to log proxy information for debugging
const logProxyInfo = (req, res, next) => {
  if (process.env.NODE_ENV === 'development') {
    console.log('Proxy Info:', {
      originalIP: req.ip,
      realIP: req.realIP,
      xForwardedFor: req.headers['x-forwarded-for'],
      xRealIP: req.headers['x-real-ip'],
      xForwardedProto: req.headers['x-forwarded-proto'],
      xForwardedHost: req.headers['x-forwarded-host'],
      proxyCookie: req.proxyCookie,
      userAgent: req.headers['user-agent']
    });
  }
  
  next();
};

// Helper function to get real client IP
const getRealClientIP = (req) => {
  return req.realIP || req.ip;
};

// Helper function to check if request is from trusted proxy
const isFromTrustedProxy = (req) => {
  const trustedProxies = [
    '10.15.38.162', // Your Oracle DB server
    '127.0.0.1',
    'localhost'
  ];
  
  const clientIP = req.ip;
  return trustedProxies.some(proxy => clientIP.includes(proxy));
};

// Middleware to handle proxy health checks
const handleProxyHealthCheck = (req, res, next) => {
  // Handle load balancer health checks
  if (req.path === '/health' || req.path === '/ping') {
    // Ensure proxy cookie is maintained for health checks
    const proxyCookieName = process.env.PROXY_COOKIE_NAME || 'TS019fd955';
    
    if (req.cookies[proxyCookieName]) {
      res.cookie(proxyCookieName, req.cookies[proxyCookieName], {
        httpOnly: false,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax'
      });
    }
  }
  
  next();
};

module.exports = {
  handleProxyHeaders,
  preserveProxyCookies,
  handleSessionAffinity,
  logProxyInfo,
  handleProxyHealthCheck,
  getRealClientIP,
  isFromTrustedProxy
};