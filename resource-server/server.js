/**
 * resource-server/server.js  (Protected Resource, localhost:9002)
 * ---------------------------------------------------------------------------
 * 강의 OAuth 2.0 34p 의 protectedResource.js 역할.
 * 클라이언트(서비스 A/B)가 보낸 "Authorization: Bearer <Access Token>" 을
 * Keycloak 공개키(JWKS)로 직접 검증한 뒤에만 JSON 데이터를 돌려준다.
 *
 *  - 서명(RS256)   : Keycloak 의 개인키로 서명된 토큰인지 → 위조 방지
 *  - iss           : 우리 Keycloak realm 이 발급했는지
 *  - aud           : 이 리소스 서버(protected-resource)용으로 발급된 토큰인지
 *  - exp           : 만료되지 않았는지
 */
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { createRemoteJWKSet, jwtVerify } = require('jose');
const tls = require('../lib/tls');

try {
  process.loadEnvFile(path.join(__dirname, '.env'));
} catch {
  /* 기본값 사용 */
}

const PORT = Number(process.env.PORT || 9002);
const ISSUER = process.env.KEYCLOAK_ISSUER || 'http://localhost:8080/realms/sso-assignment';
const AUDIENCE = process.env.RESOURCE_AUDIENCE || 'protected-resource';

let jwks = null;
async function getJwks() {
  if (!jwks) {
    const meta = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
    jwks = createRemoteJWKSet(new URL(meta.jwks_uri));
  }
  return jwks;
}

const app = express();
app.disable('x-powered-by');

/** Bearer 토큰 검증 미들웨어 (RFC 6750) */
async function requireBearer(req, res, next) {
  const m = (req.get('authorization') || '').match(/^Bearer\s+(\S+)$/i);
  if (!m) {
    return res
      .status(401)
      .set('WWW-Authenticate', 'Bearer realm="protected-resource"')
      .json({ error: 'invalid_request', error_description: 'Authorization: Bearer <access_token> 헤더가 없습니다.' });
  }
  try {
    const { payload, protectedHeader } = await jwtVerify(m[1], await getJwks(), {
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithms: ['RS256'],
    });
    req.token = payload;
    req.tokenHeader = protectedHeader;
    next();
  } catch (err) {
    res
      .status(401)
      .set('WWW-Authenticate', `Bearer error="invalid_token", error_description="${err.code || 'invalid'}"`)
      .json({ error: 'invalid_token', error_description: err.message });
  }
}

/** 사용자(sub)별로 항상 같은 값이 나오는 데모 데이터 */
const seeded = (sub, mod) => crypto.createHash('sha256').update(sub).digest().readUInt32BE(0) % mod;

const dataByClient = {
  'service-a': (t) => ({
    service: 'INU Mall (서비스 A)',
    membership: ['SILVER', 'GOLD', 'VIP'][seeded(t.sub, 3)],
    points: 1000 + seeded(t.sub, 9000),
    coupons: ['WELCOME-10%', 'FREE-SHIPPING'],
  }),
  'service-b': (t) => ({
    service: 'INU Secure Notes (서비스 B)',
    storage_plan: 'Secure 5GB',
    used_kb: 10 + seeded(t.sub, 500),
    encryption: 'AES-256-GCM (사용자별 키, HKDF-SHA256 유도)',
  }),
};

app.all('/resource', requireBearer, (req, res) => {
  const t = req.token;
  console.log(`[resource] ${req.method} /resource  azp=${t.azp} user=${t.preferred_username}`);
  res.json({
    name: 'Protected Resource',
    description: 'This data has been protected by OAuth 2.0 (Keycloak Access Token)',
    requested_by_client: t.azp,
    user: { sub: t.sub, username: t.preferred_username, name: t.name, email: t.email },
    data: (dataByClient[t.azp] || (() => ({})))(t),
    token_check: {
      signature: `${req.tokenHeader.alg} ✔ (kid=${req.tokenHeader.kid})`,
      iss: `${t.iss} ✔`,
      aud: t.aud,
      scope: t.scope,
      expires_at: new Date(t.exp * 1000).toISOString(),
    },
  });
});

app.get('/', (req, res) =>
  res.json({
    name: 'Protected Resource Server',
    issuer: ISSUER,
    audience: AUDIENCE,
    endpoints: { 'POST /resource': 'Authorization: Bearer <Keycloak Access Token> 필요' },
  })
);

tls.listen(app, PORT, () =>
  console.log(`[resource] Protected Resource → ${tls.scheme}://localhost:${PORT}  (issuer=${ISSUER})`)
);
