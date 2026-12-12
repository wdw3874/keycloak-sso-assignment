/**
 * lib/oidc.js
 * ---------------------------------------------------------------------------
 * Keycloak(OpenID Provider)와 통신하는 최소한의 OIDC 클라이언트.
 * 라이브러리에 숨기지 않고 Authorization Code Flow의 각 단계를 직접 구현했다.
 *
 *  1) Discovery        : /.well-known/openid-configuration 에서 엔드포인트/JWKS 주소 획득
 *  2) 인가 요청         : state(CSRF 방지) + nonce(재전송 방지) + PKCE(S256) 생성 후 /auth 로 302
 *  3) 토큰 교환         : 백엔드 ↔ Keycloak 서버 간 통신으로 code → ID/Access Token 교환
 *  4) ID Token 검증     : Keycloak 공개키(JWKS)로 RS256 서명 + iss/aud/exp/nonce 검증
 *  5) 로그아웃          : RP-Initiated Logout(end_session_endpoint)
 *  6) Back-Channel 로그아웃 : Keycloak이 보내는 logout_token(JWT) 서명 검증
 */
const crypto = require('node:crypto');
const { createRemoteJWKSet, jwtVerify, decodeProtectedHeader } = require('jose');

/** 암호학적으로 안전한 난수(32바이트) → base64url 문자열 */
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

/** PKCE: code_challenge = BASE64URL( SHA-256( code_verifier ) ) */
const pkceChallenge = (verifier) =>
  crypto.createHash('sha256').update(verifier).digest('base64url');

const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

class OidcClient {
  /**
   * @param {object} cfg
   * @param {string} cfg.issuer        예) http://localhost:8080/realms/sso-assignment
   * @param {string} cfg.clientId      예) service-a
   * @param {string} cfg.clientSecret  Keycloak Client > Credentials 의 Client secret
   * @param {string} cfg.redirectUri   예) http://localhost:9000/callback
   */
  constructor({ issuer, clientId, clientSecret, redirectUri }) {
    this.issuer = issuer;
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.redirectUri = redirectUri;
    this.metadata = null;
    this.jwks = null;
  }

  /** (1) OIDC Discovery – Keycloak이 아직 기동 중이면 재시도 */
  async discover({ retries = 60, delayMs = 2000 } = {}) {
    const url = `${this.issuer}/.well-known/openid-configuration`;
    for (let i = 1; i <= retries; i++) {
      try {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        this.metadata = await res.json();
        // JWKS(JSON Web Key Set): Keycloak realm의 서명 공개키 목록 (자동 캐싱/키 회전 대응)
        this.jwks = createRemoteJWKSet(new URL(this.metadata.jwks_uri));
        return this.metadata;
      } catch (err) {
        if (i === retries) throw new Error(`OIDC discovery 실패 (${url}): ${err.message}`);
        console.log(`[oidc] Keycloak 대기 중... (${i}/${retries}) ${err.message}`);
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
  }

  get ready() {
    return Boolean(this.metadata);
  }

  /** (2) 로그인 시작: 인가 요청 URL과, 세션에 저장할 일회용 값(state/nonce/verifier) 생성 */
  createAuthRequest() {
    const state = randomToken();
    const nonce = randomToken();
    const codeVerifier = randomToken(48);
    const codeChallenge = pkceChallenge(codeVerifier);
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    return {
      url: `${this.metadata.authorization_endpoint}?${params}`,
      endpoint: this.metadata.authorization_endpoint,
      params: Object.fromEntries(params),
      state,
      nonce,
      codeVerifier,
      codeChallenge,
    };
  }

  /** (3) Authorization Code → Token 교환 (브라우저를 거치지 않는 서버-서버 통신) */
  async exchangeCode(code, codeVerifier) {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.redirectUri,
      code_verifier: codeVerifier,
    });
    const basic = Buffer.from(
      `${encodeURIComponent(this.clientId)}:${encodeURIComponent(this.clientSecret)}`
    ).toString('base64');
    const res = await fetch(this.metadata.token_endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${basic}`, // client_secret_basic 인증
      },
      body,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(`토큰 교환 실패: ${json.error || res.status} ${json.error_description || ''}`);
    }
    return json; // { access_token, id_token, refresh_token, expires_in, ... }
  }

  /** (4) ID Token 검증: RS256 서명, iss, aud, exp + nonce */
  async verifyIdToken(idToken, expectedNonce) {
    const { payload, protectedHeader } = await jwtVerify(idToken, this.jwks, {
      issuer: this.metadata.issuer,
      audience: this.clientId,
      algorithms: ['RS256'],
    });
    if (payload.nonce !== expectedNonce) throw new Error('ID Token nonce 불일치 (재전송 공격 의심)');
    return { claims: payload, header: protectedHeader };
  }

  /** Access Token(JWT)도 같은 공개키로 서명 검증 후 클레임(역할 등)을 읽는다 */
  async verifyAccessToken(accessToken) {
    const { payload } = await jwtVerify(accessToken, this.jwks, {
      issuer: this.metadata.issuer,
      algorithms: ['RS256'],
    });
    return payload;
  }

  /** UserInfo 엔드포인트 호출 (강의 OAuth 37p의 ⑥ API call → ⑦ User data) */
  async fetchUserInfo(accessToken) {
    const headers = accessToken ? { Authorization: `Bearer ${accessToken}` } : {};
    const res = await fetch(this.metadata.userinfo_endpoint, { headers });
    const text = await res.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      body = text || null;
    }
    return { url: this.metadata.userinfo_endpoint, status: res.status, body, wwwAuthenticate: res.headers.get('www-authenticate') };
  }

  /** (5) RP-Initiated Logout URL – Keycloak의 SSO 세션까지 종료 */
  buildLogoutUrl({ idTokenHint, postLogoutRedirectUri }) {
    const params = new URLSearchParams({
      client_id: this.clientId,
      post_logout_redirect_uri: postLogoutRedirectUri,
    });
    if (idTokenHint) params.set('id_token_hint', idTokenHint);
    return `${this.metadata.end_session_endpoint}?${params}`;
  }

  /** (6) Back-Channel Logout Token 검증 (OpenID Connect Back-Channel Logout 1.0 §2.6) */
  async verifyLogoutToken(logoutToken) {
    const { payload } = await jwtVerify(logoutToken, this.jwks, {
      issuer: this.metadata.issuer,
      audience: this.clientId,
      algorithms: ['RS256'],
    });
    if (!payload.events || !(BACKCHANNEL_LOGOUT_EVENT in payload.events)) {
      throw new Error('logout_token 에 backchannel-logout 이벤트가 없음');
    }
    if ('nonce' in payload) throw new Error('logout_token 에 nonce 가 있으면 안 됨');
    if (!payload.sid && !payload.sub) throw new Error('logout_token 에 sid/sub 없음');
    return payload;
  }
}

/** 화면 표시용: JWT를 검증 없이 header/payload 로 분해 (검증은 위 메서드가 담당) */
function decodeJwtForDisplay(jwt) {
  if (!jwt) return null;
  const [h, p, s] = jwt.split('.');
  try {
    return {
      header: decodeProtectedHeader(jwt),
      payload: JSON.parse(Buffer.from(p, 'base64url').toString('utf8')),
      signaturePreview: `${s.slice(0, 24)}…(${Buffer.from(s, 'base64url').length} bytes)`,
      raw: { h, p, s },
    };
  } catch {
    return null;
  }
}

module.exports = { OidcClient, randomToken, pkceChallenge, decodeJwtForDisplay };
