/**
 * lib/client-app.js
 * ---------------------------------------------------------------------------
 * 서비스 A / 서비스 B 가 공통으로 사용하는 "OAuth Client(웹 서비스)" 뼈대.
 * 강의자료 (OAuth 2.0 28~36p) 의 client.js 흐름을 Keycloak 에 맞게 구현했다.
 *
 *   ❶ GET  /                 index.html  (Access token value: NONE)
 *   ❷ GET  /authorize        🔑 버튼 → state 생성 후 Keycloak 으로 302 Redirect
 *   ❸ (Keycloak)             로그인 화면에서 ID/PW 입력 → /callback?code&state 로 302
 *   ❹ GET  /callback         state 검증(CSRF 방지) 후 Authorization Code 획득
 *   ❺ POST Keycloak /token   code → Access Token 교환 (서버 ↔ 서버) + ID Token 서명 검증
 *   ❻ GET  /fetch_resource   Access Token(Bearer) 으로 보호된 리소스 서버(9002) 데이터 요청
 *
 *   + GET  /fetch_userinfo   Keycloak UserInfo 엔드포인트 호출
 *   + GET  /logout           서비스 세션 삭제 + Keycloak SSO 세션 종료(RP-Initiated Logout)
 *   + POST /backchannel-logout  다른 서비스에서 로그아웃 시 Keycloak 이 보내는 알림 처리
 *   + GET  /csrf-demo        state 위조(CSRF) 공격 시뮬레이션
 */
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const session = require('express-session');
const { OidcClient, randomToken, decodeJwtForDisplay } = require('./oidc');
const tls = require('./tls');

const short = (s, n = 28) => (s && s.length > n ? `${s.slice(0, n)}…` : s || '');
const fmtTime = (sec) =>
  sec ? new Date(sec * 1000).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false }) : '-';

/** 타이밍 공격을 피하는 문자열 비교 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/** Cookie 요청 헤더 → { name: value } */
function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      out[k] = part.slice(i + 1).trim();
    }
  }
  return out;
}

/** 오픈 리다이렉트 방지: 같은 서비스 내부 경로만 허용 */
const safeReturnTo = (p) => (typeof p === 'string' && p.startsWith('/') && !p.startsWith('//') ? p : '/');

function createClientApp(cfg) {
  const redirectUri = cfg.redirectUri || `${cfg.baseUrl}/callback`;
  const oidc = new OidcClient({
    issuer: cfg.issuer,
    clientId: cfg.clientId,
    clientSecret: cfg.clientSecret,
    redirectUri,
  });

  const app = express();
  const secureCookie = cfg.baseUrl.startsWith('https://');
  // __Host- 접두사: Secure + Path=/ + Domain 없음을 브라우저가 강제 → 다른 (하위)도메인이 덮어쓰기 불가
  cfg.cookieName = secureCookie ? `__Host-${cfg.cookieName}` : cfg.cookieName;
  const sessionSecret = process.env.SESSION_SECRET || randomToken(32); // 세션 쿠키 HMAC 서명 키
  const cookieOptions = {
    httpOnly: true, // JS(document.cookie)로 접근 불가 → XSS 로 세션 탈취 방지
    sameSite: 'lax', // 다른 사이트에서 보낸 POST 등에는 쿠키 미전송 → CSRF 방지
    secure: secureCookie, // HTTPS 연결에서만 전송 (평문 HTTP 로 새지 않음)
    path: '/',
    maxAge: 60 * 60 * 1000,
  };
  /** 세션 쿠키 없이 들어와 거부한 상태 변경 요청 (크로스사이트 CSRF 시연용 기록) */
  const blockedEvents = [];
  const store = new session.MemoryStore();
  /** Keycloak SSO 세션 ID(sid) → 이 서비스의 세션 ID 목록 (Back-Channel Logout 용) */
  const sidIndex = new Map();
  /** 최근 Back-Channel Logout 수신 기록 (화면 표시용) */
  const backchannelEvents = [];

  const indexSid = (sid, sessionId) => {
    if (!sid) return;
    if (!sidIndex.has(sid)) sidIndex.set(sid, new Set());
    sidIndex.get(sid).add(sessionId);
  };
  const unindexSid = (sid, sessionId) => {
    const set = sid && sidIndex.get(sid);
    if (!set) return;
    set.delete(sessionId);
    if (!set.size) sidIndex.delete(sid);
  };

  app.disable('x-powered-by');
  app.set('view engine', 'ejs');
  app.set('views', [cfg.viewsDir, path.join(__dirname, '..', 'views')].filter(Boolean));
  app.use('/static', express.static(path.join(__dirname, '..', 'public')));
  app.use(express.urlencoded({ extended: false }));

  // 서비스 고유 세션 (쿠키 이름을 서비스마다 다르게: 같은 localhost 라 포트가 달라도 쿠키가 공유되기 때문)
  app.use(
    session({
      name: cfg.cookieName,
      secret: sessionSecret,
      store,
      resave: false,
      saveUninitialized: false,
      cookie: cookieOptions,
    })
  );

  /** 인증 흐름 기록 */
  const pushFlow = (req, ...steps) => {
    req.session.flow = req.session.flow || [];
    for (const s of steps) req.session.flow.push({ at: new Date().toISOString(), ...s });
    if (req.session.flow.length > 60) req.session.flow.splice(0, req.session.flow.length - 60);
  };

  // 모든 화면에서 쓰는 값
  app.use((req, res, next) => {
    const tokens = req.session.tokens;
    res.locals.cfg = cfg;
    res.locals.redirectUri = redirectUri;
    res.locals.user = req.session.user || null;
    res.locals.kc = req.session.kc || null;
    res.locals.tokens = tokens || null;
    res.locals.flow = req.session.flow || [];
    res.locals.csrfToken = req.session.csrfToken || '';
    res.locals.idToken = tokens ? decodeJwtForDisplay(tokens.id_token) : null;
    res.locals.accessToken = tokens ? decodeJwtForDisplay(tokens.access_token) : null;
    res.locals.backchannelEvents = backchannelEvents;
    res.locals.tlsInfo = tls.connectionInfo(req);
    res.locals.short = short;
    res.locals.fmtTime = fmtTime;
    res.locals.notice = null;
    const last = backchannelEvents[0];
    if (!req.session.user && last?.ok && last.destroyed > 0 && Date.now() - Date.parse(last.at) < 5 * 60 * 1000) {
      res.locals.notice = {
        kind: 'fail',
        text: `🔔 ${new Date(last.at).toLocaleTimeString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false })} Keycloak 으로부터 Back-Channel 로그아웃 수신 (logout_token 서명 검증 ✔, sid=${short(last.sid, 13)}) → 이 서비스의 세션 ${last.destroyed}개 삭제`,
      };
    }
    next();
  });

  const ensureReady = (req, res, next) => {
    if (oidc.ready) return next();
    res.status(503).render('error', {
      title: 'Keycloak 연결 대기 중',
      message: `${cfg.issuer} 에 아직 연결되지 않았습니다. Keycloak 이 실행 중인지 확인 후 새로고침 하세요.`,
      details: null,
    });
  };

  /** 로그인 필요 페이지 보호: 미로그인 시 자동으로 ❷ 인가 요청 시작 */
  const requireLogin = (req, res, next) => {
    if (req.session.user) return next();
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      // 상태를 바꾸는 요청(POST 등)이 세션 쿠키 없이 왔다 → 로그인으로 보내지 않고 거부
      const ev = {
        at: new Date().toISOString(),
        method: req.method,
        path: req.originalUrl,
        origin: req.get('origin') || '(없음)',
        referer: req.get('referer') || '(없음)',
        cookieNames: Object.keys(parseCookies(req.headers.cookie)),
      };
      blockedEvents.unshift(ev);
      blockedEvents.splice(10);
      return res.status(401).render('error', {
        title: '401 – 세션 쿠키 없는 요청 거부',
        message:
          '로그인 세션 쿠키가 함께 오지 않은 상태 변경 요청입니다. 다른 사이트에서 보낸 POST 라면 SameSite=Lax 때문에 브라우저가 쿠키를 붙이지 않습니다 (CSRF 차단).',
        details: { blocked: ev, cookieName: cfg.cookieName },
      });
    }
    res.redirect(`/authorize?returnTo=${encodeURIComponent(req.originalUrl)}`);
  };

  /** 폼(POST) CSRF 토큰 검증 – 세션별 난수 토큰과 timing-safe 비교 */
  const verifyCsrf = (req, res, next) => {
    if (safeEqual(req.body?._csrf, req.session.csrfToken)) return next();
    res.status(403).render('error', {
      title: 'CSRF 토큰 검증 실패',
      message: '폼에 포함된 CSRF 토큰이 세션의 값과 다릅니다. 요청을 거부했습니다.',
      details: null,
    });
  };

  // ❶ index.html
  app.get('/', (req, res) => res.render('index'));

  // 로그아웃 후 돌아오는 페이지 (post_logout_redirect_uri)
  app.get('/logged-out', (req, res) => {
    res.locals.notice = {
      kind: 'ok',
      text: '로그아웃 완료: 서비스 세션 삭제 → Keycloak SSO 세션 종료 → 다른 서비스에도 Back-Channel 로그아웃 전파',
    };
    res.render('index');
  });

  // ❷ 인가 요청 (강의: 버튼 클릭 시 GET http://localhost:9000/authorize)
  app.get(['/authorize', '/login'], ensureReady, (req, res, next) => {
    const ar = oidc.createAuthRequest();
    const returnTo = safeReturnTo(req.query.returnTo);
    req.session.oidc = {
      state: ar.state,
      nonce: ar.nonce,
      codeVerifier: ar.codeVerifier,
      returnTo,
      startedAt: Math.floor(Date.now() / 1000),
    };
    req.session.flow = []; // 새 로그인 흐름 기록 시작
    pushFlow(
      req,
      {
        no: '❶',
        channel: 'browser',
        dir: `브라우저 → ${cfg.short}`,
        http: `GET ${cfg.baseUrl}${req.path}`,
        title: '🔑 로그인(Authority Delegation) 버튼 클릭',
        lines: [
          'state = crypto.randomBytes(32) → base64url   ← CSRF 방지용 난수, 세션에 저장',
          `   state = ${ar.state}`,
          `nonce = ${ar.nonce}   ← ID Token 재사용(Replay) 방지`,
          `PKCE code_verifier(세션 저장) → code_challenge = BASE64URL(SHA-256(verifier))`,
          `   code_challenge = ${ar.codeChallenge}`,
        ],
      },
      {
        no: '❷',
        channel: 'browser',
        dir: `${cfg.short} → 브라우저 → Keycloak`,
        http: 'HTTP/1.1 302 Found',
        title: 'Keycloak 인가 엔드포인트로 Redirect (Authorization Request)',
        lines: [
          `Location: ${ar.endpoint}?`,
          ...Object.entries(ar.params).map(([k, v], i) => `   ${i ? '&' : ''}${k}=${v}`),
        ],
      }
    );
    req.session.save((err) => (err ? next(err) : res.redirect(ar.url)));
  });

  // ❹ Redirect URI (Callback) – state 검증 → ❺ 토큰 교환
  app.get('/callback', ensureReady, async (req, res, next) => {
    const { code, state, error, error_description: errorDescription } = req.query;
    const pending = req.session.oidc;
    const steps = [];

    steps.push({
      no: '❹',
      channel: 'browser',
      dir: `Keycloak → 브라우저 → ${cfg.short}`,
      http: `GET ${cfg.baseUrl}/callback?code=…&state=…`,
      title: 'Authorization Code 수신 (Redirect URI)',
      lines: Object.entries(req.query).map(([k, v]) => `${k} = ${v}`),
    });

    if (error) {
      pushFlow(req, ...steps);
      return res.status(400).render('error', {
        title: `Keycloak 오류: ${error}`,
        message: errorDescription || '인가 요청이 거부되었습니다.',
        details: null,
      });
    }

    // ── state 검증 (CSRF 방지) ──────────────────────────────────────────
    const stateOk = Boolean(pending) && safeEqual(pending.state, state);
    const stateCheck = {
      expected: pending ? pending.state : null,
      received: state || null,
      ok: stateOk,
    };
    steps.push({
      no: '❹',
      channel: 'check',
      ok: stateOk,
      dir: `${cfg.short} 내부`,
      http: 'state 비교: req.query.state  vs  req.session.oidc.state  (다르면 403 거부)',
      title: stateOk ? 'state 검증 성공 → 이 브라우저가 시작한 정상 요청' : 'state 불일치 → 요청 거부 (CSRF 공격 의심)',
      lines: [
        `세션에 저장된 state = ${stateCheck.expected ?? '(없음: 이 브라우저가 로그인을 시작한 적이 없음)'}`,
        `전달받은 state      = ${stateCheck.received ?? '(없음)'}`,
      ],
    });
    if (!stateOk) {
      pushFlow(req, ...steps);
      return req.session.save(() =>
        res.status(403).render('error', {
          title: '❌ state 검증 실패 – 요청 거부 (CSRF 방지)',
          message:
            '콜백으로 전달된 state 가 이 브라우저 세션에 저장된 값과 다릅니다. 공격자가 만든 링크(위조된 code/state)일 수 있으므로 Authorization Code 를 토큰으로 교환하지 않고 차단했습니다.',
          details: { stateCheck, code: code || null },
        })
      );
    }
    delete req.session.oidc; // state / nonce / verifier 는 1회용

    try {
      // ── ❺ code → token 교환 (서버 ↔ 서버) ─────────────────────────────
      const tokenSet = await oidc.exchangeCode(code, pending.codeVerifier);
      steps.push(
        {
          no: '❺',
          channel: 'server',
          dir: `${cfg.short} → Keycloak (서버 간 통신, 브라우저에 노출되지 않음)`,
          http: `POST ${oidc.metadata.token_endpoint}`,
          title: 'Authorization Code → Access Token 교환 요청',
          lines: [
            'Content-Type: application/x-www-form-urlencoded',
            `Authorization: Basic base64(${cfg.clientId}:${'*'.repeat(8)})   ← client_id + client_secret`,
            '',
            'grant_type=authorization_code',
            `&code=${code}`,
            `&redirect_uri=${redirectUri}`,
            `&code_verifier=${pending.codeVerifier}   ← PKCE 원본(공격자는 모름)`,
          ],
        },
        {
          no: '❺',
          channel: 'server',
          dir: `Keycloak → ${cfg.short}`,
          http: 'HTTP/1.1 200 OK',
          title: '토큰 발급 (Access Token Grant) – Authorization Code 는 1회 사용 후 폐기',
          lines: [
            '{',
            `  "access_token": "${short(tokenSet.access_token, 40)}",`,
            `  "token_type": "${tokenSet.token_type}",`,
            `  "expires_in": ${tokenSet.expires_in},`,
            `  "refresh_token": "${short(tokenSet.refresh_token, 24)}",`,
            `  "id_token": "${short(tokenSet.id_token, 40)}",`,
            `  "scope": "${tokenSet.scope}"`,
            '}',
          ],
        }
      );

      // ── ID Token / Access Token 서명 검증 ──────────────────────────────
      const { claims, header } = await oidc.verifyIdToken(tokenSet.id_token, pending.nonce);
      const atClaims = await oidc.verifyAccessToken(tokenSet.access_token);
      steps.push({
        no: '❺',
        channel: 'check',
        ok: true,
        dir: `${cfg.short} 내부`,
        http: `jwtVerify(id_token, JWKS(${short(oidc.metadata.jwks_uri, 60)}))`,
        title: 'ID Token 서명 검증 성공 (Keycloak 공개키, RS256)',
        lines: [
          `header: alg=${header.alg}, kid=${header.kid}`,
          `iss = ${claims.iss}  ✔`,
          `aud = ${claims.aud}  ✔ (내 client_id)`,
          `exp = ${fmtTime(claims.exp)}  ✔ (만료 전)`,
          `nonce 일치 ✔`,
        ],
      });

      // ❸ 로그인 단계 – auth_time 으로 "직접 로그인" vs "SSO 세션 재사용" 판별
      const ssoReused = Boolean(claims.auth_time) && claims.auth_time < pending.startedAt;
      const step3 = ssoReused
        ? {
            no: '❸',
            channel: 'browser',
            ok: true,
            dir: '브라우저 ↔ Keycloak',
            http: 'Cookie: KEYCLOAK_IDENTITY=… / KEYCLOAK_SESSION=…',
            title: '★ SSO: 이미 Keycloak 에 로그인된 세션 존재 → 로그인 화면 없이 즉시 code 발급',
            lines: [
              `auth_time(최초 로그인 시각) = ${fmtTime(claims.auth_time)}`,
              `이번 요청 시작 시각         = ${fmtTime(pending.startedAt)}`,
              '→ ID/PW 를 다시 입력하지 않았음 (Single Sign-On)',
            ],
          }
        : {
            no: '❸',
            channel: 'browser',
            dir: '브라우저 ↔ Keycloak',
            http: 'POST …/login-actions/authenticate  →  302 Found',
            title: '사용자가 Keycloak 로그인 화면에서 ID/PW 입력 → 인증 성공',
            lines: [
              `auth_time = ${fmtTime(claims.auth_time)}`,
              'Keycloak 이 SSO 세션을 만들고 브라우저에 KEYCLOAK_IDENTITY / KEYCLOAK_SESSION 쿠키 저장',
              `Location: ${redirectUri}?state=…&code=…`,
            ],
          };

      const prevFlow = req.session.flow || [];
      // 세션 고정(Session Fixation) 공격 방지: 로그인 성공 시 세션 ID 재발급
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = {
          sub: claims.sub,
          username: claims.preferred_username,
          name: claims.name || claims.preferred_username,
          email: claims.email,
          roles: atClaims.realm_access?.roles || [],
        };
        req.session.tokens = {
          access_token: tokenSet.access_token,
          id_token: tokenSet.id_token,
          refresh_token: tokenSet.refresh_token,
          token_type: tokenSet.token_type,
          scope: tokenSet.scope,
          expires_at: Math.floor(Date.now() / 1000) + Number(tokenSet.expires_in || 0),
        };
        req.session.kc = {
          sid: claims.sid,
          auth_time: claims.auth_time,
          iat: claims.iat,
          ssoReused,
        };
        req.session.csrfToken = randomToken(32);
        req.session.flow = [
          ...prevFlow,
          step3,
          ...steps,
          {
            no: '❺',
            channel: 'browser',
            ok: true,
            dir: `${cfg.short} → 브라우저`,
            http: `HTTP/1.1 302 Found  Location: ${pending.returnTo}`,
            title: '로그인 완료 → index.html (Access token value 표시)',
            lines: [
              `Set-Cookie: ${cfg.cookieName}=…; HttpOnly; SameSite=Lax   ← 세션 ID 재발급(세션 고정 공격 방지)`,
              `Keycloak SSO 세션 ID(sid) = ${claims.sid}`,
            ],
          },
        ].map((s) => ({ at: s.at || new Date().toISOString(), ...s }));
        indexSid(claims.sid, req.sessionID);
        req.session.save((e) => (e ? next(e) : res.redirect(pending.returnTo)));
      });
    } catch (err) {
      steps.push({ no: '❺', channel: 'check', ok: false, title: '토큰 교환/검증 실패', lines: [err.message] });
      pushFlow(req, ...steps);
      req.session.save(() =>
        res.status(502).render('error', { title: '토큰 교환/검증 실패', message: err.message, details: null })
      );
    }
  });

  // ❻ 보호된 리소스 요청 (강의: GET /fetch_resource → POST :9002/resource, Authorization: Bearer)
  app.get('/fetch_resource', async (req, res) => {
    const accessToken = req.session.tokens?.access_token;
    const url = `${cfg.resourceServer}/resource`;
    const headers = { Accept: 'application/json' };
    if (accessToken) headers.Authorization = `Bearer ${accessToken}`;

    let result;
    try {
      const r = await tls.request(url, { method: 'POST', headers });
      const text = r.text;
      let body;
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
      result = { status: r.status, body, wwwAuthenticate: r.headers['www-authenticate'], tls: r.tls };
    } catch (e) {
      result = { status: 0, body: { error: '리소스 서버에 연결할 수 없습니다', detail: e.message } };
    }

    const ok = result.status === 200;
    pushFlow(
      req,
      {
        no: '❻',
        channel: 'browser',
        dir: `브라우저 → ${cfg.short}`,
        http: `GET ${cfg.baseUrl}/fetch_resource`,
        title: 'Get Protected Resource 버튼 클릭',
        lines: [],
      },
      {
        no: '❻',
        channel: 'server',
        dir: `${cfg.short} → Protected Resource (서버 간 통신)`,
        http: `POST ${url}`,
        title: accessToken ? 'Access Token 을 Bearer 헤더에 담아 요청' : 'Access Token 없이 요청 (NONE)',
        lines: [accessToken ? `Authorization: Bearer ${short(accessToken, 48)}` : 'Authorization 헤더 없음'],
      },
      {
        no: '❻',
        channel: 'server',
        ok,
        dir: `Protected Resource → ${cfg.short}`,
        http: `HTTP/1.1 ${result.status || 'ERR'}`,
        title: ok ? '토큰 검증 성공 → JSON 데이터 응답 → data.html' : '요청 거부 (토큰 없음/무효)',
        lines: result.wwwAuthenticate ? [`WWW-Authenticate: ${result.wwwAuthenticate}`] : [],
      }
    );
    res.render('data', {
      heading: 'Data from protected resource:',
      request: {
        method: 'POST',
        url,
        authorization: accessToken ? `Bearer ${accessToken}` : null,
      },
      result,
    });
  });

  // + UserInfo (강의 OAuth 37p ⑥ API call → ⑦ User data)
  app.get('/fetch_userinfo', ensureReady, async (req, res) => {
    const accessToken = req.session.tokens?.access_token;
    const result = await oidc.fetchUserInfo(accessToken).catch((e) => ({
      url: oidc.metadata.userinfo_endpoint,
      status: 0,
      body: { error: e.message },
    }));
    pushFlow(req, {
      no: '+',
      channel: 'server',
      ok: result.status === 200,
      dir: `${cfg.short} → Keycloak UserInfo`,
      http: `GET ${result.url}  →  HTTP/1.1 ${result.status}`,
      title: 'UserInfo 요청 (Access Token 사용)',
      lines: [accessToken ? `Authorization: Bearer ${short(accessToken, 48)}` : 'Authorization 헤더 없음'],
    });
    res.render('data', {
      heading: 'Data from Keycloak UserInfo endpoint:',
      request: { method: 'GET', url: result.url, authorization: accessToken ? `Bearer ${accessToken}` : null },
      result,
    });
  });

  // 로그아웃: 서비스 세션 삭제 → Keycloak end_session_endpoint 로 302 (SSO 세션 종료)
  app.get('/logout', ensureReady, (req, res) => {
    const idToken = req.session.tokens?.id_token;
    const sid = req.session.kc?.sid;
    const target = idToken
      ? oidc.buildLogoutUrl({ idTokenHint: idToken, postLogoutRedirectUri: `${cfg.baseUrl}/logged-out` })
      : '/';
    unindexSid(sid, req.sessionID);
    req.session.destroy(() => {
      res.clearCookie(cfg.cookieName, { path: '/', secure: secureCookie, httpOnly: true, sameSite: 'lax' });
      res.redirect(target);
    });
  });

  // Back-Channel Logout: Keycloak → 서비스 (서버 간 POST, logout_token = Keycloak 이 서명한 JWT)
  app.post('/backchannel-logout', ensureReady, async (req, res) => {
    const at = new Date().toISOString();
    try {
      const claims = await oidc.verifyLogoutToken(req.body.logout_token);
      const ids = [...(sidIndex.get(claims.sid) || [])];
      await Promise.all(ids.map((id) => new Promise((r) => store.destroy(id, r))));
      sidIndex.delete(claims.sid);
      backchannelEvents.unshift({ at, ok: true, sid: claims.sid, sub: claims.sub, destroyed: ids.length });
      console.log(`[${cfg.short}] back-channel logout: sid=${claims.sid} → 세션 ${ids.length}개 삭제`);
      res.set('Cache-Control', 'no-store').sendStatus(200);
    } catch (err) {
      backchannelEvents.unshift({ at, ok: false, error: err.message });
      res.status(400).json({ error: 'invalid_request', error_description: err.message });
    }
    backchannelEvents.splice(10);
  });

  // CSRF 공격 시뮬레이션 페이지
  app.get('/csrf-demo', (req, res) => {
    const forged = new URLSearchParams({
      code: `attacker-${randomToken(9)}`,
      state: `forged-${randomToken(6)}`,
    });
    res.render('csrf-demo', { attackUrl: `${cfg.baseUrl}/callback?${forged}` });
  });

  // 🔒 HTTPS · 🍪 쿠키 보안 확인 페이지
  app.get('/security', (req, res) => {
    const cookies = parseCookies(req.headers.cookie);
    const raw = cookies[cfg.cookieName];
    let signed = null;
    if (raw && raw.startsWith('s:')) {
      const body = raw.slice(2);
      const dot = body.lastIndexOf('.');
      const sid = body.slice(0, dot);
      const sig = body.slice(dot + 1);
      const flip = (str) => (str[0] === 'A' ? 'B' : 'A') + str.slice(1);
      const otherSid = randomToken(24);
      signed = {
        raw,
        sid,
        sig,
        tests: [
          { label: '① 원본 쿠키', input: `${short(sid, 16)}.${short(sig, 16)}`, ok: verifySigned(sid, sig) },
          { label: '② 서명 1글자 변조', input: `${short(sid, 16)}.${short(flip(sig), 16)}`, ok: verifySigned(sid, flip(sig)) },
          { label: '③ 세션 ID 바꿔치기 (서명 그대로)', input: `${short(otherSid, 16)}.${short(sig, 16)}`, ok: verifySigned(otherSid, sig) },
        ],
      };
    }
    res.render('security', {
      pageTitle: 'HTTPS · 쿠키',
      chain: tls.chainInfo(),
      received: Object.entries(cookies).map(([name, value]) => ({ name, value, mine: name === cfg.cookieName })),
      signed,
      cookieOptions,
      blockedEvents,
      attackerUrl: cfg.attackerUrl,
    });
  });

  /** express-session(cookie-signature) 과 같은 방식: base64(HMAC-SHA256(secret, sid)) */
  function verifySigned(sid, sig) {
    const expected = crypto.createHmac('sha256', sessionSecret).update(sid).digest('base64').replace(/=+$/, '');
    return safeEqual(expected, sig);
  }

  /** 서비스 기능 라우트를 모두 등록한 뒤 호출 */
  function start() {
    app.use((req, res) => res.status(404).render('error', { title: '404', message: '페이지가 없습니다.', details: null }));
    // eslint-disable-next-line no-unused-vars
    app.use((err, req, res, _next) => {
      console.error(err);
      res.status(500).render('error', { title: '서버 오류', message: err.message, details: null });
    });
    tls.listen(app, cfg.port, () => {
      console.log(`[${cfg.short}] ${cfg.name} → ${cfg.baseUrl}  (client_id=${cfg.clientId}${tls.enabled ? ', TLS 인증서: certs/server-fullchain.crt' : ''})`);
      oidc
        .discover()
        .then((m) => console.log(`[${cfg.short}] Keycloak 연결 완료: issuer=${m.issuer}`))
        .catch((e) => console.error(`[${cfg.short}] ${e.message}`));
    });
  }

  return { app, oidc, start, requireLogin, verifyCsrf };
}

/** service-x/.env 를 읽어 process.env 에 반영 (Node 20.12+ 내장 기능) */
function loadEnv(dir) {
  try {
    process.loadEnvFile(path.join(dir, '.env'));
  } catch {
    /* .env 가 없으면 기본값 사용 */
  }
}

module.exports = { createClientApp, loadEnv, safeEqual, scheme: tls.scheme };
