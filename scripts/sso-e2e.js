/**
 * scripts/sso-e2e.js – SSO 전체 시나리오 자동 검증 + 화면 캡처
 * ---------------------------------------------------------------------------
 * 사전 준비: Keycloak(8080), 서비스 A(9000), B(9001), 리소스 서버(9002) 실행 중
 *   $ npm i -D playwright && npx playwright install chromium
 *   (HTTPS: certs/ca/root-ca.crt 를 OS/브라우저 신뢰 목록에 등록하거나 IGNORE_HTTPS_ERRORS=1)
 *   $ npm run test:sso
 * 결과: docs/screenshots/*.png, docs/screenshots/results.json
 */
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const A = process.env.SERVICE_A_URL || 'https://localhost:9000';
const B = process.env.SERVICE_B_URL || 'https://localhost:9001';
const ATTACKER = process.env.ATTACKER_URL || 'http://127.0.0.1:3000';
const ROOT_CA = path.join(__dirname, '..', 'certs', 'ca', 'root-ca.crt');
const KC = process.env.KEYCLOAK_URL || 'http://localhost:8080';
const USER = process.env.TEST_USER || 'alice';
const PASS = process.env.TEST_PASS || 'alice1234';
const OUT = path.join(__dirname, '..', 'docs', 'screenshots');
const SCALE = Number(process.env.SHOT_SCALE || 2);

fs.mkdirSync(OUT, { recursive: true });
const results = [];
function check(name, cond, detail = '') {
  results.push({ name, pass: Boolean(cond), detail });
  console.log(`${cond ? '✅ PASS' : '❌ FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`);
}
async function shot(page, name, opts = {}) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.screenshot({ path: path.join(OUT, `${name}.png`), ...opts });
  return page.url();
}
/** 페이지 이동 중 지나간 URL(302 포함) 기록 */
function trackNavigation(page) {
  const hops = [];
  const onResponse = (res) => {
    if (res.request().isNavigationRequest() && res.request().frame() === page.mainFrame()) {
      hops.push({ status: res.status(), url: res.url(), location: res.headers().location || null });
    }
  };
  page.on('response', onResponse);
  return { hops, stop: () => page.off('response', onResponse) };
}
const text = (page, sel) => page.locator(sel).first().innerText().catch(() => '');

/** Keycloak Admin REST API (테스트 정리·검증용) */
async function kcAdmin(pathname, method = 'GET') {
  const tok = await fetch(`${KC}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: process.env.KC_ADMIN_USER || 'admin',
      password: process.env.KC_ADMIN_PASS || 'admin',
    }),
  }).then((r) => r.json());
  const r = await fetch(`${KC}/admin/realms/sso-assignment${pathname}`, {
    method,
    headers: { Authorization: `Bearer ${tok.access_token}` },
  });
  return r.status === 204 ? null : r.json();
}
async function userSessions(username) {
  const [u] = await kcAdmin(`/users?username=${username}&exact=true`);
  return kcAdmin(`/users/${u.id}/sessions`);
}

(async () => {
  // 이전 실행에서 남은 SSO 세션 정리 (깨끗한 상태에서 시작)
  await kcAdmin('/logout-all', 'POST');
  const browser = await chromium.launch();
  const newCtx = () =>
    browser.newContext({
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: SCALE,
      locale: 'ko-KR',
      ignoreHTTPSErrors: process.env.IGNORE_HTTPS_ERRORS === '1',
    });
  const urls = {};

  // ── 1. 서비스 A 로그인 ──────────────────────────────────────────────
  const ctx = await newCtx();
  const page = await ctx.newPage();
  const first = await page.goto(`${A}/`);
  const sec = first && (await first.securityDetails());
  check('브라우저가 HTTPS 인증서 신뢰 (Root CA → Intermediate → localhost)', A.startsWith('https') ? Boolean(sec) : true, sec ? `${sec.protocol}, issuer=${sec.issuer}` : 'HTTP 모드');
  check('A 첫 화면: Access token NONE', (await text(page, '#access-token')) === 'NONE');
  urls.a_home = await shot(page, '01_A_home_none');

  let nav = trackNavigation(page);
  await page.click('#btn-authorize');
  await page.waitForSelector('#username');
  nav.stop();
  urls.kc_login = await shot(page, '02_A_keycloak_login');
  const authUrl = new URL(page.url());
  check('A → Keycloak 인가 요청에 state 포함', authUrl.searchParams.get('state')?.length >= 32, `state=${authUrl.searchParams.get('state')}`);
  check('PKCE code_challenge_method=S256', authUrl.searchParams.get('code_challenge_method') === 'S256');
  fs.writeFileSync(path.join(OUT, 'hops_A_authorize.json'), JSON.stringify(nav.hops, null, 2));

  await page.fill('#username', USER);
  await page.fill('#password', PASS);
  urls.kc_login_filled = await shot(page, '03_A_keycloak_login_filled');
  nav = trackNavigation(page);
  await Promise.all([page.waitForURL(`${A}/`), page.click('#kc-login')]);
  nav.stop();
  fs.writeFileSync(path.join(OUT, 'hops_A_login.json'), JSON.stringify(nav.hops, null, 2));
  const sidA = (await text(page, '#kc-sid')).trim();
  check('A 로그인 성공: Access token 표시', (await text(page, '#access-token')) !== 'NONE');
  check('A 로그인 방식 = ID/PW 입력', (await text(page, '#login-method')).includes('ID/PW 입력'));
  await shot(page, '04_A_logged_in');
  await shot(page, '04_A_logged_in_full', { fullPage: true });
  await page.locator('#flow-log').screenshot({ path: path.join(OUT, '05_A_flow_log.png') });

  const sc = (await ctx.cookies(A)).find((c) => c.name.endsWith('serviceA.sid'));
  check(
    '세션 쿠키: __Host- 접두사 + Secure + HttpOnly + SameSite=Lax',
    sc && sc.name.startsWith('__Host-') && sc.secure && sc.httpOnly && sc.sameSite === 'Lax',
    sc ? `${sc.name} secure=${sc.secure} httpOnly=${sc.httpOnly} sameSite=${sc.sameSite}` : '쿠키 없음'
  );
  await page.click('#btn-resource');
  check('A Get Protected Resource → 200', (await text(page, '#resource-status')).includes('200'));
  await shot(page, '06_A_protected_resource');
  await page.goto(`${A}/`);

  // ── 2. 서비스 B 접근 → SSO ──────────────────────────────────────────
  await page.goto(`${B}/`);
  check('B 첫 화면: Access token NONE (B 자체 세션 없음)', (await text(page, '#access-token')) === 'NONE');
  await shot(page, '07_B_home_before_sso');
  nav = trackNavigation(page);
  await Promise.all([page.waitForURL(`${B}/`), page.click('#btn-authorize')]);
  nav.stop();
  fs.writeFileSync(path.join(OUT, 'hops_B_sso.json'), JSON.stringify(nav.hops, null, 2));
  const sawLoginPage = nav.hops.some((h) => h.url.includes('/protocol/openid-connect/auth') && h.status === 200);
  check('B 로그인 시 Keycloak 로그인 화면이 나오지 않음 (SSO)', !sawLoginPage, nav.hops.map((h) => `${h.status} ${h.url.split('?')[0]}`).join(' → '));
  const sidB = (await text(page, '#kc-sid')).trim();
  check('B 로그인 방식 = SSO', (await text(page, '#login-method')).includes('SSO'));
  check('A·B 가 같은 Keycloak 세션(sid) 공유', sidA && sidA === sidB, `sid=${sidA}`);
  await shot(page, '08_B_logged_in_sso');
  await page.locator('#flow-log').screenshot({ path: path.join(OUT, '09_B_flow_log_sso.png') });
  await page.click('#btn-resource');
  check('B Get Protected Resource → 200', (await text(page, '#resource-status')).includes('200'));
  await shot(page, '10_B_protected_resource');

  // B 보호 페이지 직접 접근 (새 탭에서 A 로그인 상태로 바로 /notes)
  const cookies = await ctx.cookies();
  fs.writeFileSync(
    path.join(OUT, 'cookies_after_sso.json'),
    JSON.stringify(cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path, httpOnly: c.httpOnly, sameSite: c.sameSite, value: `${c.value.slice(0, 16)}…` })), null, 2)
  );

  // ── 3. 서비스 기능 (암호 기술) ──────────────────────────────────────
  await page.goto(`${B}/notes`);
  await page.fill('input[name=title]', '시험 범위 메모');
  await page.fill('textarea[name=body]', '암호와 인증: OAuth 2.0, OIDC, Keycloak SSO\n이 메모는 AES-256-GCM 으로 암호화되어 저장됩니다.');
  await page.click('button[type=submit]');
  await shot(page, '11_B_notes_encrypted');
  const db = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'service-b', 'data', 'notes.json'), 'utf8'));
  check('B 저장소에 평문 없음 (암호문만 저장)', !JSON.stringify(db).includes('시험 범위'));
  await page.click('text=🧪 암호 실험');
  const testsText = await text(page, '#crypto-tests');
  check('AES-GCM: 정상 복호화 성공 / 변조·다른 키 복호화 실패', (testsText.match(/복호화 실패/g) || []).length === 2 && testsText.includes('복호화 성공'));
  await shot(page, '12_B_crypto_test');

  await page.goto(`${A}/products`);
  await shot(page, '13_A_products');
  await page.locator('.product form button').first().click();
  await page.waitForURL(/\/orders/);
  await shot(page, '14_A_orders_receipt');
  await page.click('text=✅ 서명 검증');
  check('ES256 영수증: 원본 서명 검증 성공', (await text(page, '#verify-result')).includes('서명 유효'));
  await shot(page, '15_A_receipt_valid');
  await page.goto(`${A}/orders`);
  await page.click('text=⚠️ 금액을 100원으로 변조 후 검증');
  check('ES256 영수증: 금액 변조 시 검증 실패', (await text(page, '#verify-result')).includes('검증 실패'));
  await shot(page, '16_A_receipt_tampered');

  // ── 4. CSRF (state 위조) ────────────────────────────────────────────
  await page.goto(`${A}/csrf-demo`);
  await shot(page, '17_A_csrf_demo');
  const resp = await Promise.all([page.waitForNavigation(), page.click('#btn-attack')]).then(([r]) => r);
  check('위조된 state 콜백 → 403 차단', resp && resp.status() === 403, `HTTP ${resp && resp.status()}`);
  await shot(page, '18_A_csrf_blocked');

  // ── 4-2. HTTPS · 쿠키 보안 ──────────────────────────────────────────
  const tlsResult = await new Promise((resolve) => {
    const sock = require('node:tls').connect(
      { host: 'localhost', port: Number(new URL(A).port), servername: 'localhost', ca: fs.readFileSync(ROOT_CA) },
      () => {
        const names = [];
        for (let c = sock.getPeerCertificate(true), i = 0; c && c.subject && i < 4; c = c.issuerCertificate, i++) {
          names.push(c.subject.CN);
          if (c.issuerCertificate === c) break;
        }
        resolve({ authorized: sock.authorized, protocol: sock.getProtocol(), chain: names.join(' ← ') });
        sock.end();
      }
    );
    sock.on('error', (e) => resolve({ authorized: false, error: e.message }));
  });
  check('TLS: Root CA 만 신뢰해도 서버 인증서 체인 검증 성공', tlsResult.authorized, `${tlsResult.protocol} · ${tlsResult.chain || tlsResult.error}`);

  await page.goto(`${A}/security`);
  await shot(page, '18a_A_security_tls');
  await page.click('#btn-read-cookie');
  check('HttpOnly: document.cookie 로 세션 쿠키 읽기 불가', (await text(page, '#js-cookie')).includes('HttpOnly 로 보호됨'));
  const tamperText = await text(page, '#cookie-tamper');
  check('서명 쿠키: 원본만 유효, 변조 2건 거부', (tamperText.match(/거부/g) || []).length === 2 && tamperText.includes('유효'));
  await page.locator('#cert-chain').screenshot({ path: path.join(OUT, '18b_A_cert_chain.png') });
  await page.locator('#set-cookie').scrollIntoViewIfNeeded();
  await shot(page, '18c_A_security_cookies');
  await page.locator('#cookie-tamper').scrollIntoViewIfNeeded();
  await shot(page, '18d_A_security_cookie_tamper');

  await page.goto(`${A}/orders`);
  const ordersBefore = await page.locator('.note').count();
  await page.goto(`${ATTACKER}/`);
  await shot(page, '18e_attacker_site');
  const [r401] = await Promise.all([page.waitForNavigation(), page.click('#btn-attack-a')]);
  const blockedText = await text(page, '#blocked-detail');
  check(
    '다른 사이트(127.0.0.1)에서 보낸 POST → 세션 쿠키 미전송 → 401',
    r401 && r401.status() === 401 && blockedText.includes('127.0.0.1'),
    `HTTP ${r401 && r401.status()}`
  );
  await shot(page, '18f_A_crosssite_post_blocked');
  await page.goto(`${A}/orders`);
  const ordersAfter = await page.locator('.note').count();
  check('위조 주문이 생성되지 않음', ordersBefore === ordersAfter, `주문 수 ${ordersBefore} → ${ordersAfter}`);
  await page.goto(`${A}/security`);
  await page.locator('#blocked-events').scrollIntoViewIfNeeded();
  await shot(page, '18g_A_security_blocked_log');

  // ── 5. Keycloak 관리 콘솔: 세션 확인 ────────────────────────────────
  const adminCtx = await newCtx();
  const admin = await adminCtx.newPage();
  await admin.goto(`${KC}/admin/master/console/`);
  await admin.waitForSelector('#username');
  await admin.fill('#username', 'admin');
  await admin.fill('#password', 'admin');
  await admin.click('#kc-login');
  await admin.waitForURL(/console/);
  const kcShot = async (hash, name, waitText) => {
    await admin.goto(`${KC}/admin/master/console/#/sso-assignment/${hash}`);
    if (waitText) await admin.getByText(waitText).first().waitFor({ timeout: 20000 }).catch(() => {});
    await admin.waitForTimeout(1200);
    await shot(admin, name);
  };
  await kcShot('', '19_KC_realm', 'sso-assignment');
  await kcShot('clients', '20_KC_clients', 'service-a');
  await kcShot('users', '21_KC_users', 'alice');
  await kcShot('sessions', '22_KC_sessions_sso', 'alice');
  const ssoSession = (await userSessions(USER)).find((s) => s.id === sidA);
  const ssoClients = ssoSession ? Object.values(ssoSession.clients) : [];
  check('Keycloak SSO 세션(sid) 1개에 service-a, service-b 모두 연결', ssoClients.includes('service-a') && ssoClients.includes('service-b'), `clients=${ssoClients.join(', ')}`);

  // 클라이언트 상세 (service-a)
  await admin.goto(`${KC}/admin/master/console/#/sso-assignment/clients`);
  await admin.getByRole('link', { name: 'service-a' }).first().click();
  await admin.getByText('Valid redirect URIs').first().waitFor({ timeout: 20000 }).catch(() => {});
  await admin.waitForTimeout(1000);
  await admin.getByText('Valid redirect URIs').first().scrollIntoViewIfNeeded().catch(() => {});
  await shot(admin, '23_KC_client_service_a_login_settings');
  await admin.getByText('Backchannel logout URL').first().scrollIntoViewIfNeeded().catch(() => {});
  await admin.waitForTimeout(500);
  await shot(admin, '24_KC_client_service_a_logout_settings');
  await admin.getByRole('tab', { name: 'Credentials' }).click().catch(() => {});
  await admin.waitForTimeout(800);
  await shot(admin, '25_KC_client_service_a_credentials');
  await admin.getByRole('tab', { name: 'Advanced' }).click().catch(() => {});
  await admin.getByText('Proof Key for Code Exchange').first().scrollIntoViewIfNeeded().catch(() => {});
  await admin.waitForTimeout(800);
  await shot(admin, '26_KC_client_service_a_pkce');

  // ── 6. 로그아웃 (A) → B 도 로그아웃 되는지 ─────────────────────────
  await page.goto(`${A}/`);
  nav = trackNavigation(page);
  await Promise.all([page.waitForURL(`${A}/logged-out`), page.click('a[href="/logout"]')]);
  nav.stop();
  fs.writeFileSync(path.join(OUT, 'hops_A_logout.json'), JSON.stringify(nav.hops, null, 2));
  check('A 로그아웃 후 Access token NONE', (await text(page, '#access-token')) === 'NONE');
  await shot(page, '27_A_logged_out');

  await page.waitForTimeout(500);
  await page.goto(`${B}/`);
  check('B 도 로그아웃됨 (Back-Channel Logout)', (await text(page, '#access-token')) === 'NONE');
  check('B 가 logout_token 수신/검증', (await text(page, '#bc-events')).includes('서명 검증'));
  await shot(page, '28_B_after_logout');
  await page.goto(`${B}/notes`);
  const needLoginB = await page.locator('#username').isVisible().catch(() => false);
  check('로그아웃 후 B 보호 페이지 접근 → Keycloak 로그인 요구', needLoginB, page.url().split('?')[0]);
  await shot(page, '29_B_login_required_after_logout');

  await kcShot('sessions', '30_KC_sessions_after_logout');
  const stillThere = (await userSessions(USER)).some((s) => s.id === sidA);
  check('Keycloak SSO 세션 삭제됨', !stillThere, `sid=${sidA}`);

  // ── 7. 새 브라우저 세션 ─────────────────────────────────────────────
  // 다시 A 에 로그인해 둔 상태에서, 쿠키가 없는 새 브라우저(시크릿 창과 동일)로 접근
  await page.goto(`${A}/authorize`);
  await page.fill('#username', USER);
  await page.fill('#password', PASS);
  await Promise.all([page.waitForURL(`${A}/`), page.click('#kc-login')]);
  const fresh = await newCtx();
  const p2 = await fresh.newPage();
  await p2.goto(`${B}/notes`);
  const needLoginNew = await p2.locator('#username').isVisible().catch(() => false);
  check('새 브라우저 세션 → 기존 로그인과 무관하게 로그인 요구', needLoginNew);
  await shot(p2, '31_new_browser_login_required');
  await p2.goto(`${B}/fetch_resource`);
  check('토큰 없이 리소스 요청 → 401', (await text(p2, '#resource-status')).includes('401'));
  await shot(p2, '32_resource_401_without_token');

  // 정리: 마지막에 다시 로그인한 세션 로그아웃
  await page.goto(`${A}/logout`).catch(() => {});
  await browser.close();
  const passed = results.filter((r) => r.pass).length;
  fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify({ at: new Date().toISOString(), passed, total: results.length, results }, null, 2));
  console.log(`\n결과: ${passed}/${results.length} 통과`);
  process.exit(passed === results.length ? 0 : 1);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
