/**
 * 서비스 A – INU Mall (localhost:9000)
 *   Keycloak client_id: service-a
 *   서비스 기능: 상품 주문 + ES256 서명 전자영수증 발급/검증
 */
const path = require('node:path');
const crypto = require('node:crypto');
const { createClientApp, loadEnv, scheme } = require('../lib/client-app');
const receipts = require('./receipts');

loadEnv(__dirname);
const env = process.env;
const BASE_URL = env.BASE_URL || `${scheme}://localhost:9000`;

const { app, start, requireLogin, verifyCsrf } = createClientApp({
  short: '서비스 A',
  name: 'INU Mall',
  icon: '🛍️',
  theme: 'a',
  port: Number(env.PORT || 9000),
  baseUrl: BASE_URL,
  issuer: env.KEYCLOAK_ISSUER || 'http://localhost:8080/realms/sso-assignment',
  clientId: env.KEYCLOAK_CLIENT_ID || 'service-a',
  clientSecret: env.KEYCLOAK_CLIENT_SECRET || 'service-a-secret',
  redirectUri: env.KEYCLOAK_CALLBACK_URL || `${BASE_URL}/callback`,
  resourceServer: env.RESOURCE_SERVER_URL || `${scheme}://localhost:9002`,
  attackerUrl: env.ATTACKER_URL || 'http://127.0.0.1:3000',
  cookieName: 'serviceA.sid',
  viewsDir: path.join(__dirname, 'views'),
  feature: { href: '/products', label: '🛍️ 상품 · 주문' },
  other: { short: '서비스 B', name: 'Secure Notes', url: env.OTHER_SERVICE_URL || `${scheme}://localhost:9001`, featureHref: '/notes' },
  description: '캠퍼스 굿즈 쇼핑몰입니다. Keycloak 계정으로 로그인해 상품을 주문하면, <b>서비스 A 의 개인키로 서명한 전자영수증(JWT, ES256)</b>을 발급합니다.',
  highlights: [
    '상품 목록 / 주문 (로그인 필요 → 미로그인 시 자동으로 Keycloak 인증)',
    '전자영수증: ECDSA P-256(ES256) 디지털 서명 → 금액 변조 시 검증 실패',
    '공개키 배포: <a href="/.well-known/jwks.json">/.well-known/jwks.json</a>',
    '주문 폼 CSRF 토큰 + SameSite=Lax / HttpOnly 세션 쿠키',
  ],
});

const PRODUCTS = [
  { id: 'p1', emoji: '🧥', name: 'INU 후드티', price: 39000 },
  { id: 'p2', emoji: '⌨️', name: '무선 키보드', price: 59000 },
  { id: 'p3', emoji: '💾', name: '보안 USB 32GB', price: 25000 },
  { id: 'p4', emoji: '🥤', name: '캠퍼스 텀블러', price: 18000 },
  { id: 'p5', emoji: '🎒', name: '노트북 백팩', price: 49000 },
  { id: 'p6', emoji: '📓', name: '스프링 노트 3권', price: 6000 },
];
/** sub(사용자) → 주문 목록 (메모리 저장) */
const ordersBySub = new Map();
const won = (n) => `${Number(n).toLocaleString('ko-KR')}원`;
app.locals.won = won;

app.get('/products', requireLogin, (req, res) => {
  res.render('products', { pageTitle: '상품', products: PRODUCTS });
});

app.post('/orders', requireLogin, verifyCsrf, async (req, res, next) => {
  try {
    const product = PRODUCTS.find((p) => p.id === req.body.productId);
    const qty = Math.min(Math.max(parseInt(req.body.qty, 10) || 1, 1), 9);
    if (!product) return res.redirect('/products');
    const u = req.session.user;
    const order = {
      id: `ORD-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      sub: u.sub,
      username: u.username,
      items: [{ name: product.name, price: product.price, qty }],
      amount: product.price * qty,
      createdAt: Date.now(),
    };
    order.receipt = await receipts.signReceipt({ issuer: BASE_URL, order });
    if (!ordersBySub.has(u.sub)) ordersBySub.set(u.sub, []);
    ordersBySub.get(u.sub).unshift(order);
    res.redirect(`/orders?new=${order.id}`);
  } catch (e) {
    next(e);
  }
});

app.get('/orders', requireLogin, async (req, res) => {
  const { kid } = await receipts.loadKeys();
  res.render('orders', {
    pageTitle: '주문 · 전자영수증',
    orders: ordersBySub.get(req.session.user.sub) || [],
    newId: req.query.new,
    kid,
  });
});

app.post('/receipts/verify', requireLogin, verifyCsrf, async (req, res) => {
  let jws = String(req.body.receipt || '');
  let tampered = null;
  if (req.body.tamper === 'amount' && jws.split('.').length === 3) {
    tampered = receipts.tamperAmount(jws, 100);
    jws = tampered.jws;
  }
  const result = await receipts.verifyReceipt({ issuer: BASE_URL, jws });
  res.render('verify', { pageTitle: '영수증 검증', jws, tampered, result });
});

// 영수증 검증용 공개키 (누구나 조회 가능)
app.get('/.well-known/jwks.json', async (req, res) => {
  const { jwk } = await receipts.loadKeys();
  res.json({ keys: [jwk] });
});

receipts.loadKeys().then(start);
