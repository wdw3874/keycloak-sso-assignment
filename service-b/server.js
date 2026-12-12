/**
 * 서비스 B – INU Secure Notes (localhost:9001)
 *   Keycloak client_id: service-b
 *   서비스 기능: AES-256-GCM 으로 암호화해 저장하는 개인 메모장
 */
const path = require('node:path');
const { createClientApp, loadEnv, scheme } = require('../lib/client-app');

loadEnv(__dirname);
const vault = require('./vault');
const env = process.env;
const BASE_URL = env.BASE_URL || `${scheme}://localhost:9001`;

const { app, start, requireLogin, verifyCsrf } = createClientApp({
  short: '서비스 B',
  name: 'Secure Notes',
  icon: '🔐',
  theme: 'b',
  port: Number(env.PORT || 9001),
  baseUrl: BASE_URL,
  issuer: env.KEYCLOAK_ISSUER || 'http://localhost:8080/realms/sso-assignment',
  clientId: env.KEYCLOAK_CLIENT_ID || 'service-b',
  clientSecret: env.KEYCLOAK_CLIENT_SECRET || 'service-b-secret',
  redirectUri: env.KEYCLOAK_CALLBACK_URL || `${BASE_URL}/callback`,
  resourceServer: env.RESOURCE_SERVER_URL || `${scheme}://localhost:9002`,
  attackerUrl: env.ATTACKER_URL || 'http://127.0.0.1:3000',
  cookieName: 'serviceB.sid',
  viewsDir: path.join(__dirname, 'views'),
  feature: { href: '/notes', label: '🔐 암호화 메모' },
  other: { short: '서비스 A', name: 'INU Mall', url: env.OTHER_SERVICE_URL || `${scheme}://localhost:9000`, featureHref: '/products' },
  description: '개인 메모장입니다. 메모는 <b>사용자별 키(HKDF-SHA256 유도)로 AES-256-GCM 암호화</b>되어 저장되므로, 저장소(notes.json)를 열어봐도 내용을 알 수 없습니다.',
  highlights: [
    '메모 작성 / 조회 (로그인 필요 → 미로그인 시 자동으로 Keycloak 인증)',
    'AES-256-GCM: 기밀성 + 인증 태그로 무결성 보장',
    '사용자별 키 = HKDF(masterKey, info=sub) → 다른 사용자 키로는 복호화 불가',
    '암호 실험: 암호문 1비트 변조 / 다른 사용자 키 → 복호화 실패 확인',
  ],
});

app.get('/notes', requireLogin, (req, res) => {
  res.render('notes', { pageTitle: '암호화 메모', notes: vault.listNotes(req.session.user.sub), dbFile: 'service-b/data/notes.json' });
});

app.post('/notes', requireLogin, verifyCsrf, (req, res) => {
  const title = String(req.body.title || '').trim().slice(0, 100) || '(제목 없음)';
  const body = String(req.body.body || '').slice(0, 2000);
  vault.addNote(req.session.user.sub, { title, body });
  res.redirect('/notes');
});

app.post('/notes/:id/delete', requireLogin, verifyCsrf, (req, res) => {
  vault.deleteNote(req.session.user.sub, req.params.id);
  res.redirect('/notes');
});

app.get('/notes/:id/crypto-test', requireLogin, (req, res) => {
  const result = vault.cryptoTests(req.session.user.sub, req.params.id);
  if (!result) return res.redirect('/notes');
  res.render('crypto-test', { pageTitle: '암호 실험', result });
});

start();
