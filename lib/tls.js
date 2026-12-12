/**
 * lib/tls.js – HTTPS(TLS) 공통 처리
 * ---------------------------------------------------------------------------
 *  - certs/ 에 인증서가 있으면 HTTPS 로, 없거나 HTTPS=false 면 HTTP 로 서버 실행
 *  - 서버 → 서버 HTTPS 요청 시 우리 Root CA 를 신뢰하도록 CA 목록에 추가
 *  - 화면 표시용: 인증서 체인 / TLS 연결 정보
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const crypto = require('node:crypto');

const CERT_DIR = path.join(__dirname, '..', 'certs');
const F = {
  root: path.join(CERT_DIR, 'ca', 'root-ca.crt'),
  inter: path.join(CERT_DIR, 'intermediate-ca.crt'),
  server: path.join(CERT_DIR, 'server.crt'),
  fullchain: path.join(CERT_DIR, 'server-fullchain.crt'),
  key: path.join(CERT_DIR, 'private', 'server.key'),
};

const certsExist = () => [F.root, F.fullchain, F.key].every((f) => fs.existsSync(f));
const enabled = process.env.HTTPS !== 'false' && certsExist();
const scheme = enabled ? 'https' : 'http';
const rootCa = fs.existsSync(F.root) ? fs.readFileSync(F.root) : null;
/** 시스템 기본 CA + 실습용 Root CA */
const trustedCAs = rootCa ? [...tls.rootCertificates, rootCa.toString()] : undefined;

/** HTTPS(가능하면) 서버 시작 */
function listen(app, port, cb) {
  if (!enabled) return http.createServer(app).listen(port, cb);
  const server = https.createServer(
    {
      key: fs.readFileSync(F.key),
      cert: fs.readFileSync(F.fullchain), // 서버 인증서 + Intermediate CA
      minVersion: 'TLSv1.2',
    },
    app
  );
  return server.listen(port, cb);
}

/** 서버 간 요청 (우리 Root CA 신뢰). fetch 와 비슷한 결과를 돌려준다 */
function request(url, { method = 'GET', headers = {}, body } = {}) {
  const u = new URL(url);
  const mod = u.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      u,
      { method, headers, ca: u.protocol === 'https:' ? trustedCAs : undefined, timeout: 10000 },
      (res) => {
        // 응답이 끝나면 소켓이 연결 풀로 반환되므로(res.socket = null) 지금 읽어 둔다
        const s = res.socket;
        const tlsInfo =
          s && s.encrypted ? { protocol: s.getProtocol(), cipher: s.getCipher()?.name, authorized: s.authorized } : null;
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('error', reject);
        res.on('end', () => {
          resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8'), tls: tlsInfo });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

const fmtDate = (s) => new Date(s).toISOString().slice(0, 10);

/** 화면 표시용 인증서 체인 정보 (Root → Intermediate → Server) */
function chainInfo() {
  if (!certsExist()) return null;
  const load = (f) => new crypto.X509Certificate(fs.readFileSync(f));
  const root = load(F.root);
  const inter = load(F.inter);
  const server = load(F.server);
  const describe = (c, role, issuerCert) => ({
    role,
    subject: c.subject.replace(/\n/g, ', '),
    issuer: c.issuer.replace(/\n/g, ', '),
    validFrom: fmtDate(c.validFrom),
    validTo: fmtDate(c.validTo),
    serial: c.serialNumber,
    ca: c.ca,
    key: `${c.publicKey.asymmetricKeyType.toUpperCase()} ${c.publicKey.asymmetricKeyDetails?.namedCurve || ''}`.trim(),
    san: c.subjectAltName || null,
    fingerprint256: c.fingerprint256,
    signatureOk: c.verify(issuerCert.publicKey), // 상위 CA 공개키로 서명 검증
    issuedByParent: c.checkIssued(issuerCert),
  });
  return [
    describe(root, 'Root CA (자체 서명 · 신뢰 앵커)', root),
    describe(inter, 'Intermediate CA', root),
    describe(server, '서버 인증서 (End-entity)', inter),
  ];
}

/** 현재 요청의 TLS 연결 정보 */
function connectionInfo(req) {
  const s = req.socket;
  if (!s.encrypted) return { encrypted: false };
  const cipher = s.getCipher();
  return {
    encrypted: true,
    protocol: s.getProtocol(),
    cipher: cipher?.standardName || cipher?.name,
    alpn: s.alpnProtocol || null,
    sessionReused: s.isSessionReused(),
  };
}

module.exports = { enabled, scheme, listen, request, chainInfo, connectionInfo, rootCaPath: F.root };
