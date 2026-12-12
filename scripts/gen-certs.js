/**
 * scripts/gen-certs.js – 실습용 PKI(인증서 계층) 생성
 * ---------------------------------------------------------------------------
 * 강의 "세션 관리" 26~28p 의 X.509 PKI 계층을 그대로 만든다.
 *
 *   Root CA (자체 서명, 신뢰 앵커)
 *     └─ Intermediate CA  (Root CA 개인키로 서명)
 *          └─ localhost 서버 인증서 (Intermediate CA 개인키로 서명)
 *
 *   - 키 알고리즘 : ECDSA P-256 (secp256r1), 서명 해시 SHA-256
 *   - 서버 인증서 SAN : localhost, host.docker.internal, 127.0.0.1, ::1
 *   - TLS 서버는 "서버 인증서 + Intermediate" 체인을 보내고,
 *     브라우저/OS 는 Root CA 만 신뢰 목록에 등록해 두면 체인을 따라 검증한다.
 *
 *   $ npm run certs            (이미 있으면 건너뜀)
 *   $ npm run certs -- --force (다시 생성)
 *
 * openssl 로 직접 만든다면 (참고):
 *   openssl ecparam -genkey -name prime256v1 -noout -out root-ca.key
 *   openssl req -x509 -new -key root-ca.key -sha256 -days 3650 -subj "/CN=INU SSO Assignment Root CA" -out root-ca.crt
 *   (만든 인증서를 openssl 로 확인하는 방법은 README 2절 참고)
 */
require('reflect-metadata');
const fs = require('node:fs');
const path = require('node:path');
const { webcrypto, randomBytes } = require('node:crypto');
const x509 = require('@peculiar/x509');

x509.cryptoProvider.set(webcrypto);

const CERT_DIR = path.join(__dirname, '..', 'certs');
const FILES = {
  rootCert: path.join(CERT_DIR, 'ca', 'root-ca.crt'),
  interCert: path.join(CERT_DIR, 'intermediate-ca.crt'),
  serverCert: path.join(CERT_DIR, 'server.crt'),
  fullchain: path.join(CERT_DIR, 'server-fullchain.crt'),
  rootKey: path.join(CERT_DIR, 'private', 'root-ca.key'),
  interKey: path.join(CERT_DIR, 'private', 'intermediate-ca.key'),
  serverKey: path.join(CERT_DIR, 'private', 'server.key'),
};

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const ORG = 'O=INU SSO Assignment, C=KR';
const days = (n) => new Date(Date.now() + n * 24 * 60 * 60 * 1000);
/** 양수 128bit 일련번호 */
const serial = () => {
  const b = randomBytes(16);
  b[0] &= 0x7f;
  return b.toString('hex');
};
const keyPair = () => webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
async function keyToPem(privateKey) {
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', privateKey));
  return `-----BEGIN PRIVATE KEY-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PRIVATE KEY-----\n`;
}

const exists = () => Object.values(FILES).every((f) => fs.existsSync(f));

async function generate({ force = false, quiet = false } = {}) {
  if (exists() && !force) {
    if (!quiet) console.log('[certs] 인증서가 이미 있습니다 (다시 만들려면 --force)');
    return FILES;
  }
  const KU = x509.KeyUsageFlags;

  // ① Root CA – 자기 자신의 개인키로 서명(Self-signed). 신뢰의 출발점(Trust Anchor)
  const rootKeys = await keyPair();
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: serial(),
    name: `CN=INU SSO Assignment Root CA, ${ORG}`,
    notBefore: days(-1),
    notAfter: days(3650),
    signingAlgorithm: ALG,
    keys: rootKeys,
    extensions: [
      new x509.BasicConstraintsExtension(true, undefined, true),
      new x509.KeyUsagesExtension(KU.keyCertSign | KU.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(rootKeys.publicKey),
    ],
  });

  // ② Intermediate CA – Root CA 개인키로 서명, 하위 CA 를 더 만들 수 없음(pathLen=0)
  const interKeys = await keyPair();
  const inter = await x509.X509CertificateGenerator.create({
    serialNumber: serial(),
    subject: `CN=INU SSO Assignment Intermediate CA, ${ORG}`,
    issuer: root.subject,
    notBefore: days(-1),
    notAfter: days(1825),
    signingAlgorithm: ALG,
    publicKey: interKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      new x509.KeyUsagesExtension(KU.keyCertSign | KU.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(interKeys.publicKey),
      await x509.AuthorityKeyIdentifierExtension.create(rootKeys.publicKey),
    ],
  });

  // ③ 서버(End-entity) 인증서 – Intermediate CA 개인키로 서명
  const serverKeys = await keyPair();
  const server = await x509.X509CertificateGenerator.create({
    serialNumber: serial(),
    subject: `CN=localhost, ${ORG}`,
    issuer: inter.subject,
    notBefore: days(-1),
    notAfter: days(365),
    signingAlgorithm: ALG,
    publicKey: serverKeys.publicKey,
    signingKey: interKeys.privateKey,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(KU.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth]),
      new x509.SubjectAlternativeNameExtension([
        { type: 'dns', value: 'localhost' },
        { type: 'dns', value: 'host.docker.internal' }, // Keycloak 컨테이너 → 서비스 Back-Channel 로그아웃
        { type: 'ip', value: '127.0.0.1' },
        { type: 'ip', value: '::1' },
      ]),
      await x509.SubjectKeyIdentifierExtension.create(serverKeys.publicKey),
      await x509.AuthorityKeyIdentifierExtension.create(interKeys.publicKey),
    ],
  });

  fs.mkdirSync(path.dirname(FILES.rootCert), { recursive: true });
  fs.mkdirSync(path.dirname(FILES.rootKey), { recursive: true });
  const pem = (c) => c.toString('pem') + '\n';
  fs.writeFileSync(FILES.rootCert, pem(root));
  fs.writeFileSync(FILES.interCert, pem(inter));
  fs.writeFileSync(FILES.serverCert, pem(server));
  fs.writeFileSync(FILES.fullchain, pem(server) + pem(inter)); // 서버가 보내는 체인
  fs.writeFileSync(FILES.rootKey, await keyToPem(rootKeys.privateKey), { mode: 0o600 });
  fs.writeFileSync(FILES.interKey, await keyToPem(interKeys.privateKey), { mode: 0o600 });
  fs.writeFileSync(FILES.serverKey, await keyToPem(serverKeys.privateKey), { mode: 0o600 });

  if (!quiet) {
    console.log('[certs] 생성 완료 → certs/');
    console.log(`  Root CA         : ${root.subject}  (브라우저/OS 에 등록할 파일: certs/ca/root-ca.crt)`);
    console.log(`  Intermediate CA : ${inter.subject}`);
    console.log(`  Server          : ${server.subject}  (SAN: localhost, host.docker.internal, 127.0.0.1, ::1)`);
  }
  return FILES;
}

module.exports = { generate, exists, FILES, CERT_DIR };

if (require.main === module) {
  generate({ force: process.argv.includes('--force') }).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
