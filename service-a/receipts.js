/**
 * service-a/receipts.js – ES256(ECDSA P-256) 전자영수증
 * ---------------------------------------------------------------------------
 * 강의 "세션 관리" 36p 의 JWT(ES256) 실습을 서비스 기능에 적용했다.
 *   $ openssl ecparam -genkey -name prime256v1 -noout -out ec-private-key.pem
 *   $ openssl ec -in ec-private-key.pem -pubout -out ec-public-key.pem
 * 위 명령으로 만든 키를 service-a/keys/ 에 두면 그대로 사용하고,
 * 없으면 서버 시작 시 같은 곡선(prime256v1 = secp256r1)으로 자동 생성한다.
 *
 *  - 서명: 주문 정보(JSON)를 서비스 A 의 개인키로 서명 → 영수증(JWS)
 *  - 검증: 누구나 공개키(/.well-known/jwks.json)로 위·변조 여부 확인 가능
 *          → 무결성(Integrity) + 부인 방지(Non-repudiation)
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { SignJWT, jwtVerify, exportJWK, calculateJwkThumbprint, decodeProtectedHeader } = require('jose');

const KEY_DIR = path.join(__dirname, 'keys');
const PRIV = path.join(KEY_DIR, 'ec-private-key.pem');
const PUB = path.join(KEY_DIR, 'ec-public-key.pem');

let keys = null;

async function loadKeys() {
  if (keys) return keys;
  if (!fs.existsSync(PRIV)) {
    fs.mkdirSync(KEY_DIR, { recursive: true });
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      privateKeyEncoding: { type: 'sec1', format: 'pem' }, // openssl ecparam 과 같은 형식
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    fs.writeFileSync(PRIV, privateKey, { mode: 0o600 });
    fs.writeFileSync(PUB, publicKey);
    console.log('[서비스 A] 영수증 서명용 EC(P-256) 키 생성 → service-a/keys/');
  }
  const privateKey = crypto.createPrivateKey(fs.readFileSync(PRIV));
  const publicKey = fs.existsSync(PUB)
    ? crypto.createPublicKey(fs.readFileSync(PUB))
    : crypto.createPublicKey(privateKey);
  const jwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(jwk); // 공개키의 SHA-256 지문
  keys = { privateKey, publicKey, jwk: { ...jwk, kid, alg: 'ES256', use: 'sig' }, kid };
  return keys;
}

/** 주문 → 서명된 영수증(JWS Compact) */
async function signReceipt({ issuer, order }) {
  const { privateKey, kid } = await loadKeys();
  return new SignJWT({
    order_id: order.id,
    buyer: order.username,
    items: order.items,
    amount: order.amount,
    currency: 'KRW',
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid })
    .setIssuer(issuer)
    .setSubject(order.sub)
    .setIssuedAt(Math.floor(order.createdAt / 1000))
    .setJti(order.id)
    .sign(privateKey);
}

/** 영수증 서명 검증 (공개키) */
async function verifyReceipt({ issuer, jws }) {
  const { publicKey } = await loadKeys();
  const parts = String(jws || '').trim().split('.');
  const decoded = {};
  try {
    decoded.header = decodeProtectedHeader(jws.trim());
    decoded.payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    decoded.signature = parts[2];
  } catch {
    /* 형식 오류는 아래 검증에서 처리 */
  }
  try {
    const { payload } = await jwtVerify(jws.trim(), publicKey, { issuer, algorithms: ['ES256'] });
    return { ok: true, payload, decoded };
  } catch (err) {
    return { ok: false, error: `${err.code || 'ERR'}: ${err.message}`, decoded };
  }
}

/** 시연용 변조: payload 의 금액만 바꾸고 서명은 그대로 둔다 */
function tamperAmount(jws, newAmount = 100) {
  const [h, p, s] = jws.trim().split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  const before = payload.amount;
  payload.amount = newAmount;
  return {
    jws: `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`,
    before,
    after: newAmount,
  };
}

module.exports = { loadKeys, signReceipt, verifyReceipt, tamperAmount };
