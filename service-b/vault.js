/**
 * service-b/vault.js – AES-256-GCM 메모 암호화 저장소
 * ---------------------------------------------------------------------------
 *  - 사용자별 키 : HKDF-SHA256(masterKey, salt, info="note-key:<sub>") → 256bit
 *                  (같은 서버라도 사용자마다 다른 키 → 한 사용자 키가 노출돼도 다른 사용자는 안전)
 *  - 암호화      : AES-256-GCM, 메모마다 새 12바이트 IV(nonce)
 *  - 무결성      : GCM 인증 태그(16바이트) + AAD("<sub>|<noteId>")
 *                  → 암호문을 1비트라도 바꾸거나, 다른 사용자/메모로 옮기면 복호화 실패
 *  - 저장        : service-b/data/notes.json 에는 암호문만 저장 (평문 없음)
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'notes.json');
const KEY_FILE = path.join(DATA_DIR, 'master.key');
const SALT = Buffer.from('inu-secure-notes/v1');

function loadMasterKey() {
  if (process.env.NOTES_MASTER_KEY) return Buffer.from(process.env.NOTES_MASTER_KEY, 'hex');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(KEY_FILE)) {
    fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
    console.log('[서비스 B] 마스터 키 생성 → service-b/data/master.key');
  }
  return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
}
const MASTER_KEY = loadMasterKey();
if (MASTER_KEY.length !== 32) throw new Error('NOTES_MASTER_KEY 는 32바이트(hex 64자)여야 합니다');

const userKey = (sub) => Buffer.from(crypto.hkdfSync('sha256', MASTER_KEY, SALT, Buffer.from(`note-key:${sub}`), 32));
const aadFor = (sub, id) => Buffer.from(`${sub}|${id}`);

function encrypt(sub, id, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', userKey(sub), iv);
  cipher.setAAD(aadFor(sub, id));
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    ct: ct.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

function decrypt(sub, id, rec) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', userKey(sub), Buffer.from(rec.iv, 'base64'));
  decipher.setAAD(aadFor(sub, id));
  decipher.setAuthTag(Buffer.from(rec.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(rec.ct, 'base64')), decipher.final()]).toString('utf8');
}

// ── 저장소 ─────────────────────────────────────────────────────────────────
function readDb() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch {
    return [];
  }
}
function writeDb(rows) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DB_FILE, JSON.stringify(rows, null, 2));
}

function addNote(sub, { title, body }) {
  const id = crypto.randomUUID();
  const rec = { id, sub, createdAt: new Date().toISOString(), ...encrypt(sub, id, JSON.stringify({ title, body })) };
  const rows = readDb();
  rows.unshift(rec);
  writeDb(rows);
  return rec;
}

function listNotes(sub) {
  return readDb()
    .filter((r) => r.sub === sub)
    .map((r) => {
      try {
        return { rec: r, note: JSON.parse(decrypt(sub, r.id, r)), ok: true };
      } catch (e) {
        return { rec: r, note: null, ok: false, error: e.message };
      }
    });
}

function deleteNote(sub, id) {
  writeDb(readDb().filter((r) => !(r.sub === sub && r.id === id)));
}

/** 암호 실험: ① 정상 복호화 ② 암호문 1바이트 변조 ③ 다른 사용자 키로 복호화 */
function cryptoTests(sub, id) {
  const rec = readDb().find((r) => r.sub === sub && r.id === id);
  if (!rec) return null;
  const run = (label, fn, detail) => {
    try {
      return { label, detail, ok: true, output: fn() };
    } catch (e) {
      return { label, detail, ok: false, output: e.message };
    }
  };
  const ct = Buffer.from(rec.ct, 'base64');
  ct[0] ^= 0x01; // 첫 바이트의 1비트 반전
  const tampered = { ...rec, ct: ct.toString('base64') };
  const otherSub = 'attacker-0000-0000';
  return {
    rec,
    keyFingerprint: crypto.createHash('sha256').update(userKey(sub)).digest('hex').slice(0, 16),
    tests: [
      run('① 정상 복호화 (내 키 + 원본 암호문)', () => decrypt(sub, id, rec), `ct=${rec.ct.slice(0, 24)}…`),
      run('② 암호문 1비트 변조 후 복호화', () => decrypt(sub, id, tampered), `ct=${tampered.ct.slice(0, 24)}… (첫 바이트 XOR 0x01)`),
      run('③ 다른 사용자(sub)의 키로 복호화', () => decrypt(otherSub, id, rec), `sub=${otherSub} → HKDF 로 다른 키 유도`),
    ],
  };
}

module.exports = { addNote, listNotes, deleteNote, cryptoTests, DB_FILE };
