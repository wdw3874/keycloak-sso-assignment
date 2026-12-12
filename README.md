# Keycloak 기반 SSO(Single Sign-On) 구현 과제

Keycloak(OpenID Connect)으로 두 웹 서비스 **서비스 A(INU Mall)** 와 **서비스 B(Secure Notes)** 에 SSO 를 적용하고 동작을 검증한 프로젝트입니다.

- 강의 실습(OAuth 2.0 28~36p)의 `client.js / authorizationServer.js / protectedResource.js` 구조를 Keycloak 에 맞게 구현했습니다.
- 화면의 버튼을 하나씩 누르면 **인가 요청 → 로그인 → Authorization Code → Token 교환 → 보호된 리소스 요청** 과정의 실제 값이 단계별로 기록됩니다.
- 서비스는 **자체 PKI(Root CA → Intermediate CA → 서버 인증서) 기반 HTTPS** 로 동작합니다.
- 세션 쿠키에는 `__Host-` 접두사 · Secure · HttpOnly · SameSite · HMAC 서명을 적용했습니다 (강의 "세션 관리" 12~29p).

## 1. 시스템 구성

```
                         ┌──────────────────────────────────────┐
                         │  Keycloak (Authorization Server/IdP)  │
                         │  http://localhost:8080                │
                         │  realm: sso-assignment                │
                         └───▲──────────────▲─────────────▲──────┘
           ❷ 302 인가 요청   │ ❺ code→token │ ❺ code→token │  JWKS(공개키)로 토큰 검증
           ❸ 로그인/SSO 쿠키 │  (서버↔서버)  │  (서버↔서버)  │  Back-Channel 로그아웃(HTTPS)
┌─────────────┐             │              │             │
│  Browser    │◀────────────┘              │             │
│ (사용자)     │══ HTTPS ══▶ 서비스 A  INU Mall ┘             │
│             │            https://localhost:9000        │
│             │══ HTTPS ══▶ 서비스 B  Secure Notes ──────────┤
│             │            https://localhost:9001        │
└─────┬───────┘                 │ ❻ Bearer Access Token (HTTPS)
      │                         ▼                         │
      │                Protected Resource ────────────────┘
      │                https://localhost:9002
      └─ (CSRF 시연) 공격자 사이트 http://127.0.0.1:3000
```

| 구성 요소 | 주소 | 역할 |
|---|---|---|
| Keycloak 26.0 | http://localhost:8080 | 인증 서버(IdP). 로그인 화면, SSO 세션, 토큰 발급 |
| 서비스 A – INU Mall | https://localhost:9000 | OAuth Client #1 (`service-a`). 상품 주문 + **ES256 전자영수증** |
| 서비스 B – Secure Notes | https://localhost:9001 | OAuth Client #2 (`service-b`). **AES-256-GCM 암호화 메모** |
| Protected Resource | https://localhost:9002 | Access Token(Bearer) 을 검증한 뒤 JSON 데이터 응답 |
| 공격자 사이트 | http://127.0.0.1:3000 | CSRF 시연용 (강의 CSRF 실습의 Malicious Server) |

## 2. 실행 방법

준비물: Docker Desktop, Node.js 20.12 이상

```bash
git clone https://github.com/wdw3874/keycloak-sso-assignment.git
```

```bash
cd keycloak-sso-assignment
```

1) 의존성을 설치합니다.

```bash
npm install
```

2) 실습용 인증서를 만듭니다 (`certs/` 폴더). **반드시 Keycloak 실행 전에** 실행하세요. Keycloak 이 이 Root CA 를 신뢰 목록에 올려야 HTTPS 서비스로 로그아웃 알림을 보낼 수 있습니다.

```bash
npm run certs
```

3) Keycloak 을 실행합니다. realm, 클라이언트, 사용자가 자동으로 import 됩니다.

```bash
docker compose up -d
```

4) 서비스 A, 서비스 B, 리소스 서버, 공격자 사이트를 한 번에 실행합니다.

```bash
npm start
```

Keycloak 이 완전히 뜨기까지 30초 정도 걸립니다. 서비스 로그에 `Keycloak 연결 완료` 가 나오면 준비된 것입니다.

| 계정 | 아이디 / 비밀번호 |
|---|---|
| 테스트 사용자 1 | `alice` / `alice1234` |
| 테스트 사용자 2 | `bob` / `bob1234` |
| Keycloak 관리 콘솔 (http://localhost:8080/admin) | `admin` / `admin` |

### 브라우저 자물쇠(🔒) 표시를 위한 Root CA 등록

`certs/ca/root-ca.crt` 를 OS 신뢰 목록에 한 번 등록하면 Chrome·Edge 주소창에 자물쇠가 표시됩니다.
등록하지 않아도 동작은 합니다. 이때는 "연결이 비공개로 설정되어 있지 않습니다" 경고에서 **고급 → localhost(안전하지 않음)(으)로 이동** 을 누르면 됩니다.

- **Windows**
  1. `certs\ca\root-ca.crt` 를 더블클릭 → **인증서 설치** → 현재 사용자
  2. **모든 인증서를 다음 저장소에 저장** → 찾아보기 → **신뢰할 수 있는 루트 인증 기관** → 마침 → 보안 경고에서 **예**
  3. 브라우저를 완전히 껐다 켭니다.
- **Mac**
  ```bash
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain certs/ca/root-ca.crt
  ```
- **Firefox**: 설정 → 개인 정보 및 보안 → 인증서 보기 → 인증 기관 → 가져오기

> 이 Root CA 의 개인키(`certs/private/`)는 내 PC 에만 있습니다. 과제가 끝나면 등록한 인증서를 삭제하세요.
> Windows 에서는 `certmgr.msc` → 신뢰할 수 있는 루트 인증 기관 → `INU SSO Assignment Root CA` 를 삭제하면 됩니다.

### (선택) openssl 로 인증서 확인

`npm run certs` 는 Node(@peculiar/x509)로 인증서를 만듭니다. 만든 결과는 openssl 로도 확인할 수 있습니다 (Git Bash, WSL, Mac 터미널).

```bash
openssl verify -CAfile certs/ca/root-ca.crt -untrusted certs/intermediate-ca.crt certs/server.crt
```

```bash
openssl x509 -in certs/server.crt -noout -subject -issuer -dates -ext subjectAltName
```

```bash
openssl s_client -connect localhost:9000 -CAfile certs/ca/root-ca.crt -showcerts </dev/null
```

첫 번째 명령은 `certs/server.crt: OK` 를 출력합니다. 세 번째 명령은 서버가 보낸 인증서 2개(서버 → Intermediate), `TLSv1.3`, `Verify return code: 0 (ok)` 를 보여 줍니다.

### 초기화 / HTTP 모드
- Keycloak 초기화: `docker compose down -v` 후 다시 `docker compose up -d`
- 서비스 세션은 메모리에 저장되므로 `npm start` 를 다시 실행하면 서비스 쪽 로그인도 초기화됩니다.
- `HTTPS=false npm start` (Windows PowerShell: `$env:HTTPS="false"; npm start`) 로 실행하면 HTTP 로 동작합니다. 단, 이때는 Back-Channel 로그아웃(다른 서비스 동시 로그아웃)이 동작하지 않습니다.

## 3. 강의 흐름과 구현의 대응 (OAuth 2.0 28~36p)

| 단계 | 강의 실습 | 이 프로젝트 | 설명 |
|---|---|---|---|
| ❶ | `GET localhost:9000` → index.html | `GET /` | `Access token value: NONE` |
| ❷ | `GET /authorize` → 302 | `GET /authorize` → 302 Keycloak | **state** · nonce · PKCE 생성 후 세션에 저장 |
| ❸ | approve.html → `POST /approve` | Keycloak 로그인 화면 | ID/PW 입력. 이미 SSO 세션이 있으면 생략 |
| ❹ | `GET /callback?code&state` | `GET /callback` | **state 비교 → 다르면 403 (CSRF 차단)** |
| ❺ | `POST /token` (Basic 인증) | `POST …/openid-connect/token` | code → Access/ID Token, **ID Token 서명(RS256) 검증** |
| ❻ | `GET /fetch_resource` → `POST :9002/resource` | 같음 (HTTPS) | `Authorization: Bearer <Access Token>` |
| + | (37p ⑥⑦ userinfo) | `GET /fetch_userinfo` | Keycloak UserInfo 호출 |
| + | (SSO 32~37p 로그아웃) | `GET /logout`, `POST /backchannel-logout` | RP-Initiated Logout + Back-Channel Logout |

각 서비스 첫 화면의 **인증 흐름 기록(Flow Log)** 에 위 단계별 요청·응답 값(state, code, 토큰, 검증 결과)이 그대로 표시됩니다.

## 4. 시연 순서 (발표 영상 녹화용)

크롬 창 2개를 준비합니다. **일반 창**은 시연용이고, **시크릿 창**은 "새 브라우저 세션" 테스트용입니다.

### ① 서비스 A 로그인
1. https://localhost:9000 에 접속합니다. 주소창의 🔒 와 `Access token value: NONE` 을 확인합니다.
2. **🔑 Keycloak 로그인 (Authority Delegation)** 을 클릭하면 Keycloak 로그인 화면으로 이동합니다.
   주소창에서 `state=…`, `client_id=service-a`, `redirect_uri=…/callback` 을 짚어 줍니다.
3. `alice / alice1234` 를 입력하고 로그인합니다. 서비스 A 로 돌아오면 Access token 값이 표시됩니다.
4. **인증 흐름 기록**에서 다음을 확인합니다.
   - ❹ `state 검증 성공` (세션에 저장한 state = 콜백으로 받은 state)
   - ❺ code → token 교환은 서버 간 통신이라 브라우저에 보이지 않음
   - ID Token 서명 검증 ✔
5. **Get Protected Resource** 를 클릭합니다. `POST https://localhost:9002/resource` + `Authorization: Bearer …` 요청이 가고, `HTTP/1.1 200` 과 JSON 데이터가 돌아옵니다. 서버 간 연결도 TLS 1.3 으로 암호화됩니다.

### ② 서비스 B SSO 확인 (추가 로그인 없이 접속)
6. 같은 창에서 https://localhost:9001 에 접속하면 `NONE` 입니다. B 는 아직 자체 세션이 없습니다.
7. **🔑 Keycloak 로그인** 을 클릭합니다. **로그인 화면 없이 바로** 토큰이 발급됩니다.
   - 로그인 방식: `★ SSO – ID/PW 입력 없이 로그인`
   - **Keycloak SSO 세션(sid)** 이 서비스 A 와 같습니다.
   - `auth_time`(최초 로그인 시각)이 `iat`(이번 토큰 발급 시각)보다 이릅니다. 다시 인증하지 않았다는 뜻입니다.
   - Flow Log ❸: `SSO: 이미 Keycloak 에 로그인된 세션 존재 → 로그인 화면 없이 즉시 code 발급`
8. (선택) Keycloak 관리 콘솔 → `sso-assignment` → **Sessions** 에서 alice 세션 1개에 `service-a`, `service-b` 가 함께 연결된 것을 보여 줍니다.

### ③ 로그아웃 / 재접속 테스트
9. 서비스 A 에서 **로그아웃** 합니다. 순서는 다음과 같습니다.
   - A 세션 삭제
   - Keycloak SSO 세션 종료
   - Keycloak 이 B 에 logout_token 전송 (Back-Channel Logout, HTTPS)
10. 서비스 B 를 새로고침합니다. 상단에 `Back-Channel 로그아웃 수신 … 세션 1개 삭제` 가 표시되고 `NONE` 상태가 됩니다.
11. https://localhost:9001/notes 에 접근하면 **Keycloak 로그인 화면이 다시 나타납니다** (인증 필요).
12. **시크릿 창**에서 https://localhost:9001/notes 에 접근해도 로그인 화면이 나타납니다. 새 브라우저 세션에는 Keycloak 쿠키가 없기 때문입니다.

### ④ 암호 기능 (가점 #2)
13. 서비스 A **보안 실험 → 공격 시뮬레이션 열기 → 쿠폰 받기(공격 링크)** 를 클릭합니다.
    `❌ state 검증 실패 – 요청 거부 (CSRF 방지)` 와 함께 HTTP 403 이 나옵니다.
14. 서비스 A **상품 · 주문** 에서 주문하면 ES256 전자영수증이 발급됩니다.
    - **✅ 서명 검증** → 유효
    - **⚠️ 금액을 100원으로 변조 후 검증** → 서명 검증 실패
15. 서비스 B **암호화 메모** 에서 메모를 저장합니다. 화면에 저장소의 실제 값(iv / ct / tag)이 표시됩니다.
    **🧪 암호 실험** 결과는 다음과 같습니다.
    - 정상 복호화: 성공
    - 1비트 변조: 실패
    - 다른 사용자 키: 실패

### ⑤ HTTPS · 쿠키 (가점 #2)
16. 로그인한 상태에서 상단 메뉴 **🔒 HTTPS·쿠키** 를 엽니다.
    - **TLS 연결**: TLS 1.3, `TLS_AES_256_GCM_SHA384`
    - **X.509 인증서 체인**: Root CA → Intermediate CA → localhost. 각 인증서의 서명이 상위 CA 공개키로 검증 ✔
    - (선택) 주소창 🔒 → 연결이 안전함 → 인증서 보기 에서 같은 체인 확인
17. **세션 쿠키 속성** 표에서 `__Host-` · Secure · HttpOnly · SameSite=Lax · HMAC 서명을 설명합니다.
18. **document.cookie 읽기** 를 누릅니다. 세션 쿠키가 보이지 않습니다 (HttpOnly → XSS 로 탈취 불가).
19. **서명된 세션 쿠키 변조 실험**: 원본만 유효하고, 서명 변조·세션 ID 바꿔치기는 거부됩니다.
20. **공격자 사이트 열기 ↗** (http://127.0.0.1:3000) → **쿠폰 받기 (서비스 A 주문 위조)** 를 클릭합니다.
    - `401 – 세션 쿠키 없는 요청 거부` 가 나옵니다 (Origin `http://127.0.0.1:3000`, 함께 온 쿠키 없음).
    - 로그인 중이어도 다른 사이트에서 보낸 POST 에는 SameSite=Lax 쿠키가 붙지 않습니다.
    - 주문 목록에 위조 주문이 생기지 않은 것을 확인합니다.

## 5. 적용한 암호 · 보안 기술

| 기술 | 위치 | 효과 |
|---|---|---|
| **HTTPS (TLS 1.3)** + **자체 PKI** (Root CA → Intermediate CA → 서버, ECDSA P-256) | `scripts/gen-certs.js`, `lib/tls.js` | 통신 암호화, 서버 인증. 세션 쿠키·토큰이 평문으로 새지 않음 (강의 세션관리 22~29p) |
| 서버 간 HTTPS + Root CA 신뢰 | 서비스 → 리소스 서버, Keycloak → 서비스(Back-Channel) | 서버끼리도 인증서 체인을 검증한 뒤 통신 |
| **state** (32바이트 난수) | `lib/oidc.js`, `lib/client-app.js` `/callback` | 인가 응답 위조(CSRF) 차단 (강의 OAuth 30, 35~36p) |
| nonce | ID Token 검증 | ID Token 재사용(Replay) 방지 |
| PKCE (S256 = SHA-256) | 인가 요청 / 토큰 요청 | Authorization Code 를 탈취해도 code_verifier 가 없으면 토큰 교환 불가 |
| JWT 서명 검증 (RS256, JWKS) | 서비스 A·B, 리소스 서버 | Keycloak 이 발급한 토큰인지, 변조·만료 여부 검증 (iss / aud / exp) |
| Back-Channel Logout (logout_token JWT 검증) | `POST /backchannel-logout` | 한 서비스에서 로그아웃하면 다른 서비스 세션도 종료 (Single Logout) |
| **ES256 (ECDSA P-256) 전자영수증** | `service-a/receipts.js` | 주문 정보의 무결성·부인 방지. 공개키는 `/.well-known/jwks.json` 으로 배포 |
| **AES-256-GCM + HKDF-SHA256** | `service-b/vault.js` | 메모 기밀성 + 인증 태그로 무결성 보장, 사용자별 키 분리, AAD 로 메모-사용자 바인딩 |
| **세션 쿠키** `__Host-` · Secure · HttpOnly · SameSite=Lax | `lib/client-app.js` | 덮어쓰기 방지 · HTTPS 전용 · XSS 탈취 방지 · 크로스사이트 요청에 미전송 (강의 세션관리 12~13p) |
| 쿠키 HMAC-SHA256 서명 | express-session | 세션 ID 위조·변조 쿠키 무시 (무결성) |
| 세션 쿠키 없는 POST → 401 | `requireLogin` | 다른 사이트에서 보낸 위조 요청 차단 (강의 세션관리 15~20p) |
| 로그인 시 세션 ID 재발급 | `/callback` | 세션 고정(Session Fixation) 공격 방지 |
| 폼 CSRF 토큰 (timing-safe 비교) | 주문 / 메모 작성 | 위조된 POST 요청 이중 차단 |
| 토큰은 서버 세션에만 보관 | `req.session.tokens` | 브라우저(쿠키·JS)에 Access Token 이 노출되지 않음 |

## 6. SSO 동작 원리 (요약)

1. 서비스 A 는 사용자를 Keycloak 으로 보냅니다(❷). 사용자가 로그인하면 Keycloak 은 **자기 주소(localhost:8080)에 SSO 세션 쿠키**(`KEYCLOAK_IDENTITY`, `KEYCLOAK_SESSION`)를 저장하고, A 에 Authorization Code 를 돌려줍니다.
2. A 는 code 를 토큰으로 교환(❺)하고 자신의 세션 쿠키(`__Host-serviceA.sid`)를 발급합니다. 서비스 세션과 Keycloak 세션은 **별개**입니다.
3. 서비스 B 도 똑같이 Keycloak 으로 보냅니다. 이때 브라우저가 Keycloak 쿠키를 함께 보내므로 Keycloak 은 이미 인증된 사용자임을 알고 **로그인 화면 없이 바로 code 를 발급**합니다. 이것이 SSO 입니다.
4. 로그아웃하면 Keycloak SSO 세션이 사라집니다. 그래서 이후의 인가 요청은 다시 로그인 화면을 보여 줍니다. Back-Channel Logout 을 쓰면 다른 서비스의 로컬 세션도 즉시 정리됩니다.
5. 새 브라우저(시크릿 창)에는 Keycloak 쿠키가 없으므로 로그인이 필요합니다.

> 쿠키는 포트를 구분하지 않으므로, 같은 `localhost` 인 서비스 A·B 의 쿠키는 서로에게도 전송됩니다.
> 그래서 서비스별로 쿠키 이름을 다르게(`__Host-serviceA.sid`, `__Host-serviceB.sid`) 사용했습니다.
> Keycloak 쿠키는 `Path=/realms/sso-assignment/` 라 서비스로 전송되지 않습니다. 즉 SSO 는 **쿠키 공유가 아니라 Keycloak 리다이렉트**로 동작합니다.

## 7. Keycloak 설정 (keycloak/realm/sso-assignment-realm.json)

관리 콘솔에서 직접 만든다면 아래와 같이 설정합니다. 이 저장소에서는 JSON 으로 자동 import 됩니다.

- **Realm**: `sso-assignment` (Issuer: `http://localhost:8080/realms/sso-assignment`, 로그인 화면 한국어)
- **Client `service-a`**
  - Client authentication **On** (confidential), Standard flow **On**
  - Valid redirect URIs: `https://localhost:9000/callback` (HTTP 모드용 `http://…` 도 함께 등록)
  - Valid post logout redirect URIs: `https://localhost:9000/*`
  - Web origins: `https://localhost:9000`
  - Advanced → PKCE Method: `S256`
  - Logout settings
    - Front channel logout: Off
    - Backchannel logout URL: `https://host.docker.internal:9000/backchannel-logout`
    - Backchannel logout session required: On
  - Client scopes → Mapper: Audience `protected-resource` (리소스 서버용 aud)
- **Client `service-b`**: 위와 같고 포트만 `9001`
- **Users**: `alice`, `bob` (이메일, 이름 입력, Email verified On)
- **Truststore**: `docker-compose.yml` 이 `certs/ca/root-ca.crt` 를 `KC_TRUSTSTORE_PATHS` 로 등록합니다. Keycloak → 서비스(HTTPS) 로그아웃 알림에 사용됩니다.
- Access Token 수명은 시연 중 만료되지 않도록 30분으로 설정했습니다.

> Keycloak 자체는 강의 실습과 같이 `start-dev`(HTTP)로 실행합니다. 실제 운영에서는 Keycloak 도 반드시 HTTPS 로 운영해야 합니다.

## 8. 자동 테스트 (Playwright)

전체 시나리오를 자동으로 실행하고 각 화면을 `docs/screenshots/` 에 저장합니다. 이 저장소에 포함된 스크린샷이 실제 실행 결과입니다.

```bash
npm i -D playwright
```

```bash
npx playwright install chromium
```

```bash
npm run test:sso
```

Root CA 를 등록하지 않았다면 `IGNORE_HTTPS_ERRORS=1` 을 붙여 실행합니다.
검증 항목은 31개이며 모두 통과했습니다. 결과는 `docs/screenshots/results.json` 에 저장됩니다.

주요 항목:
- 브라우저가 인증서 신뢰, Root CA 만으로 체인 검증 (TLS 1.3)
- 세션 쿠키 `__Host-` · Secure · HttpOnly · SameSite=Lax, document.cookie 로 읽기 불가, 서명 변조 거부
- state·PKCE 포함, 위조 state → 403
- B 접속 시 로그인 화면 없음 (SSO), 같은 sid 공유, Keycloak 세션 1개에 두 클라이언트 연결
- 로그아웃 후 B 도 로그아웃 (HTTPS Back-Channel), 로그아웃 / 새 세션에서 로그인 요구
- 다른 사이트(127.0.0.1:3000)의 POST → 401, 위조 주문 미생성
- 토큰 없이 리소스 요청 → 401, 영수증 변조 탐지, AES-GCM 변조 탐지

## 9. 폴더 구조

```
├── docker-compose.yml               Keycloak 26.0 (realm 자동 import, Root CA truststore)
├── keycloak/realm/                  realm · 클라이언트 · 사용자 설정(JSON)
├── lib/
│   ├── oidc.js                      OIDC 클라이언트 (state/nonce/PKCE, 토큰 교환, JWT 검증)
│   ├── client-app.js                서비스 공통 라우트 (/authorize, /callback, /fetch_resource, /logout, /security …)
│   └── tls.js                       HTTPS 서버, Root CA 신뢰 요청, 인증서 체인 정보
├── views/                           공통 화면 (index, data, error, csrf-demo, security)
├── service-a/                       서비스 A – INU Mall (+ receipts.js: ES256 전자영수증)
├── service-b/                       서비스 B – Secure Notes (+ vault.js: AES-256-GCM)
├── resource-server/                 Protected Resource (Bearer 토큰 검증)
├── attacker/                        공격자 사이트 (크로스사이트 POST 시연)
├── scripts/gen-certs.js             실습용 PKI 생성 (npm run certs)
├── scripts/start-all.js             서버 동시 실행 (npm start)
├── scripts/sso-e2e.js               자동 테스트 + 스크린샷
├── certs/                           (생성됨, git 제외) Root/Intermediate/서버 인증서와 개인키
├── docs/screenshots/                실행 화면 캡처
└── docs/keycloak-sso-presentation.pptx  발표 자료 (16장, 슬라이드마다 발표자 노트 포함)
```

## 10. 문제 해결

- **로그아웃했는데 다른 서비스가 로그인 상태로 남아 있을 때**: Back-Channel 로그아웃 문제입니다. 아래를 확인하세요.
  - `docker compose up` 전에 `npm run certs` 를 실행했는지 확인합니다. 순서가 바뀌었으면 `docker compose restart keycloak` 을 실행합니다.
  - Keycloak 컨테이너가 `host.docker.internal` 로 호스트 PC 의 9000/9001 포트에 접근할 수 있어야 합니다. Windows/Mac Docker Desktop 은 기본으로 지원하고, Linux 는 `docker-compose.yml` 의 `extra_hosts` 가 처리합니다. 방화벽도 확인하세요.
  - 인증서를 다시 만들었다면(`npm run certs -- --force`) Keycloak 도 재시작하고 Root CA 도 다시 등록해야 합니다.
- **"연결이 비공개로 설정되어 있지 않습니다"**: Root CA 를 등록하지 않은 경우입니다 (2절 참고).
- **`Keycloak 연결 대기 중`**: Keycloak 기동이 끝날 때까지 기다린 뒤 새로고침하세요 (`docker logs -f keycloak`).
- **포트 충돌**: 각 서비스 폴더의 `.env.example` 을 `.env` 로 복사해 포트를 바꿀 수 있습니다. 바꾼 포트는 Keycloak 클라이언트의 Redirect URI 에도 반영해야 합니다.
  - 공격자 사이트 포트는 `ATTACKER_PORT` 로 바꿉니다. 6665~6669 같은 포트는 Chrome 이 차단하므로 쓰지 마세요.
