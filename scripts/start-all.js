/**
 * 서비스 A(9000) · 서비스 B(9001) · 보호된 리소스 서버(9002) · 공격자 사이트(3000) 를 한 번에 실행
 *   $ npm start
 * (Keycloak 은 별도로 `docker compose up -d` 로 실행)
 * certs/ 에 인증서가 없으면 먼저 만들고 HTTPS 로 실행한다. (HTTPS=false 면 HTTP)
 */
const { spawn } = require('node:child_process');
const path = require('node:path');

const root = path.join(__dirname, '..');
const SERVERS = [
  ['resource', 'resource-server/server.js'],
  ['A', 'service-a/server.js'],
  ['B', 'service-b/server.js'],
  ['attacker', 'attacker/server.js'],
];
let procs = [];

async function main() {
  if (process.env.HTTPS !== 'false') await require('./gen-certs').generate({ quiet: true });
  procs = SERVERS.map(([name, file]) => {
    const p = spawn(process.execPath, [path.join(root, file)], { stdio: 'inherit', cwd: root });
    p.on('exit', (code) => console.log(`[${name}] 종료 (code=${code})`));
    return p;
  });
}

const stop = () => {
  procs.forEach((p) => p.kill());
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
