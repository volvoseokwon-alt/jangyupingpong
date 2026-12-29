# 장유 수요리그

Cloudflare Workers 정적 파일과 D1 공동 저장소를 사용하는 버전입니다. 배포 브랜치는 cloudflare-league입니다.

## 배포

- Node 22 이상에서 npm ci를 실행합니다.
- 처음에 Wrangler로 Cloudflare 계정에 로그인한 뒤 npx wrangler deploy를 실행합니다. DB 바인딩 이름은 DB이고 데이터베이스 이름은 jangyu-wed-league-records입니다. 첫 배포 후 생성된 database_id를 유지합니다.
- 대시보드에서 GitHub로 연결하는 경우 프로젝트 이름을 jangyu-wed-league로, 배포 브랜치를 cloudflare-league로 지정합니다. 빌드 명령은 비워두고 배포 명령은 npx wrangler deploy를 사용합니다.
- 운영 DB를 연결한 테스트용 배포 주소는 공개하지 않습니다.

## 첫 이전

기존 사이트에서 저장 완료를 확인하고 모든 기기의 입력을 멈춥니다. 현재 기록을 JSON으로도 백업하세요. 운영자가 확인한 새 주소에서 기존 공용 비밀번호를 입력하고 이전을 승인합니다. 최초 한 번만 기존 Netlify 로그인으로 원본을 읽습니다. 빈 리그로 덮어쓰지 않습니다. 지난 리그가 25개를 초과하는 경우 안내에 따라 다시 로그인하면 이어서 복사합니다. 완료 후 현재 기록과 지난 리그를 대조하세요. 과거 사이트와 새 사이트는 동기화되지 않으므로 새 사이트에서만 수정하세요. 원본 계정과 기록은 자동 삭제되지 않습니다.

## 로컬 검증

npx wrangler deploy --dry-run --outdir dist 실행 후 node test.mjs로 임시 D1과 가상 원본 데이터를 사용해 이전과 인증, 공동 저장 충돌 방지를 확인합니다.
