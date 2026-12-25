# TRMan 설치 계약

운영 반영은 통문 인증 → RoleMan 권한 승인 → TRMan 카탈로그 및 설치 승인 순서로만 진행한다. 실주문이나 클러스터 직접 설치용 매니페스트는 포함하지 않는다.

## 카탈로그와 마운트

- 토문 이름은 `certman`, 버전은 `0.1.0`이다. 이미지는 생성한 Linux 정적 실행 파일과 CA 인증서 묶음으로 만든다. 카탈로그에는 등록한 이미지의 실제 digest를 사용한다.
- 실행은 비루트 65532, 읽기 전용 루트, 권한 상승 금지, 서비스 계정 토큰 마운트 해제다. 이미지 기본 명령은 `certman serve`, 동시 실행 수는 대상별 1이다. SSH 수신기는 별도 바스티온에 둔다.
- 발행 범위는 `certman.status` 하나이며 구독은 없다. 내부 8080에서 통문이 허가한 `ReadPage`, `CommandSet`, `ReadStatus`만 제공한다. 배포 카탈로그에 [OpenAPI](../yongol/cli/api/openapi.yaml)와 생성본 authz.json의 각 SHA-256을 기록한다. TRMan의 기존 `TONGMUN_CLIENT_URL`, `TONGMUN_CLIENT_INSTANCE`, `TONGMUN_CLIENT_CA_FILE`, `TONGMUN_CLIENT_CERT_FILE`, `TONGMUN_CLIENT_KEY_FILE`를 사용한다. 송신은 DNS, MsgMan mTLS와 승인한 바스티온 SSH로 제한한다.

| 경로 | 승인할 자료 | 제약 |
|---|---|---|
| /run/certman/config.json | 대상별 ConfigMap | 읽기 전용. 도메인·SSH 주소와 호스트 공개키 지문을 독립 확인 |
| /run/origin-tls | cert-manager가 관리하는 이 대상의 TLS Secret 한 개 | 디렉터리 전체 읽기 전용. subPath 금지. ..data 세대 교체 필요 |
| /run/origin-ssh/id_ed25519 | 대상 전용 SSH 키의 Secret 한 개 | 읽기 전용. 파일 권한은 0440과 파드의 fsGroup으로 제한 |

TRMan에 추가된 고정 마운트 이름은 순서대로 `certman-config`, `certman-origin-tls`, `certman-origin-ssh`다. 최초 인계용 `certman-origin-tls`에는 개인 키 없이 `fingerprint`만 둔다. 이 값은 실제 원본 리프 인증서 DER의 SHA-256 소문자 64자리다. 조회 전용 모드에서 발급기를 연결하지 않는다. 임의 호스트 경로를 받지 않는다.

## 인수 순서

1. 운영 통문 로그인과 tongctl 사용자 승인을 확인한다. TRMan의 관리자 승인 화면 또는 정식 변경 명령을 통해서만 설치한다.
2. 바스티온에 최초 운영 인증서가 설치됐는지 확인한다. 동시 발급을 막기 위해 발급 담당과 인계 시점을 확정한다. 기존 인증서의 지문·만료일·대상 이름을 기준으로 삼는다.
3. 합성용 별도 대상에서 승인 범위와 마운트, SSH 강제 명령, 인증서 세대 교체, 원본 TLS 실검증, 동일 이벤트 무재장전, 보고 수신을 대조한다. 설치 성공과 최초 갱신 성공을 따로 기록한다.
4. 운영 승인 후 인계한다. 발급·DNS 권한은 cert-manager에만 둔다. CertMan은 마운트만 읽으며 Secret API나 Route53 권한을 요구하지 않는다. RoleMan이 승인한 대상 밖 임의의 원격 명령은 지원하지 않는다.
