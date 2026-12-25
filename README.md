# CertMan

![버전 v0.0.1](https://img.shields.io/badge/version-v0.0.1-444444) [![통문 설치판 v0.0.1](https://img.shields.io/badge/tongctl-v0.0.1-222222)](https://github.com/tongmun/tongctl/releases/tag/v0.0.1)

cert-manager가 갱신한 인증서를 지정한 Apache 원본에 반영하는 용골 기반 쿠버토문이다. 발급이나 DNS 변경은 cert-manager가 담당한다. CertMan은 원본이 실제로 제공하는 인증서를 확인한다.

현재 격리 시험을 통과했다. 운영 클러스터 등록과 인증서 인계는 별도 승인 단계다. 이 저장소의 시험은 실발급, DNS, AWS, 외부 SSH, 운영 Secret에 접근하지 않는다.

## 동작

- 최초 인계 시 양쪽 설정에 `observe_only: true`를 적는다. 공개 지문 하나만 비교하므로 서버 키를 가져오거나 재발급하지 않는다. 수신기도 이 모드에서는 파일 교체와 키 입력을 거절한다. 만료 30일 전부터 인계가 필요하다는 상태를 발행한다. 설정을 생략하면 기동하지 않는다.
- 통문과 RoleMan이 인가한 요청에만 `/certman/` 화면, `/api/certman/commands` 및 `/api/certman/commands/status`를 제공한다. 8080은 통문 전용 내부 포트다. 명령은 상태 조회만 제공한다. 8분 이상 확인하지 못하면 지연으로 표시한다.
- 양쪽에서 `observe_only: false`를 명시하고 갱신 담당과 교체 권한을 넘긴 뒤에만 아래의 인증서 자동 반영이 가능하다.
- `certman serve`가 기동 직후와 10초마다 읽기 전용 Secret 볼륨의 동일 세대에서 tls.crt와 tls.key를 읽는다. 인증서 또는 키 변화와 5분 주기 재확인 때만 원본을 조회한다. 일시적 읽기 실패는 두 번까지 기다린다.
- [판정 규칙](yongol/cli/services/policy/Rotation.md)이 유지, 배포, 이전 정상본 복구, 일시적 실패 재시도와 사용자 결정 요청을 가른다. 호스트명, 신뢰 체인, 서버 용도, 유효 기간, 개인 키 일치를 양쪽에서 검증한다.
- 호스트 키가 고정된 SSH 연결에서 먼저 조회만 한다. 원본 TLS와 디스크가 목표 지문과 일치하면 키도 보내지 않는다. 원본과 다른 경우 중 만료 시각이 앞선 후보는 보류한다. 전송 중 응답을 잃으면 1분 뒤 실제 상태부터 다시 확인한다.
- `certman receive`는 바스티온의 강제 명령이다. 루트 소유 설정으로 고정한 도메인과 해당 서버의 사설 인터페이스 443만 사용한다. 임의의 실행 명령이나 경로를 전달하지 않는다. 같은 대상은 디렉터리 잠금으로 직렬화한다.
- 기준 경로는 `/etc/gateman/origin`이다. 최초 설치는 운영자가 준비한다. `current`는 `releases/<인증서 DER의 SHA-256 소문자>`를 가리키는 상대 링크다. 폴더 안에 전체 체인 `server.crt`와 개인 키 `server.key`를 둔다. 디스크와 원본이 일치한 정상본을 `previous`로 남기고, 새 쌍의 링크를 원자적으로 전환한다.
- `httpd -t -f /etc/httpd/conf/jw-origin.conf` 통과 후 `systemctl reload jw-origin.service`를 실행한다. 해당 서비스의 reload가 graceful 동작이어야 한다. 올바른 SNI로 새 TLS 연결을 열어 7초간 확인한다. 실패하면 유효한 직전 정상본으로 복원하고 다시 확인한다. 실패 지문은 릴리즈 디렉터리에 표시해 같은 후보로 반복 reload하지 않는다. 자동 정리나 강제 재시도는 없다.
- MsgMan과 전용 mTLS 세션을 유지하고 변경된 상태를 `certman.status`로 발행한다. 대상 도메인, 목표·실제 지문과 만료 시각, 처리 단계, 재시도 및 결정 필요 여부만 전송한다. 남은 수명이 7일 미만이거나 검증 실패, 복원, 확정 실패, 이전 만료일로 후퇴하는 경우 결정 요청을 표시한다. 접수 전 보고는 같은 ID로 재전송한다. 대기열은 메모리 128건이므로 초과 시 가장 오래된 건부터 유실되며 프로세스 재시작 후에는 현재 상태를 새로 보고한다.

## 실행 계약

두 명령은 각각 `CERTMAN_CONFIG`가 가리키는 로컬 JSON을 읽는다. 아래 값은 형식 설명용이다.

파드의 `/run/certman/config.json`

```json
{
  "domain": "service.example.test",
  "observe_only": true,
  "mount": "/run/origin-tls",
  "ssh": "bastion.example.test:22",
  "host_key": "SHA256:<등록한 호스트 공개키 지문>",
  "key_file": "/run/origin-ssh/id_ed25519"
}
```

바스티온의 수신기 설정

```json
{"domain":"service.example.test","local_tls":"10.0.0.15:443","observe_only":true}
```

수신기는 일반 셸과 분리한 SSH 계정 certman의 고정 강제 명령으로만 실행한다. 포트 전달, PTY, 사용자 환경 주입을 허용하지 않는다. 수신기와 설정, releases 상위 폴더, httpd 설정은 운영자가 통제하고 해당 고정 명령만 교체와 reload 권한을 갖는다. 수신기는 표준 입력 하나를 읽고 JSON 영수증 하나만 표준 출력으로 보낸다. 별도 공개 포트를 열지 않는다.

## TRMan 설치 선행 조건

현재 정식 설치의 차단점은 [설치 계약](k8s/README.md)에 기록했다. 수동 배포로 대신하지 않는다.

## 검증

형제 저장소 `../tongmun/go`에 UI 패키지가 있는 통문 SDK가 필요하다. 용골로 명세를 검사하고 빈 작업 경로에 생성한 뒤 생성본의 backend에서 실행한다. 생성본은 저장소 밖에 둔다.

```sh
ulimit -v 8000000
work=$(mktemp -d)
timeout 45 yongl check yongol
timeout 45 yongl gen yongol "$work/artifacts"
cd "$work/artifacts/backend"
timeout 100 go test -race -v ./...
timeout 60 go vet ./...
CGO_ENABLED=0 timeout 90 go build -trimpath -o certman ./cmd/certman
```

Linux 및 Go 1.27.5에서 검증했다. Apache 통합 시험은 Debian의 apache2가 있을 때만 실행하며 루프백 임시 포트에 별도 인스턴스를 띄운다. SSH는 격리된 Go 서버를 사용한다. 운영 sshd의 강제 명령 설정, systemd, SELinux와 실제 클러스터의 cert-manager 갱신은 별도 인수 시험 대상이다.
