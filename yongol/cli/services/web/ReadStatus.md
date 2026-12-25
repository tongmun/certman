# 인증서 확인 결과

## tangdown:주제

- 이 문서는 `web` 의 `ReadStatus` 이다

## tangdown:참조

- `인증서` 는 `consumer/pkg/certman` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `ReadStatus` 를 한다면
  1. {email: 맥락["query"]["x-tongmun-email"], trace: 맥락["query"]["x-tongmun-trace-id"]} 로 `인증서`.`ReadStatus` 해서 {domain: 맥락["result"]["domain"], stage: 맥락["result"]["stage"], fingerprint: 맥락["result"]["fingerprint"], expires: 맥락["result"]["expires"], checked: 맥락["result"]["checked"], decision: 맥락["result"]["decision"], observe-only: 맥락["result"]["observe-only"]} 에 쓴다
  2. {domain: 맥락["result"]["domain"], stage: 맥락["result"]["stage"], fingerprint: 맥락["result"]["fingerprint"], expires: 맥락["result"]["expires"], checked: 맥락["result"]["checked"], decision: 맥락["result"]["decision"], observe_only: 맥락["result"]["observe-only"]} 로 `response`.`JSON` 한다
