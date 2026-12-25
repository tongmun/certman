# 명령 목록

## tangdown:주제

- 이 문서는 `web` 의 `CommandSet` 이다

## tangdown:참조

- `인증서` 는 `consumer/pkg/certman` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `CommandSet` 를 한다면
  1. {email: 맥락["query"]["x-tongmun-email"], trace: 맥락["query"]["x-tongmun-trace-id"]} 로 `인증서`.`CommandSet` 해서 {service: 맥락["result"]["service"], commands: 맥락["result"]["commands"]} 에 쓴다
  2. {service: 맥락["result"]["service"], commands: 맥락["result"]["commands"]} 로 `response`.`JSON` 한다
