# 지정된 TLS Secret을 대조하고 바스티온 배포와 보고를 반복한다.

## tangdown:주제

- 이 문서는 `app` 의 `Serve` 이다

## tangdown:참조

- `인증서` 는 `consumer/pkg/certman` 에서 참조한다
- `서버` 는 `yongol/serve` 에서 참조한다

## tangdown:업무

- `Serve` 를 한다면
  1. `인증서`.`Open` 한다
  2. `서버`.`Run` 한다
  3. `인증서`.`Close` 한다
