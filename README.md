# gpyo-crypto

[지표](https://github.com/hoony6134) 전자투표의 암호 코어입니다. 웹(표 만들기), 투표함(표 받기), 개표 도구가 같은 코드를 씁니다.

- 표: 지수 ElGamal + "각 칸은 0 또는 1", "합은 1" 영지식 증명
- 개표: 암호문을 합쳐 **합계만** 복호화. 개표 위원 전원의 부분 복호화와 증명 (n-of-n)
- 투표권: RSA 은닉 서명 (RFC 9474)
- 게시판: 기록 형식 `gpyo-board/v1`, 해시 체인, 전체 검증

규약은 [PROTOCOL.md](PROTOCOL.md)에 있습니다.

## 쓰기

```ts
import { castVote, checkBallot, electionKey, verifyBoard } from "gpyo-crypto";

const { ballot, receipt, opening } = castVote(election, token, [1, 0]); // 브라우저
checkBallot(election, electionKey(election).h, token, ballot);           // 투표함 (틀리면 예외)
const counts = verifyBoard(board);                                        // 누구나
```

## 구현이 맞는지 확인하는 방법

외부 감사를 받지 않았습니다. 대신 누구나 다시 돌려 볼 수 있는 검사를 둡니다.

| 검사 | 명령 |
|---|---|
| 위수 11인 군에서 건전성·완전성 전수 검사 | `npm test` (`test/exhaustive.test.ts`) |
| ristretto255에서 변조·부정 표 시험 | `npm test` (`test/ristretto.test.ts`) |
| 은닉 서명을 Node 내장 RSA-PSS와 양방향 교차 검증 | `npm test` (`test/token.test.ts`) |
| 모의 선거 전체와 게시판 변조 시험 | `npm test` (`test/board.test.ts`) |
| 독립 구현(파이썬)으로 같은 기록 재검증 | `npm run export-board -- board.json` 후 gpyo-verify |

### 이 검사들이 증명하지 않는 것

- 기계가 확인한 형식 증명이 아닙니다. 전수 검사는 작은 군에서의 확인입니다.
- 증명이 표의 내용을 흘리지 않는다는 성질(영지식)은 시험으로 확인되지 않습니다. 표준 구성을 그대로 썼다는 것이 근거입니다.
- BigInt 연산은 상수 시간이 아닙니다. 개표 위원의 키 연산은 위원 자신의 기기에서만 이뤄집니다.

## 개발

```bash
npm install
npm test
npm run build
```

## 라이선스

AGPL-3.0-only
