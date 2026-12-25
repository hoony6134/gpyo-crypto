# gpyo-crypto

[지표](https://github.com/hoony6134) 전자투표의 암호 코어입니다. 웹(표 만들기), 투표함(표 받기), 개표 도구가 같은 코드를 씁니다.

- 표: 지수 ElGamal + "각 칸은 0 또는 1", "합은 1" 영지식 증명
- 순위 선택: (1순위, 2순위) 조합 하나를 고르는 표. 조합별 표 수만 복호화해 탈락·이양을 계산 (표를 한 장씩 열지 않음)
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

### 순위 선택 문항

문항 설정에 `type: "ranked"` 를 적습니다. 후보 k명에 2순위까지면 표의 칸은 k²개입니다(조합의 순서는 PROTOCOL.md 3.1절).

```ts
import { castVote, auditBallot, contestShape, rankedOutcome, verifyBoard } from "gpyo-crypto";

// election.contests = [{ options: ["찬성", "반대"] }, { options: ["가", "나", "다"], type: "ranked" }]
const v = castVote(election, token, [0, [2, 0]]);      // 문항 1: 선택지 0. 문항 2: 1순위 다, 2순위 가 ([2] 면 1순위만)
auditBallot(election, v.ballot, [0, [2, 0]], v.opening); // 제출 전 감사
contestShape(election.contests[1]).tuples;               // 칸 번호 → 순위 조합: [[0],[1],[2],[0,1],[0,2],…]

const counts = verifyBoard(board);                       // counts[1] = 조합별 표 수 (9칸)
const result = rankedOutcome(election.contests[1], counts[1]);
// { status: "elected" | "no-majority" | "tie", winner, tied, blank, valid,
//   rounds: [{ tallies, exhausted, denominator, eliminated, tie? }] }
```

| 설정 | 뜻 | 기본 |
|---|---|---|
| `depth` | 적을 수 있는 순위 수 | 2 |
| `allowBlank` | 아무 순위도 적지 않은 표(기권) 허용 | false |
| `denominator` | 과반의 분모: `continuing`(그 단계까지 남은 표) / `valid`(1순위를 적은 표) / `counted`(전체) | `continuing` |
| `tieBreak` | 최저 득표 동률: `lookback`(앞 단계 득표로 비교) / `stop`(선거관리 기구 결정을 기다림) | `lookback` |

동률을 규칙으로 풀지 못하면 `status: "tie"` 와 `tied` 가 나옵니다. 선거관리 기구의 결정(추첨 등)을 `rankedOutcome(contest, counts, { order: [탈락시킬 순서] })` 로 넣어 다시 계산합니다. 분모와 동률 규칙은 회칙이 정하지 않은 부분이라 선거관리 기구의 확정이 필요합니다(PROTOCOL.md 8절).

칸 수는 문항마다 256개까지입니다(2순위까지면 후보 16명). 표 크기와 시간은 칸 수에 비례합니다.

| 후보 (2순위까지) | 칸 | 표 크기 | 표 만들기 | 표 검증 | 1,300표 전체 검증 |
|---|---|---|---|---|---|
| 3명 | 9 | 3.8 KB | 52 ms | 66 ms | 1분 38초 |
| 5명 | 25 | 10.4 KB | 114 ms | 154 ms | 3분 25초 |
| 8명 | 64 | 26.4 KB | 225 ms | 306 ms | 7분 22초 |

`npx tsx test/bench-ranked.ts <후보 수> 1300` 으로 잰 값입니다(Node 22, 코어 하나, 위원 3명, 표마다 시간은 중앙값). 브라우저와 기기에 따라 달라집니다. 전체 검증은 표마다 따로 할 수 있어 코어 수만큼 나눠 돌릴 수 있습니다. 합친 뒤의 일은 가볍습니다: 후보 8명일 때 위원 3명의 부분 복호화 0.6초, 복호화 증명 확인과 조합별 표 수 찾기(이산로그 표 포함) 0.8초, 탈락·이양 계산 1 ms 미만.

## 구현이 맞는지 확인하는 방법

외부 감사를 받지 않았습니다. 대신 누구나 다시 돌려 볼 수 있는 검사를 둡니다.

| 검사 | 명령 |
|---|---|
| 위수 11인 군에서 건전성·완전성 전수 검사 | `npm test` (`test/exhaustive.test.ts`) |
| ristretto255에서 변조·부정 표 시험 | `npm test` (`test/ristretto.test.ts`) |
| 은닉 서명을 Node 내장 RSA-PSS와 양방향 교차 검증 | `npm test` (`test/token.test.ts`) |
| 모의 선거 전체와 게시판 변조 시험 | `npm test` (`test/board.test.ts`) |
| 순위 선택: 부정 표·문맥 옮기기·결과 조작, 탈락·이양을 표 한 장씩 센 결과와 대조 | `npm test` (`test/ranked.test.ts`) |
| 순위 선택이 생기기 전의 기록이 그대로 검증되는지 | `npm test` (`test/vectors/board-choice.json`) |
| 독립 구현(파이썬)으로 같은 기록 재검증 | `npm run export-board -- board.json` 후 gpyo-verify (gpyo-verify가 옆에 있으면 `npm test` 가 직접 돌려 봄) |
| 탈락·이양 계산을 독립 구현과 같은 사례 400건으로 대조 | `test/vectors/rounds.json` (`npx tsx test/export-rounds.ts` 로 다시 만듦) |

### 이 검사들이 증명하지 않는 것

- 기계가 확인한 형식 증명이 아닙니다. 전수 검사는 작은 군에서의 확인입니다.
- 증명이 표의 내용을 흘리지 않는다는 성질(영지식)은 시험으로 확인되지 않습니다. 표준 구성을 그대로 썼다는 것이 근거입니다.
- 탈락·이양의 동률 규칙과 과반의 분모는 회칙에 근거가 없는 기본값입니다. 계산이 규칙대로 되는지는 시험하지만, 규칙이 옳은지는 선거관리 기구가 정할 일입니다.
- BigInt 연산은 상수 시간이 아닙니다. 개표 위원의 키 연산은 위원 자신의 기기에서만 이뤄집니다.

## 개발

```bash
npm install
npm test
npm run build
```

## 라이선스

AGPL-3.0-only
