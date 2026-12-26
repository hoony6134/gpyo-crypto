# gpyo-crypto

[전자투표시스템](https://github.com/hoony6134) 전자투표의 암호 코어입니다. 웹(표 만들기), 투표함(표 받기), 개표 도구가 같은 코드를 씁니다.

- 표: 지수 ElGamal + "각 칸은 0 또는 1", "합은 1" 영지식 증명
- 순위 선택: (1순위, 2순위) 조합 하나를 고르는 표. 조합별 표 수만 복호화해 탈락·이양을 계산 (표를 한 장씩 열지 않음)
- 개표: 암호문을 합쳐 **합계만** 복호화. 개표 위원 전원의 부분 복호화와 증명 (n-of-n)
- 문턱 방식(t-of-n): 위원 n명 가운데 아무 t명이 모이면 개표. 분배자 없는 키 생성 의식(Pedersen/Feldman), 선거 개인키는 어디에도 만들어지지 않음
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

### 공고할 값과 내 표 확인

게시판 검증은 기록이 서로 맞는지만 봅니다. 선택지 이름의 순서, 개표 규칙, 발급 키는 증명에 묶여 있지 않고 체인은 누구든 다시 계산할 수 있으므로, 아래 값을 **서비스와 다른 경로로 공고**하고 화면과 검증기에서 견줘야 합니다(PROTOCOL.md 5.1절).

```ts
import { electionFingerprint, electionPublicKey, issuerKeyFingerprint, boardHead, receiptStatus } from "gpyo-crypto";

electionFingerprint(election);   // 선거 지문: 설정 전체(문항·선택지의 이름과 순서, 규칙, 발급 키, 위원 키)의 해시. 항목 순서와 무관
electionPublicKey(election);     // 선거 공개키
issuerKeyFingerprint(election);  // 발급 키 지문
boardHead(board);                // 마감 머리 { entries, head }: 공고하는 쪽이 만든다

receiptStatus(board.entries, receipt); // { status: "counted" | "superseded" | "missing", index, revision, by }
```

`receiptStatus` 가 `superseded` 인데 유권자가 다시 투표한 적이 없다면 누군가 그 투표권으로 표를 덮어쓴 것입니다. 서버가 준 설정에서 계산한 지문을 서버가 준 지문과 견주는 것은 아무것도 견주지 않는 것과 같습니다.

### 제출 전 감사

```ts
import { castVote, auditRecord, receiptOf } from "gpyo-crypto";

const v = castVote(election, token, choices);
// 1. 검증 코드 v.receipt 를 먼저 화면에 보여 준다. 2. 그 뒤에 유권자가 "열어 보기" 또는 "제출"을 고른다.
const record = auditRecord(election, v.ballot, choices, v.opening); // 열어 보기: 이 기록(gpyo-audit/v1)을 내려 준다. 토큰은 들어가지 않는다
// 3. 열어 본 표는 버리고 castVote 로 새 표를 만든다.
```

유권자는 내려받은 기록을 **독립 도구**로 확인합니다(`python3 verify.py --audit gpyo-audit.json`, gpyo-verify). `auditBallot` / `checkAuditRecord` 는 표를 만든 것과 같은 코드라서, 그 결과를 화면에 "확인됨"으로 보여 주는 것은 감사가 아닙니다. 검증 코드를 보여 주기 전에 열어 보기 여부를 묻거나, 열어 보기를 고른 뒤에 표를 만드는 구현은 아무것도 보장하지 않습니다(PROTOCOL.md 7절).

### 순위 선택 문항

문항 설정에 `type: "ranked"` 를 적습니다. 후보 k명에 2순위까지면 표의 칸은 k²개입니다(조합의 순서는 PROTOCOL.md 3.1절).

```ts
import { castVote, auditBallot, contestShape, rankedOutcome, verifyBoard } from "gpyo-crypto";

// election.contests = [{ options: ["찬성", "반대"] }, { options: ["가", "나", "다"], type: "ranked" }]
const v = castVote(election, token, [0, [2, 0]]);      // 문항 1: 선택지 0. 문항 2: 1순위 다, 2순위 가 ([2] 면 1순위만)
auditBallot(election, v.ballot, [0, [2, 0]], v.opening); // 제출 전 감사 (같은 코드의 자기 확인: 아래 "제출 전 감사" 참고)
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

### 문턱 방식 (t-of-n)

전원 방식에서는 위원 한 명이 키를 잃으면 개표할 수 없습니다. 문턱 방식은 n−t명까지 잃어도 됩니다. 대신 위원 t명이 공모하면 개별 표를 열 수 있습니다(PROTOCOL.md 10절을 먼저 읽어 주세요).

선거 설정에 `trustees` 대신 `keygen`(끝난 키 생성 의식의 기록)을 넣으면 문턱 방식입니다. `castVote`, `checkBallot`, `verifyBoard` 등은 그대로 쓰고, 선거 설정을 보고 알아서 동작합니다.

**개표 위원의 기기** — 위원은 선거마다 32바이트 비밀 하나만 간직합니다(`dkgNewSecret()`). 의식은 세 번의 게시(통신 키 → 분배 → 확인)이고, 앱을 열 때마다 아래를 부르면 됩니다. 같은 입력이면 바이트까지 같은 결과가 나옵니다.

```ts
import { dkgStep, partialDecrypt } from "gpyo-crypto";

const step = dkgStep(electionId, keygen, myIndex, secret); // keygen: 서버에서 받은 지금까지의 기록
// { action: "key" | "deal" | "confirm", record }  → 서버에 올린다
// { action: "complaints", records }                → 받은 몫이 틀렸다. 올리면 의식은 무효가 되고 누구 잘못인지 가려진다
// { action: "wait", stage, waiting }               → 다른 위원을 기다린다
// { action: "done" }                               → 끝났고, 기록에 내 키가 그대로 있으며 내 몫이 맞다
// { action: "aborted", verdicts }                  → 불만 제기로 무효. 새 의식 이름으로 다시 치른다
// 예외 "위원 N 자리의 통신 키는 이 비밀로 만든 것이 아닙니다…" → 내 자리를 남이 채웠거나, 번호·비밀을 잘못 넣었다

// 개표: 게시판 전체를 검증한 뒤 합계에 대한 내 조각을 만든다.
// 넷째 인자는 공고된 마감 상태(기록 수와 마지막 체인 해시)이고, 받은 게시판이 이와 다르면 복호화하지 않는다.
const shares = partialDecrypt(board, myIndex, secret, { entries: announcedCount, head: announcedChainHead });
```

`{ entries, head }` 는 **두 방식 모두에서 반드시** 넘겨야 하고, 없으면 `partialDecrypt` 는 예외를 냅니다. 서버가 표를 일부만(예: 한 장만) 담은 게시판을 주고 그 "합계"를 복호화하게 하는 것을 막는 확인입니다. 문턱 방식에서는 위원 t명만 속아도 복호화가 나오고, 전원 방식에서도 위원 전원이 같은 서버에서 게시판을 받으므로 한꺼번에 속을 수 있습니다(PROTOCOL.md 10.2절). 값은 서버가 준 게시판에서 꺼내지 말고 선거관리 기구의 마감 공고처럼 다른 경로로 받은 것을 써야 합니다(`boardHead(받은 게시판)` 을 그대로 넘기면 아무것도 견주지 않는 것과 같습니다). `boardHead(board)` 는 공고하는 쪽이 이 값을 만들 때 씁니다. 시험이나 모의 실험처럼 확인 없이 복호화해야 하는 곳은 넷째 인자에 `{ unsafeSkipHeadCheck: true }` 를 명시합니다. 위원 프로그램에서는 쓰지 않습니다.

전원 방식에서는 게시판에 적힌 내 자리의 공개키가 내 비밀키와 맞는지도 함께 확인합니다(문턱 방식은 통신 키로 같은 확인을 합니다).

기록은 저장소를 거치며 JSON 객체의 항목 순서가 바뀌어도 됩니다(PostgreSQL의 jsonb 등). 같은 기록인지는 서명·해시에 들어가는 문자열로 견줍니다. 배열의 순서는 바뀌면 안 됩니다.

**투표함** — 기록을 받기 전에 확인하고, 자리는 한 번만 씁니다.

```ts
import { dkgNew, dkgAccept, dkgStatus, genesisOf, aggregateTrusted, checkPartial, tallyFromAggregate, decryptionsRequired } from "gpyo-crypto";

let keygen = dkgNew(3, 5, "1");                              // 5명 가운데 3명, 의식 이름 "1"
keygen = dkgAccept(electionId, keygen, { kind: "key", trustee: 2, record }); // 틀리면 예외. "deal", "confirm", "complaint" 도 같다
dkgStatus(electionId, keygen);                               // { stage: "keys" | "deals" | "confirms" | "complete" | "aborted", waiting, verdicts }

const election = { id, contests, issuerKey, allowRevote, keygen }; // 의식이 끝난 뒤
const head = genesisOf(election);                            // 체인의 시작값 (genesis(id) 가 아니다)

const { agg, counted } = aggregateTrusted(election, entries);
checkPartial(election, agg, trustee, shares);                // 조각을 받을 때마다. 틀리면 예외
// 서로 다른 위원 decryptionsRequired(election) 명의 조각이 모이면 (trustees 는 오름차순, decryptions[문항][칸] 은 그 순서)
const counts = tallyFromAggregate(election, agg, decryptions, counted, trustees);
const tally = { trustees, decryptions, counts };
```

**누구나** — `electionPublicKey(election)` 과 `trusteeVerificationKeys(election)` 은 의식의 기록을 처음부터 검증하고 공개된 커밋에서 키를 계산합니다. 선거 공개키를 공고하고 위원들이 서로 견주어야 합니다(서버가 위원 자리를 차지하지 않았는지는 기록만으로 알 수 없습니다).

`npx tsx test/bench-threshold.ts <t> <n> 1300 5` 로 잰 값입니다(Node 22, 코어 하나, 중앙값. 개표는 1,300표가 든 후보 5명 순위 선택 문항, 25칸). 휴대전화에서는 몇 배 느립니다.

| | 3명 가운데 2명 | 5명 가운데 3명 | 9명 가운데 5명 |
|---|---|---|---|
| 위원: 통신 키 / 분배 / 확인 만들기 | 1 / 18 / 33 ms | 1 / 23 / 46 ms | 1 / 38 / 108 ms |
| 위원이 올리는 기록: 통신 키 / 분배 / 확인 | 222 / 729 / 151 B | 222 / 1,058 / 151 B | 222 / 1,716 / 151 B |
| 끝난 의식의 기록 전체 (`keygen`) | 3.4 KB | 7.2 KB | 18.9 KB |
| 투표함: 기록 하나 확인 (통신 키 / 분배 / 확인) | 4 / 17 / 16 ms | 6 / 17 / 26 ms | 9 / 30 / 54 ms |
| 누구나: 의식 전체 검증과 키 계산 | 20 ms | 35 ms | 59 ms |
| 위원: 복호화 몫 다시 계산 | 56 ms | 70 ms | 169 ms |
| 위원: 25칸 부분 복호화 (조각 5.6 KB) | 74 ms | 63 ms | 65 ms |
| 투표함: 위원 한 명의 조각 확인 | 70 ms | 76 ms | 76 ms |
| 투표함: t명의 조각 확인 + 합치기 + 득표 찾기 | 281 ms | 373 ms | 543 ms |
| 그 가운데 Lagrange 계수로 합치기 | 28 ms | 42 ms | 62 ms |

위원의 부분 복호화 시간은 표 수와 무관하고 칸 수에 비례합니다. 표 수에 비례하는 일(1,300표를 합치기 약 9초, 표의 증명 검증은 위 표 참고)은 방식과 무관합니다.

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
| 두 검증기의 판정이 갈리던 기록 54건(자료형·16진 표기·남는 조각 등)에 같은 판정을 내는지, 남은 차이가 문서화된 정수 표기뿐인지 | `npm test` (`test/strict.test.ts`, `test/vectors/strict.json`) |
| 제출 전 감사: 감사 기록 30건의 판정(파이썬 검증기와 같은 파일), 화면과 다른 선택을 암호화한 표가 걸리는지 | `npm test` (`test/audit.test.ts`, `test/vectors/audit.json`) |
| 선거 지문: 표준형과 해시의 사례(파이썬 검증기와 같은 파일), 설정을 바꾸면 달라지는지, 검증 코드의 상태 | `npm test` (`test/fingerprint.test.ts`, `test/vectors/fingerprints.json`) |
| 문턱 방식: 위수 11인 군에서 모든 다항식·모든 부분집합 전수 검사(t명 이상이면 복호화, t−1명의 몫은 비밀과 무관, 커밋 검사는 맞는 몫만 통과) | `npm test` (`test/exhaustive.test.ts`) |
| 문턱 방식: 키 생성 의식, 틀린 몫·거짓 불만의 판정, 명단 바꿔치기, 문턱 복호화, 문맥 묶기, 게시판 변조 | `npm test` (`test/threshold.test.ts`) |
| 문턱 방식: 위원 쪽 계산을 파이썬으로 따로 구현해 바이트까지 대조 | `test/vectors/dkg.json` (`npm run export-threshold -- board-threshold.json dkg.json` 으로 다시 만듦. gpyo-verify가 옆에 있으면 `npm test` 가 새 의식으로도 돌려 봄) |
| 문턱 방식이 생기기 전의 기록(전원 방식)이 그대로 검증되는지 | `npm test` (`test/vectors/board-choice.json`, `board-ranked.json`) |
| 독립 구현(파이썬)으로 같은 기록 재검증 | `npm run export-board -- board.json` 후 gpyo-verify (gpyo-verify가 옆에 있으면 `npm test` 가 직접 돌려 봄) |
| 탈락·이양 계산을 독립 구현과 같은 사례 400건으로 대조 | `test/vectors/rounds.json` (`npx tsx test/export-rounds.ts` 로 다시 만듦) |

### 이 검사들이 증명하지 않는 것

- 기계가 확인한 형식 증명이 아닙니다. 전수 검사는 작은 군에서의 확인입니다.
- 증명이 표의 내용을 흘리지 않는다는 성질(영지식)은 시험으로 확인되지 않습니다. 표준 구성을 그대로 썼다는 것이 근거입니다.
- 탈락·이양의 동률 규칙과 과반의 분모는 회칙에 근거가 없는 기본값입니다. 계산이 규칙대로 되는지는 시험하지만, 규칙이 옳은지는 선거관리 기구가 정할 일입니다.
- 문턱 방식의 키 생성 규약은 표준 구성(Pedersen의 분산 키 생성)을 따르지만, 이 규약 자체의 안전성 증명은 없고 외부 검토도 받지 않았습니다. 무엇에 기대고 무엇을 막지 못하는지는 PROTOCOL.md 10·11절에 있습니다.
- BigInt 연산은 상수 시간이 아닙니다. 개표 위원의 키 연산은 위원 자신의 기기에서만 이뤄집니다.

## 개발

```bash
npm install
npm test
npm run build
```

## 라이선스

AGPL-3.0-only
