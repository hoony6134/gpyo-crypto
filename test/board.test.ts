import { test } from "node:test";
import assert from "node:assert/strict";
import { simulate } from "./simulate.ts";
import { aggregateBoard, aggregateTrusted, auditBallot, castVote, checkBallot, checkToken, checkTrusteeShares, electionKey, issuerKey, newToken, tallyFromAggregate, verifyBoard, type BoardJson } from "../src/board.ts";

test("선거 전체: 발급 → 투표 → 게시판 → 개표 → 검증", async () => {
  const { doc, truth } = await simulate({ voters: 20, contests: [3, 2], revote: true });
  assert.deepEqual(verifyBoard(doc), truth);
  assert.deepEqual(doc.tally!.counts, truth);
});

test("게시판 변조는 모두 거부", async () => {
  const { doc } = await simulate({ voters: 8, contests: [3], revote: false });
  const cases: [string, (d: BoardJson) => void][] = [
    ["표 삭제", (d) => { d.entries.pop(); }],
    ["표 순서 바꿈", (d) => { [d.entries[0], d.entries[1]] = [d.entries[1], d.entries[0]]; }],
    ["표 재사용", (d) => { d.entries.push({ ...d.entries[0] }); }],
    ["남의 표를 내 투표권으로", (d) => { d.entries[1] = { ...d.entries[1], ballot: d.entries[0].ballot, receipt: d.entries[0].receipt }; }],
    ["서명 없는 투표권", (d) => { d.entries[2] = { ...d.entries[2], token: newToken() }; }],
    ["결과 조작", (d) => { d.tally!.counts[0][0]++; d.tally!.counts[0][1]--; }],
    ["검증 코드 조작", (d) => { d.entries[3] = { ...d.entries[3], receipt: "00".repeat(32) }; }],
    ["위원 키 바꿈", (d) => { d.election.trustees![0] = d.election.trustees![1]; }],
    ["표에 공백 추가(비표준 형태)", (d) => { d.entries[0] = { ...d.entries[0], ballot: d.entries[0].ballot.replace(",", ", ") }; }],
  ];
  for (const [name, f] of cases) {
    const d: BoardJson = JSON.parse(JSON.stringify(doc)); f(d);
    assert.throws(() => verifyBoard(d), Error, name);
  }
});

test("제출 전 감사: 표가 정말 내가 고른 선택을 담고 있는지 확인", async () => {
  const { doc } = await simulate({ voters: 1, contests: [4, 2], revote: false });
  const e = doc.election, token = newToken();
  const v = castVote(e, token, [2, 0]);
  assert.ok(auditBallot(e, v.ballot, [2, 0], v.opening));
  assert.equal(auditBallot(e, v.ballot, [1, 0], v.opening), false); // 다른 선택이라고 주장하면 거부
  assert.equal(auditBallot(e, v.ballot, [2, 1], v.opening), false);
  checkBallot(e, electionKey(e).h, token, v.ballot);
  assert.throws(() => checkBallot(e, electionKey(e).h, newToken(), v.ballot)); // 다른 투표권으로는 무효
});

test("투표함용 빠른 경로: 받을 때 검증한 표로 만든 합계가 전체 검증 경로와 같다", async () => {
  const { doc, truth } = await simulate({ voters: 12, contests: [3, 2], revote: true });
  const fast = aggregateTrusted(doc.election, doc.entries), full = aggregateBoard(doc);
  assert.equal(JSON.stringify(fast.agg.map((r) => r.map((c) => [c.a.toHex(), c.b.toHex()]))), JSON.stringify(full.map((r) => r.map((c) => [c.a.toHex(), c.b.toHex()]))));
  assert.deepEqual(tallyFromAggregate(doc.election, fast.agg, doc.tally!.decryptions, fast.counted), truth);
  const t0 = doc.election.contests.map((c, k) => c.options.map((_, o) => doc.tally!.decryptions[k][o][0]));
  checkTrusteeShares(doc.election, fast.agg, 0, t0);
  assert.throws(() => checkTrusteeShares(doc.election, fast.agg, 1, t0)); // 다른 위원의 조각으로는 통과하지 못함
});

test("발급 공개키: 조건이나 표기가 다른 선거 설정은 투표권 확인과 게시판 검증에서 거부", async () => {
  const { doc } = await simulate({ voters: 3, contests: [2], revote: false });
  const e = doc.election, en = doc.entries[0], n = e.issuerKey.n;
  assert.equal(e.issuerKey.e, "10001");
  assert.ok(checkToken(e, en.token, en.signature));
  assert.deepEqual(issuerKey(e), { n: BigInt("0x" + n), e: 65537n });
  const bad: [string, unknown][] = [
    ["e = 1", { n, e: "1" }], ["e = 3", { n, e: "3" }], ["e 앞에 0", { n, e: "010001" }], ["e 대문자·0x", { n, e: "0X10001" }], ["e 끝에 줄바꿈", { n, e: "10001\n" }],
    ["n 대문자", { n: n.toUpperCase(), e: "10001" }], ["n 앞에 0", { n: "0" + n, e: "10001" }], ["n 에 밑줄", { n: n.slice(0, 4) + "_" + n.slice(4), e: "10001" }],
    ["짝수 n", { n: n.slice(0, -1) + "0", e: "10001" }], ["1024비트 n", { n: n.slice(0, 255) + "1", e: "10001" }], ["8192비트를 넘는 n", { n: n.repeat(9), e: "10001" }],
    ["숫자로 적은 키", { n: 5, e: 65537 }], ["배열로 적은 n", { n: [n], e: "10001" }], ["없음", undefined],
  ];
  for (const [name, key] of bad) {
    const el = { ...e, issuerKey: key } as typeof e;
    assert.throws(() => issuerKey(el), /발급 공개키/, name);
    assert.equal(checkToken(el, en.token, en.signature), false, name);
    assert.throws(() => verifyBoard({ ...doc, election: el }), /발급 공개키/, name);
  }
});
