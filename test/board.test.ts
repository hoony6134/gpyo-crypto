import { test } from "node:test";
import assert from "node:assert/strict";
import { simulate } from "./simulate.ts";
import { aggregateBoard, aggregateTrusted, auditBallot, castVote, checkBallot, checkTrusteeShares, electionKey, newToken, tallyFromAggregate, verifyBoard, type BoardJson } from "../src/board.ts";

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
