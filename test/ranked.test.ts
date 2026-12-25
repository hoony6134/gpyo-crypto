// 순위 선택(ranked): 순위 조합 하나를 고르는 문항과, 조합별 표 수로 하는 탈락·이양 계산.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { simulate } from "./simulate.ts";
import { ristretto as G, toyGroup } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";
import { MAX_RANKED_CELLS, aggregateTrusted, auditBallot, castVote, chainNext, checkBallot, choiceCell, contestBase, contestShape, electionKey,
  encodeBallots, genesis, newToken, parseBallot, rankedOutcome, rankedRounds, rankedTuples, receiptOf, tallyFromAggregate, verifyBoard,
  type BoardJson, type ContestJson, type ElectionJson, type RankedRule } from "../src/board.ts";

const S = scheme(G);
const pick = (n: number) => Number(crypto.getRandomValues(new Uint32Array(1))[0] % n);
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

/** 표를 한 장씩 보며 세는 기준 구현. rankedRounds 와 다른 방식으로 써서 서로 맞는지 본다. */
function countByBallot(k: number, ballots: number[][], rule: RankedRule = {}) {
  const out = new Set<number>(), history: number[][] = [], eliminated: number[] = [];
  const valid = ballots.filter((b) => b.length).length;
  for (;;) {
    const piles = Array.from({ length: k }, () => 0);
    let live = 0;
    for (const b of ballots) for (const o of b) if (!out.has(o)) { piles[o]++; live++; break; }
    history.push(piles);
    const den = { continuing: live, valid, counted: ballots.length }[rule.denominator ?? "continuing"];
    const alive = piles.map((_, o) => o).filter((o) => !out.has(o)).sort((x, y) => piles[y] - piles[x]);
    if (piles[alive[0]] * 2 > den) return { status: "elected", winner: alive[0], eliminated, exhausted: valid - live };
    if (alive.length === 1 || live === 0) return { status: "no-majority", winner: null, eliminated, exhausted: valid - live };
    let low = alive.filter((o) => piles[o] === piles[alive[alive.length - 1]]);
    if ((rule.tieBreak ?? "lookback") === "lookback")
      for (let r = history.length - 2; r >= 0 && low.length > 1; r--) { const m = Math.min(...low.map((o) => history[r][o])); low = low.filter((o) => history[r][o] === m); }
    if (low.length > 1 && rule.order) { const p = rule.order.find((o) => low.includes(o)); if (p !== undefined) low = [p]; }
    if (low.length > 1) return { status: "tie", winner: null, eliminated, exhausted: valid - live, tied: low };
    out.add(low[0]); eliminated.push(low[0]);
  }
}
const tally = (k: number, depth: number, blank: boolean, ballots: number[][]) => {
  const tuples = rankedTuples(k, depth, blank), counts = tuples.map(() => 0);
  for (const b of ballots) counts[tuples.findIndex((t) => t.join() === b.join())]++;
  return { tuples, counts };
};

test("순위 조합의 표준 순서와 칸 수", () => {
  assert.deepEqual(rankedTuples(3, 2), [[0], [1], [2], [0, 1], [0, 2], [1, 0], [1, 2], [2, 0], [2, 1]]);
  assert.deepEqual(rankedTuples(2, 2, true), [[], [0], [1], [0, 1], [1, 0]]);
  assert.deepEqual(rankedTuples(3, 1), [[0], [1], [2]]);
  for (let k = 2; k <= 16; k++) assert.equal(rankedTuples(k, 2).length, k * k); // 2순위까지: k(k−1) + k = k²
  assert.equal(rankedTuples(4, 4).length, 4 + 12 + 24 + 24);
  assert.equal(rankedTuples(6, 3).length, 6 + 30 + 120);
  for (const t of [rankedTuples(5, 3, true), rankedTuples(8, 2)]) assert.equal(new Set(t.map((x) => x.join())).size, t.length);
  assert.equal(rankedTuples(16, 2).length, MAX_RANKED_CELLS);
  assert.throws(() => rankedTuples(16, 2, true)); // 상한 초과
  assert.throws(() => rankedTuples(17, 2));
  assert.throws(() => rankedTuples(7, 4));
  assert.throws(() => rankedTuples(3, 4)); // 순위 수 > 후보 수
  assert.throws(() => rankedTuples(3, 0));
});

test("문항 설정 해석: type 이 없으면 단일 선택, 모르는 값은 거부", () => {
  const o = ["가", "나", "다"];
  assert.equal(contestShape({ options: o }).cells, 3);
  assert.equal(contestShape({ options: o, type: "choice" }).ranked, false);
  assert.deepEqual({ ...contestShape({ options: o, type: "ranked" }), tuples: null }, { ranked: true, options: 3, depth: 2, blank: false, cells: 9, tuples: null });
  assert.equal(contestShape({ options: o, type: "ranked", depth: 3, allowBlank: true }).cells, 1 + 3 + 6 + 6);
  assert.throws(() => contestShape({ options: o, type: "borda" } as unknown as ContestJson));
  assert.throws(() => contestShape({ options: o, depth: 2 })); // 단일 선택에 순위 설정
  assert.throws(() => contestShape({ options: o, type: "ranked", depth: 1.5 }));
  assert.throws(() => contestShape({ options: o, type: "ranked", depth: null } as unknown as ContestJson)); // 독립 검증기와 같은 판정
  assert.throws(() => contestShape({ options: ["가"], type: "ranked" })); // 기본 2순위인데 후보가 1명
  assert.equal(choiceCell({ options: o, type: "ranked" }, [2, 0]), 7);
  assert.equal(choiceCell({ options: o, type: "ranked" }, [1]), 1);
  for (const bad of [[], [0, 0], [0, 1, 2], [3], [0, 3], [-1], [0.5]]) assert.throws(() => choiceCell({ options: o, type: "ranked" }, bad), JSON.stringify(bad));
  assert.throws(() => choiceCell({ options: o, type: "ranked" }, 1)); // 순위 선택에 숫자 하나
  assert.throws(() => choiceCell({ options: o }, [1])); // 단일 선택에 순위
  assert.equal(choiceCell({ options: o, type: "ranked", allowBlank: true }, []), 0);
});

test("선거 전체: 단일 선택과 순위 선택이 섞인 선거의 조합별 표 수와 탈락·이양 결과", async () => {
  const { doc, truth, final } = await simulate({ voters: 14, contests: [2, { k: 3 }, { k: 4, depth: 3, allowBlank: true }], revote: true });
  const counts = verifyBoard(doc);
  assert.deepEqual(counts, truth);
  assert.deepEqual(doc.tally!.counts, truth);
  assert.deepEqual(counts.map((r) => r.length), [2, 9, 41]);
  for (const k of [1, 2]) {
    const c = doc.election.contests[k], want = countByBallot(c.options.length, final.map((f) => f[k] as number[]));
    const got = rankedOutcome(c, counts[k]);
    assert.equal(got.status, want.status);
    assert.equal(got.winner, want.winner);
    assert.deepEqual(got.rounds.map((r) => r.eliminated).filter((x) => x !== null), want.eliminated);
  }
  assert.throws(() => rankedOutcome(doc.election.contests[0], counts[0])); // 단일 선택 문항
  // 투표함용 빠른 경로도 같은 결과
  const fast = aggregateTrusted(doc.election, doc.entries);
  assert.deepEqual(tallyFromAggregate(doc.election, fast.agg, doc.tally!.decryptions, fast.counted), truth);
});

test("순위 선택 표의 변조·부정: 조합 둘에 표시, 범위를 벗어난 값, 빈 표는 모두 거부", async () => {
  const { doc } = await simulate({ voters: 1, contests: [{ k: 3 }, { k: 3, allowBlank: true }], revote: false });
  const e = doc.election, { h } = electionKey(e), token = newToken();
  const good = castVote(e, token, [[1, 2], []]);
  const [honest0, honest1] = checkBallot(e, h, token, good.ballot);
  /** 정직한 증명 절차를 그대로 따르되 값 ms 를 넣는다. 거짓 명제의 증명은 (이길 수 없는) 최선의 시도다. */
  const forge = (k: number, ms: bigint[]) => {
    const base = contestBase(e, k, token), n = ms.length, rs = ms.map((_, i) => BigInt(1000 + i));
    const cts = ms.map((m, i) => S.encrypt(h, m, rs[i]));
    const range = cts.map((ct, i) => S.proveRange(S.ballotCtx(base, cts, i), h, ct, ms[i] === 0n ? 0 : 1, rs[i], 1));
    const T = cts.reduce(S.addCt);
    const sum = S.proveEq("sum", S.ballotCtx(base, cts, n), G.g, h, T.a, G.mul(T.b, G.inv(G.g)), rs.reduce((a, b) => a + b, 0n));
    return { cts, range, sum };
  };
  const z9 = Array<bigint>(9).fill(0n), z10 = Array<bigint>(10).fill(0n);
  const at = (z: bigint[], put: Record<number, bigint>) => z.map((v, i) => put[i] ?? v);
  // 같은 방법으로 만든 정직한 표는 통과한다 (시험 도구 자체의 확인)
  checkBallot(e, h, token, encodeBallots([forge(0, at(z9, { 7: 1n })), honest1]));
  const bad: [string, string][] = [
    ["조합 둘에 표시 (1순위가 둘)", encodeBallots([forge(0, at(z9, { 0: 1n, 1: 1n })), honest1])],
    ["같은 1순위에 2순위가 둘", encodeBallots([forge(0, at(z9, { 3: 1n, 4: 1n })), honest1])],
    ["한 조합에 2, 다른 조합에 −1 (합은 1)", encodeBallots([forge(0, at(z9, { 3: 2n, 5: G.q - 1n })), honest1])],
    ["아무 조합도 고르지 않음 (기권이 없는 문항)", encodeBallots([forge(0, z9), honest1])],
    ["기권과 후보를 함께 표시", encodeBallots([honest0, forge(1, at(z10, { 0: 1n, 4: 1n }))])],
    ["한 조합에 3표", encodeBallots([forge(0, at(z9, { 2: 3n })), honest1])],
    ["두 문항의 표를 맞바꿈 (칸 수가 다름)", encodeBallots([honest1, honest0])],
  ];
  for (const [name, ballot] of bad) assert.throws(() => checkBallot(e, h, token, ballot), Error, name);
  // 정직한 표의 일부만 바꿈
  const v = JSON.parse(good.ballot);
  const edits: [string, (x: typeof v) => void][] = [
    ["칸 둘의 암호문을 맞바꿈 (다른 조합으로 바꾸기)", (x) => { [x[1][0][0][5], x[1][0][0][0]] = [x[1][0][0][0], x[1][0][0][5]]; }],
    ["칸 둘을 증명과 함께 맞바꿈", (x) => { for (const j of [0, 1]) [x[1][0][j][5], x[1][0][j][0]] = [x[1][0][j][0], x[1][0][j][5]]; }],
    ["칸 하나 삭제", (x) => { x[1][0][0].pop(); x[1][0][1].pop(); }],
    ["칸 하나 추가", (x) => { x[1][0][0].push(x[1][0][0][0]); x[1][0][1].push(x[1][0][1][0]); }],
    ["합계 증명을 다른 문항 것으로", (x) => { x[1][0][2] = x[1][1][2]; }],
  ];
  for (const [name, f] of edits) { const x = clone(v); f(x); assert.throws(() => checkBallot(e, h, token, JSON.stringify(x)), Error, name); }
});

test("문맥 묶기: 순위 선택 표를 다른 투표권·문항·선거·문항 설정으로 옮기면 무효", async () => {
  const { doc } = await simulate({ voters: 1, contests: [{ k: 3 }, { k: 3 }, { k: 4, depth: 1, allowBlank: true }], revote: false });
  const e = doc.election, { h } = electionKey(e), token = newToken();
  const { ballot } = castVote(e, token, [[0, 1], [2], [3]]);
  checkBallot(e, h, token, ballot);
  assert.throws(() => checkBallot(e, h, newToken(), ballot), /증명/); // 다른 투표권
  assert.throws(() => checkBallot({ ...e, id: e.id + "x" }, h, token, ballot), /증명/); // 다른 선거
  // 모양이 같은 두 문항의 표를 서로 바꿔 끼움 (형식은 맞고 증명만 틀려야 한다)
  const v = JSON.parse(ballot); [v[1][0], v[1][1]] = [v[1][1], v[1][0]];
  assert.throws(() => checkBallot(e, h, token, JSON.stringify(v)), /증명/);
  // 칸 수는 그대로 두고 문항 설정만 바꿈: 조합의 뜻이 달라지므로 증명이 통과하면 안 된다
  const withContest = (k: number, c: ContestJson): ElectionJson => ({ ...e, contests: e.contests.map((x, i) => (i === k ? c : x)) });
  const five = ["가", "나", "다", "라", "마"], nine = Array.from({ length: 9 }, (_, i) => `조합 ${i}`);
  assert.equal(contestShape(e.contests[2]).cells, 5);
  const variants: [string, ElectionJson][] = [
    ["기권 허용 4명 1순위 → 5명 1순위", withContest(2, { options: five, type: "ranked", depth: 1 })],
    ["순위 선택 → 선택지 5개 단일 선택", withContest(2, { options: five })],
    ["순위 선택 3명 2순위 → 선택지 9개 단일 선택", withContest(0, { options: nine })],
    ["순위 선택 3명 2순위 → 9명 1순위", withContest(0, { options: nine, type: "ranked", depth: 1 })],
  ];
  for (const [name, e2] of variants) {
    assert.equal(parseBallot(e2, ballot).length, 3, name); // 형식은 그대로 읽힌다
    assert.throws(() => checkBallot(e2, h, token, ballot), /증명/, name);
  }
  // 반대로 단일 선택 표를 순위 선택 문항의 표로 쓸 수도 없다
  const e3 = withContest(0, { options: nine });
  const c3 = castVote(e3, token, [4, [2], [3]]);
  checkBallot(e3, h, token, c3.ballot);
  assert.throws(() => checkBallot(e, h, token, c3.ballot), /증명/);
});

test("제출 전 감사: 순위 선택 표가 정말 내가 적은 순위를 담고 있는지 확인", async () => {
  const { doc } = await simulate({ voters: 1, contests: [3, { k: 4 }, { k: 3, depth: 3, allowBlank: true }], revote: false });
  const e = doc.election, token = newToken();
  const v = castVote(e, token, [1, [3, 0], [2, 0, 1]]);
  assert.equal(v.receipt, receiptOf(v.ballot));
  assert.ok(auditBallot(e, v.ballot, [1, [3, 0], [2, 0, 1]], v.opening));
  for (const other of [[1, [0, 3], [2, 0, 1]], [1, [3], [2, 0, 1]], [1, [3, 0], [2, 0]], [1, [3, 0], []], [0, [3, 0], [2, 0, 1]], [1, [3, 0], [2, 1, 0]]])
    assert.equal(auditBallot(e, v.ballot, other, v.opening), false, JSON.stringify(other));
  assert.equal(auditBallot(e, v.ballot, [1, [3, 3], [2, 0, 1]], v.opening), false); // 있을 수 없는 조합
  assert.equal(auditBallot(e, v.ballot, [1, [3, 0]], v.opening), false);
  const blank = castVote(e, token, [1, [3], []]);
  assert.ok(auditBallot(e, blank.ballot, [1, [3], []], blank.opening));
  assert.throws(() => castVote(e, token, [1, [3, 3], []]));
  assert.throws(() => castVote(e, token, [1, [], []])); // 기권을 허용하지 않는 문항
  assert.throws(() => castVote(e, token, [1, 2, []]));
});

test("게시판 변조: 조합별 표 수나 순위 선택 표를 바꾸면 거부", async () => {
  const { doc } = await simulate({ voters: 8, contests: [{ k: 3 }, { k: 3 }], revote: false });
  const reseal = (d: BoardJson) => { // 검증 코드와 체인을 다시 맞춘다: 남는 결함이 증명뿐이도록
    let prev = genesis(d.election.id);
    for (const en of d.entries) { en.receipt = receiptOf(en.ballot); en.chainHash = prev = chainNext(prev, en.token, en.revision, en.receipt); }
  };
  const edit = (d: BoardJson, i: number, f: (v: any, other: any) => void) => {
    const v = JSON.parse(d.entries[i].ballot), o = JSON.parse(d.entries[(i + 1) % d.entries.length].ballot);
    f(v, o); d.entries[i].ballot = JSON.stringify(v); reseal(d);
  };
  const cases: [string, (d: BoardJson) => void][] = [
    ["조합별 표 수를 옮김 (합은 그대로)", (d) => { const r = d.tally!.counts[0], i = r.findIndex((n) => n > 0); r[i]--; r[(i + 1) % 9]++; }],
    ["2순위만 바꿈 (1순위 합계는 그대로)", (d) => { const r = d.tally!.counts[1]; r[3]++; r[4]--; }],
    ["두 문항의 결과를 맞바꿈", (d) => { d.tally!.counts.reverse(); }],
    ["두 문항의 복호화 조각을 맞바꿈", (d) => { d.tally!.decryptions.reverse(); }],
    ["조합 하나의 결과를 뺌", (d) => { d.tally!.counts[0].pop(); }],
    ["다른 칸의 복호화 조각", (d) => { d.tally!.decryptions[0][3][1] = d.tally!.decryptions[0][4][1]; }],
    ["남의 표에서 칸 하나를 가져옴", (d) => edit(d, 0, (v, o) => { v[1][0][0][2] = o[1][0][0][2]; v[1][0][1][2] = o[1][0][1][2]; })],
    ["남의 표에서 순위 선택 문항을 통째로 가져옴", (d) => edit(d, 2, (v, o) => { v[1][1] = o[1][1]; })],
    ["같은 표 안에서 두 문항을 맞바꿈", (d) => edit(d, 4, (v) => { v[1].reverse(); })],
    ["순위 수를 1로 바꿈", (d) => { d.election.contests[0].depth = 1; }],
    ["기권 허용으로 바꿈", (d) => { d.election.contests[1].allowBlank = true; }],
    ["단일 선택으로 바꿈", (d) => { delete d.election.contests[0].type; }],
    ["후보를 한 명 줄임", (d) => { d.election.contests[0].options.pop(); }],
  ];
  reseal(doc); verifyBoard(doc); // 다시 맞추는 도구가 원본을 깨지 않는다
  for (const [name, f] of cases) { const d = clone(doc); f(d); assert.throws(() => verifyBoard(d), Error, name); }
});

test("탈락·이양: 1순위 과반이면 바로 당선", () => {
  const { tuples, counts } = tally(3, 2, false, [[0, 1], [0], [0, 2], [1, 0], [2, 1]]);
  const r = rankedRounds(3, tuples, counts);
  assert.deepEqual(r, { status: "elected", winner: 0, tied: [], blank: 0, valid: 5,
    rounds: [{ tallies: [3, 1, 1], exhausted: 0, denominator: 5, eliminated: null }] });
});

test("탈락·이양: 최저 득표 탈락, 2순위로 이양, 2순위가 없거나 이미 탈락했으면 그 단계에서 기권", () => {
  // 가 4, 나 3, 다 2 (다 → 나 1장, 다만 적은 표 1장)
  const b = [[0, 1], [0, 1], [0], [0, 2], [1, 0], [1, 2], [1], [2, 1], [2]];
  const { tuples, counts } = tally(3, 2, false, b);
  const r = rankedRounds(3, tuples, counts);
  assert.deepEqual(r.rounds, [
    { tallies: [4, 3, 2], exhausted: 0, denominator: 9, eliminated: 2 },
    { tallies: [4, 4, null], exhausted: 1, denominator: 8, eliminated: 1, tie: "lookback" }, // 동률 → 앞 단계에서 적게 얻은 나 탈락
    { tallies: [5, null, null], exhausted: 4, denominator: 5, eliminated: null }, // (나,다)·(나)·(다,나) 는 기권, (나,가) 는 가로
  ]);
  assert.equal(r.status, "elected"); assert.equal(r.winner, 0);
  // 후보 4명: 2순위가 이미 탈락한 표는 기권 처리된다
  const b4 = [...Array(5).fill([0, 1]), ...Array(4).fill([1, 0]), ...Array(3).fill([2, 3]), ...Array(2).fill([3, 2])];
  const t4 = tally(4, 2, false, b4), r4 = rankedRounds(4, t4.tuples, t4.counts);
  assert.deepEqual(r4.rounds.map((x) => [x.tallies, x.exhausted, x.denominator, x.eliminated]), [
    [[5, 4, 3, 2], 0, 14, 3],
    [[5, 4, 5, null], 0, 14, 1],
    [[9, null, 5, null], 0, 14, null],
  ]);
  assert.equal(r4.winner, 0);
  const b5 = [...Array(4).fill([0]), ...Array(3).fill([1]), ...Array(2).fill([2, 3]), ...Array(1).fill([3, 2])];
  const t5 = tally(4, 2, false, b5), r5 = rankedRounds(4, t5.tuples, t5.counts);
  // 라 탈락 → (라,다) 는 다로. 다(3) 와 나(3) 동률 → 앞 단계에서 다가 적었으므로 다 탈락 → (다,라)·(라,다) 모두 기권
  assert.deepEqual(r5.rounds.map((x) => [x.tallies, x.exhausted, x.denominator, x.eliminated]), [
    [[4, 3, 2, 1], 0, 10, 3],
    [[4, 3, 3, null], 0, 10, 2],
    [[4, 3, null, null], 3, 7, null],
  ]);
  assert.equal(r5.winner, 0);
});

test("탈락·이양: 과반의 분모 (남은 표 / 유효 투표 / 전체 표)", () => {
  const b = [...Array(4).fill([0]), ...Array(3).fill([1]), ...Array(3).fill([2]), [], []];
  const { tuples, counts } = tally(3, 2, true, b);
  const base: RankedRule = { tieBreak: "lookback", order: [2, 1, 0] };
  const cont = rankedRounds(3, tuples, counts, { ...base, denominator: "continuing" });
  assert.equal(cont.blank, 2); assert.equal(cont.valid, 10);
  assert.deepEqual(cont.rounds.map((x) => [x.tallies, x.exhausted, x.denominator, x.eliminated, x.tie]), [
    [[4, 3, 3], 0, 10, 2, "order"], [[4, 3, null], 3, 7, null, undefined]]);
  assert.equal(cont.winner, 0);
  const valid = rankedRounds(3, tuples, counts, { ...base, denominator: "valid" });
  assert.equal(valid.status, "no-majority"); assert.equal(valid.winner, null);
  assert.deepEqual(valid.rounds.map((x) => [x.tallies, x.denominator, x.eliminated]), [[[4, 3, 3], 10, 2], [[4, 3, null], 10, 1], [[4, null, null], 10, null]]);
  const counted = rankedRounds(3, tuples, counts, { ...base, denominator: "counted" });
  assert.equal(counted.status, "no-majority"); assert.equal(counted.rounds[0].denominator, 12);
  // 정확히 절반은 과반이 아니다
  const half = tally(2, 2, false, [[0], [0], [1], [1]]);
  assert.equal(rankedRounds(2, half.tuples, half.counts, { tieBreak: "stop" }).status, "tie");
  const six = tally(3, 2, true, [[0], [0], [0], [1], [2], []]);
  assert.equal(rankedRounds(3, six.tuples, six.counts, { denominator: "counted", tieBreak: "stop" }).status, "tie"); // 3/6
  assert.equal(rankedRounds(3, six.tuples, six.counts, { denominator: "valid" }).winner, 0); // 3/5
  assert.throws(() => rankedRounds(3, six.tuples, six.counts, { denominator: "all" as "valid" }));
});

test("탈락·이양: 최저 득표 동률 (거슬러 비교 → 외부 결정 → 미결)", () => {
  const b = [...Array(5).fill([0]), ...Array(2).fill([1, 0]), ...Array(2).fill([2, 0]), ...Array(2).fill([3, 1])];
  const { tuples, counts } = tally(4, 2, false, b);
  // 1단계에서 나·다·라가 2표로 같고 거슬러 볼 단계가 없다
  const open = rankedRounds(4, tuples, counts);
  assert.equal(open.status, "tie"); assert.deepEqual(open.tied, [1, 2, 3]); assert.equal(open.winner, null);
  assert.equal(open.rounds.length, 1); assert.equal(open.rounds[0].eliminated, null);
  assert.deepEqual(rankedRounds(4, tuples, counts, { tieBreak: "stop" }).tied, [1, 2, 3]);
  // 외부 결정(추첨 순서)을 주면 그 순서대로 탈락시킨다
  const drawn = rankedRounds(4, tuples, counts, { order: [3, 1, 2] });
  assert.deepEqual(drawn.rounds.map((x) => [x.tallies, x.eliminated, x.tie]), [
    [[5, 2, 2, 2], 3, "order"], // 라 탈락 → (라,나) 2장이 나로
    [[5, 4, 2, null], 2, undefined], // 다 탈락 → (다,가) 2장이 가로
    [[7, 4, null, null], null, undefined]]);
  assert.equal(drawn.winner, 0);
  // 거슬러 비교: 2단계 동률을 1단계 득표로 푼다
  const lb = tally(3, 2, false, [...Array(4).fill([0]), ...Array(3).fill([1]), [2, 1], ...Array(3).fill([0, 1])]);
  const r = rankedRounds(3, lb.tuples, lb.counts, { denominator: "valid" });
  assert.equal(r.winner, 0); assert.equal(r.rounds.length, 1);
  const lb2 = tally(3, 2, false, [...Array(3).fill([0]), ...Array(2).fill([1]), [2, 1]]);
  const r2 = rankedRounds(3, lb2.tuples, lb2.counts);
  assert.deepEqual(r2.rounds.map((x) => [x.tallies, x.eliminated, x.tie]), [[[3, 2, 1], 2, undefined], [[3, 3, null], 1, "lookback"], [[3, null, null], null, undefined]]);
  assert.equal(rankedRounds(3, lb2.tuples, lb2.counts, { tieBreak: "stop" }).status, "tie");
  // 표가 하나도 없으면 당선자 없음
  assert.equal(rankedRounds(3, lb.tuples, lb.counts.map(() => 0)).status, "no-majority");
  const onlyBlank = tally(2, 2, true, [[], []]);
  assert.deepEqual([rankedRounds(2, onlyBlank.tuples, onlyBlank.counts).status, rankedRounds(2, onlyBlank.tuples, onlyBlank.counts).blank], ["no-majority", 2]);
});

test("탈락·이양(무작위 대조): 조합별 표 수로 한 계산이 표를 한 장씩 센 결과와 같다", () => {
  let n = 0, ties = 0, exhausted = 0;
  for (let it = 0; it < 4000; it++) {
    const k = 2 + pick(5), depth = 1 + pick(Math.min(k, 3)), blank = pick(2) === 0, voters = pick(40);
    const ballots = Array.from({ length: voters }, () => {
      const left = Array.from({ length: k }, (_, i) => i), len = blank && pick(8) === 0 ? 0 : 1 + pick(depth);
      return Array.from({ length: len }, () => left.splice(Math.min(pick(left.length), pick(left.length)), 1)[0]);
    });
    const rule: RankedRule = { denominator: (["continuing", "valid", "counted"] as const)[pick(3)], tieBreak: (["lookback", "stop"] as const)[pick(2)],
      ...(pick(2) ? { order: Array.from({ length: k }, (_, i) => (i * 3 + it) % k).filter((v, i, a) => a.indexOf(v) === i) } : {}) };
    const { tuples, counts } = tally(k, depth, blank, ballots);
    const got = rankedRounds(k, tuples, counts, rule), want = countByBallot(k, ballots, rule);
    assert.equal(got.status, want.status); assert.equal(got.winner, want.winner);
    assert.deepEqual(got.rounds.map((r) => r.eliminated).filter((x) => x !== null), want.eliminated);
    assert.equal(got.rounds.at(-1)!.exhausted, want.exhausted);
    if (want.status === "tie") { ties++; assert.deepEqual(got.tied, [...want.tied!].sort((a, b) => a - b)); }
    for (const r of got.rounds) assert.equal(r.tallies.reduce((a: number, b) => a + (b ?? 0), 0) + r.exhausted, got.valid); // 표는 사라지지 않는다
    assert.equal(got.valid + got.blank, voters);
    if (want.exhausted) exhausted++;
    n++;
  }
  assert.ok(ties > 50 && exhausted > 200 && n === 4000, `동률 ${ties}, 기권 처리 ${exhausted}`);
});

test("이산로그 표: 하나씩 세는 방법과 같은 답 (장난감 군 전수, ristretto 표본)", () => {
  const T = toyGroup(), St = scheme(T), find = St.dlogTable(7);
  for (let m = 0; m < 11; m++) {
    const ct = St.encrypt(T.exp(T.g, 3n), BigInt(m), 5n), d = T.exp(ct.a, 3n);
    if (m <= 7) { assert.equal(St.combine(ct, [d], find), m); assert.equal(St.combine(ct, [d], 7), m); }
    else { assert.throws(() => St.combine(ct, [d], find)); assert.throws(() => St.combine(ct, [d], 7)); }
  }
  const k = S.keygen(new Uint8Array([1])), big = S.dlogTable(1300);
  for (const m of [0, 1, 777, 1300]) { const ct = S.encrypt(k.h, BigInt(m), 99n); assert.equal(S.combine(ct, [G.exp(ct.a, k.x)], big), m); }
  const over = S.encrypt(k.h, 1301n, 99n);
  assert.throws(() => S.combine(over, [G.exp(over.a, k.x)], big));
});

test("장난감 군(전수): 후보 3명의 모든 (1순위, 2순위) 조합 두 장을 합치면 조합별 표 수가 맞다", () => {
  const T = toyGroup(), St = scheme(T), ctx = new Uint8Array([7]);
  const key = St.keygen(ctx), tuples = rankedTuples(3, 2), find = St.dlogTable(2);
  for (let x = 0; x < 9; x++) for (let y = 0; y < 9; y++) {
    const bs = [x, y].map((c, i) => St.castBallot(new Uint8Array([8, i]), key.h, tuples.length, c));
    bs.forEach((b, i) => assert.ok(St.verifyBallot(new Uint8Array([8, i]), key.h, tuples.length, b)));
    const counts = St.aggregate(bs, 9).map((ct) => St.combine(ct, [St.partialDecrypt(ctx, key.x, ct).d], find));
    assert.deepEqual(counts, tuples.map((_, i) => (i === x ? 1 : 0) + (i === y ? 1 : 0)));
  }
});

test("이전 기록과의 호환: 순위 선택이 생기기 전에 만든 기록이 그대로 검증된다", () => {
  const doc: BoardJson = JSON.parse(readFileSync(new URL("./vectors/board-choice.json", import.meta.url), "utf8"));
  assert.ok(doc.election.contests.every((c) => c.type === undefined));
  assert.deepEqual(verifyBoard(doc), doc.tally!.counts);
  assert.deepEqual(doc.tally!.counts, [[6, 13, 5], [13, 11]]);
});

test("저장소에 넣어 둔 순위 선택 기록: 독립 검증기의 시험 기록과 같은 파일을 같은 결과로 검증한다", () => {
  const doc: BoardJson = JSON.parse(readFileSync(new URL("./vectors/board-ranked.json", import.meta.url), "utf8"));
  assert.deepEqual(doc.election.contests.map((c) => contestShape(c).cells), [3, 2, 9, 9, 5]);
  const counts = verifyBoard(doc);
  assert.deepEqual(counts, [[1, 3, 6], [1, 9], [0, 3, 2, 1, 0, 3, 1, 0, 0], [4, 0, 1, 0, 0, 2, 2, 1, 0], [0, 5, 2, 2, 1]]);
  const r = rankedOutcome(doc.election.contests[3], counts[3]);
  assert.deepEqual([r.status, r.winner, r.rounds.map((x) => x.eliminated), r.rounds.at(-1)!.exhausted], ["elected", 0, [2, null], 1]);
});

test("탈락·이양 대조 사례: 저장소에 넣어 둔 사례 파일과 같은 결과 (파이썬 검증기도 같은 파일로 확인한다)", () => {
  const cases = JSON.parse(readFileSync(new URL("./vectors/rounds.json", import.meta.url), "utf8"));
  assert.equal(cases.length, 400);
  for (const c of cases) assert.deepEqual(rankedRounds(c.options, rankedTuples(c.options, c.depth, c.blank), c.counts, c.rule), c.outcome);
});

test("독립 구현과의 대조: 파이썬 검증기가 순위 선택이 든 기록을 같은 결과로 검증한다", { skip: !pythonVerifier() && "gpyo-verify 또는 python3 이 없음" }, async () => {
  const { doc, truth } = await simulate({ voters: 6, contests: [2, { k: 3 }, { k: 3, depth: 3, allowBlank: true }], revote: true });
  const file = join(mkdtempSync(join(tmpdir(), "gpyo-")), "board.json");
  writeFileSync(file, JSON.stringify(doc));
  const out = execFileSync("python3", [pythonVerifier()!, file, "--json"], { encoding: "utf8" });
  const res = JSON.parse(out);
  assert.deepEqual(res.counts, truth);
  doc.election.contests.forEach((c, k) => { if (c.type === "ranked") assert.deepEqual(res.ranked[k], rankedOutcome(c, truth[k])); });
  doc.tally!.counts[1][0]++; doc.tally!.counts[1][1]--;
  writeFileSync(file, JSON.stringify(doc));
  assert.notEqual(spawnSync("python3", [pythonVerifier()!, file]).status, 0);
});

function pythonVerifier(): string | null {
  const p = new URL("../../gpyo-verify/verify.py", import.meta.url).pathname;
  return existsSync(p) && spawnSync("python3", ["--version"]).status === 0 ? p : null;
}
