// 실제로 쓰는 군(ristretto255)에서의 검사: 무작위 시험과 변조 시험.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ristretto as G } from "../src/group.ts";
import { scheme, type Ballot } from "../src/scheme.ts";

const S = scheme(G);
const te = new TextEncoder();
const eCtx = te.encode("election:test/contest:1");
const tokenCtx = (t: string) => te.encode(`election:test/contest:1/token:${t}`);

test("선거 한 번: 위원 3명, 유권자 60명, 선택지 4개", () => {
  const trustees = [1, 2, 3].map(() => S.keygen(eCtx));
  trustees.forEach((t) => assert.ok(S.verifyKey(eCtx, t.h, t.pok)));
  const h = S.combineKeys(trustees.map((t) => t.h));
  const votes = Array.from({ length: 60 }, (_, i) => (i * 7 + (i % 5)) % 4);
  const ballots = votes.map((c, i) => S.castBallot(tokenCtx("t" + i), h, 4, c));
  ballots.forEach((b, i) => assert.ok(S.verifyBallot(tokenCtx("t" + i), h, 4, b)));
  const counts = S.aggregate(ballots, 4).map((ct) => {
    const shares = trustees.map((t) => S.partialDecrypt(eCtx, t.x, ct));
    shares.forEach((s, i) => assert.ok(S.verifyShare(eCtx, trustees[i].h, ct, s)));
    return S.combine(ct, shares.map((s) => s.d), 60);
  });
  assert.deepEqual(counts, [0, 1, 2, 3].map((o) => votes.filter((v) => v === o).length));
  // 위원 한 명의 조각이 빠지면 합계가 나오지 않는다
  const ct = S.aggregate(ballots, 4)[0];
  const two = trustees.slice(0, 2).map((t) => S.partialDecrypt(eCtx, t.x, ct).d);
  assert.throws(() => S.combine(ct, two, 60));
});

test("변조: 표의 어느 한 부분만 바꿔도 검증에 실패", () => {
  const t = S.keygen(eCtx), h = t.h;
  const b = S.castBallot(tokenCtx("alice"), h, 3, 1);
  assert.ok(S.verifyBallot(tokenCtx("alice"), h, 3, b));
  const clone = (): Ballot<typeof G.g> => ({ cts: b.cts.map((c) => ({ ...c })), range: b.range.map((p) => ({ c: [...p.c], z: [...p.z] })), sum: { ...b.sum } });
  const bad: [string, (x: ReturnType<typeof clone>) => void][] = [
    ["암호문 a", (x) => { x.cts[0].a = G.mul(x.cts[0].a, G.g); }],
    ["암호문 b (값을 1 올림)", (x) => { x.cts[0].b = G.mul(x.cts[0].b, G.g); }],
    ["범위 증명 c", (x) => { x.range[1].c[0] = (x.range[1].c[0] + 1n) % G.q; }],
    ["범위 증명 z", (x) => { x.range[2].z[1] = (x.range[2].z[1] + 1n) % G.q; }],
    ["합계 증명 z", (x) => { x.sum.z = (x.sum.z + 1n) % G.q; }],
    ["칸 순서 바꿈", (x) => { [x.cts[0], x.cts[1]] = [x.cts[1], x.cts[0]]; [x.range[0], x.range[1]] = [x.range[1], x.range[0]]; }],
    ["범위를 벗어난 스칼라", (x) => { x.sum.z = x.sum.z + G.q; }],
    ["칸 하나 삭제", (x) => { x.cts.pop(); x.range.pop(); }],
  ];
  for (const [name, f] of bad) { const x = clone(); f(x); assert.equal(S.verifyBallot(tokenCtx("alice"), h, 3, x), false, name); }
  // 문맥: 다른 사람의 투표권, 다른 키, 다른 선택지 수로는 통과하지 않는다 (표 베끼기 방지)
  assert.equal(S.verifyBallot(tokenCtx("bob"), h, 3, b), false);
  assert.equal(S.verifyBallot(tokenCtx("alice"), S.keygen(eCtx).h, 3, b), false);
  assert.equal(S.verifyBallot(tokenCtx("alice"), h, 4, b), false);
});

test("부정 표: 한 칸에 2를 넣거나 두 칸에 1을 넣으면 증명을 만들 수 없음", () => {
  const h = S.keygen(eCtx).h, base = tokenCtx("mallory");
  // 두 칸에 1: 각 칸의 범위 증명은 되지만 합계 증명이 실패
  const rs = [5n, 6n, 7n], ms = [1n, 1n, 0n];
  const cts = rs.map((r, i) => S.encrypt(h, ms[i], r));
  const range = cts.map((ct, i) => S.proveRange(S.ballotCtx(base, cts, i), h, ct, Number(ms[i]), rs[i], 1));
  const Sct = cts.reduce(S.addCt);
  const sum = S.proveEq("sum", S.ballotCtx(base, cts, 3), G.g, h, Sct.a, G.mul(Sct.b, G.inv(G.g)), 18n);
  assert.equal(S.verifyBallot(base, h, 3, { cts, range, sum }), false);
  // 한 칸에 2, 다른 칸에 -1 (합은 1): 합계 증명은 되지만 범위 증명이 실패
  const ms2 = [2n, G.q - 1n, 0n];
  const cts2 = rs.map((r, i) => S.encrypt(h, ms2[i], r));
  const range2 = cts2.map((ct, i) => S.proveRange(S.ballotCtx(base, cts2, i), h, ct, i === 2 ? 0 : 1, rs[i], 1));
  const S2 = cts2.reduce(S.addCt);
  const sum2 = S.proveEq("sum", S.ballotCtx(base, cts2, 3), G.g, h, S2.a, G.mul(S2.b, G.inv(G.g)), 18n);
  assert.ok(S.verifyEq("sum", S.ballotCtx(base, cts2, 3), G.g, h, S2.a, G.mul(S2.b, G.inv(G.g)), sum2));
  assert.equal(S.verifyBallot(base, h, 3, { cts: cts2, range: range2, sum: sum2 }), false);
});

test("부분 복호화: 틀린 키로 만든 조각은 거부", () => {
  const t = S.keygen(eCtx), other = S.keygen(eCtx);
  const ct = S.encrypt(t.h, 5n, 1234n);
  assert.equal(S.verifyShare(eCtx, t.h, ct, S.partialDecrypt(eCtx, other.x, ct)), false);
  const good = S.partialDecrypt(eCtx, t.x, ct);
  assert.equal(S.verifyShare(eCtx, t.h, ct, { d: G.mul(good.d, G.g), proof: good.proof }), false);
  assert.equal(S.combine(ct, [good.d], 10), 5);
});
