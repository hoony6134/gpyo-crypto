// 위수 11 의 장난감 군에서 "모든 경우"를 돌려 보는 검사.
// 프로토콜 코드는 군에 대해 일반적으로 쓰여 있으므로, 여기서 확인한 등식·성질은 같은 코드 경로에 대한 것이다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { toyGroup } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";

const G = toyGroup();
const Q = Number(G.q);
const els = Array.from({ length: Q }, (_, k) => G.exp(G.g, BigInt(k))); // 군의 원소 전부
const dlog = new Map(els.map((e, k) => [e, k]));
const ctx = new Uint8Array([1, 2, 3]);

/** 미리 정한 난수열을 차례로 내주는 생성기 */
const seq = (xs: number[]) => { let i = 0; return () => BigInt(xs[i++ % xs.length]); };

test("건전성(전수): 거짓 명제에서는 한 커밋에 대해 통과하는 도전값이 많아야 하나", () => {
  // 모든 증명(범위·합계·부분 복호화)은 recommit 하나로 검증된다.
  // 명제 (b1=g, b2, y1, y2) 가 거짓 ⇔ y1 = g^x 이고 y2 = b2^x 인 x 가 없음.
  // 이때 (c, z) → (A, B) 가 c 에 대해 단사이면, 증명자가 커밋을 정한 뒤 답할 수 있는 도전값은 하나뿐이다
  // (속일 확률 1/q). OR 합성에서는 가지별 도전값의 합이 해시와 같아야 하므로 역시 하나뿐이다.
  const S = scheme(G);
  let falseStatements = 0;
  for (const b2 of els) for (const y1 of els) for (const y2 of els) {
    const x = dlog.get(y1)!;
    if (G.eq(G.exp(b2, BigInt(x)), y2)) continue; // 참인 명제
    falseStatements++;
    const seen = new Map<string, number>();
    for (let c = 0; c < Q; c++) for (let z = 0; z < Q; z++) {
      const [A, B] = S.recommit(G.g, b2, y1, y2, BigInt(c), BigInt(z));
      const k = `${A},${B}`;
      if (seen.has(k)) assert.equal(seen.get(k), c, "같은 커밋에 서로 다른 도전값이 통과함");
      seen.set(k, c);
    }
  }
  assert.equal(falseStatements, Q * Q * Q - Q * Q); // 11^3 개 중 참인 것 11^2 개 제외
});

test("완전성(전수): 정직하게 만든 범위 증명은 모든 키·값·난수에서 통과", () => {
  let n = 0;
  for (const x of [1, 2, 5, 10]) for (const m of [0, 1]) for (let r = 0; r < Q; r++)
    for (let n1 = 0; n1 < Q; n1++) for (let n2 = 0; n2 < Q; n2++) for (let n3 = 0; n3 < Q; n3++) {
      const S = scheme(G, seq([n1, n2, n3]));
      const h = G.exp(G.g, BigInt(x));
      const ct = S.encrypt(h, BigInt(m), BigInt(r));
      assert.ok(S.verifyRange(ctx, h, ct, S.proveRange(ctx, h, ct, m, BigInt(r), 1), 1));
      n++;
    }
  assert.equal(n, 4 * 2 * Q ** 4);
});

test("건전성(전수): 0·1 이 아닌 값의 암호문은 어떤 (c, z) 조합으로도 범위 증명을 통과하지 못함", () => {
  // 장난감 군에서는 증명 전체 공간 (c0, c1, z0, z1) = 11^4 을 다 넣어 볼 수 있다.
  // 해시가 임의이므로 우연히 맞는 경우(확률 1/q)는 있다. 그 비율이 1/q 를 넘지 않는지 본다.
  const S = scheme(G);
  const h = G.exp(G.g, 7n);
  let accepted = 0, total = 0;
  for (const m of [2, 3, 5, 10]) for (const r of [0, 4]) {
    const ct = S.encrypt(h, BigInt(m), BigInt(r));
    for (let c0 = 0; c0 < Q; c0++) for (let c1 = 0; c1 < Q; c1++) for (let z0 = 0; z0 < Q; z0++) for (let z1 = 0; z1 < Q; z1++) {
      total++;
      if (S.verifyRange(ctx, h, ct, { c: [BigInt(c0), BigInt(c1)], z: [BigInt(z0), BigInt(z1)] }, 1)) accepted++;
    }
  }
  // 커밋 하나당 통과 가능한 도전값이 하나이므로 기대 비율은 정확히 1/q 근처다.
  assert.ok(accepted / total < 1.5 / Q, `통과 비율 ${accepted}/${total}`);
});

test("집계(전수): 유권자 3명 × 선택지 3개의 모든 투표 조합에서 합계가 실제 득표와 같음", () => {
  const S = scheme(G, seq([3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 10]));
  const t1 = S.keygen(ctx), t2 = S.keygen(ctx);
  assert.ok(S.verifyKey(ctx, t1.h, t1.pok) && S.verifyKey(ctx, t2.h, t2.pok));
  const h = S.combineKeys([t1.h, t2.h]);
  for (let v = 0; v < 27; v++) {
    const votes = [v % 3, Math.floor(v / 3) % 3, Math.floor(v / 9)];
    const ballots = votes.map((c, i) => S.castBallot(new Uint8Array([9, i]), h, 3, c));
    ballots.forEach((b, i) => assert.ok(S.verifyBallot(new Uint8Array([9, i]), h, 3, b)));
    const agg = S.aggregate(ballots, 3);
    const counts = agg.map((ct) => {
      const s1 = S.partialDecrypt(ctx, t1.x, ct), s2 = S.partialDecrypt(ctx, t2.x, ct);
      assert.ok(S.verifyShare(ctx, t1.h, ct, s1) && S.verifyShare(ctx, t2.h, ct, s2));
      return S.combine(ct, [s1.d, s2.d], 3);
    });
    assert.deepEqual(counts, [0, 1, 2].map((o) => votes.filter((x) => x === o).length));
  }
});

// ── 문턱 (t-of-n) ──
/** {0..n-1} 의 부분집합 가운데 크기가 size 인 것 전부 */
const subsets = (n: number, size: number): number[][] =>
  size === 0 ? [[]] : n < size ? [] : [...subsets(n - 1, size), ...subsets(n - 1, size - 1).map((s) => [...s, n - 1])];
/** 차수 t−1 이하의 다항식 전부 (계수 q^t 가지) */
const polys = (t: number): bigint[][] =>
  Array.from({ length: Q ** t }, (_, v) => Array.from({ length: t }, (_, k) => BigInt(Math.floor(v / Q ** k) % Q)));
const pt = (j: number) => BigInt(j + 1); // 위원 j 의 점

test("문턱(전수): 모든 다항식에서 t 명 이상의 어느 부분집합으로 보간해도 비밀이 나오고, t−1 명으로는 (최고차 계수가 0 이 아닌 한) 틀린 값이 나온다", () => {
  const S = scheme(G);
  let right = 0, wrong = 0;
  for (const [t, n] of [[1, 3], [2, 3], [2, 4], [3, 4], [3, 5]]) for (const a of polys(t)) {
    const shares = Array.from({ length: n }, (_, j) => S.polyEval(a, pt(j)));
    const at0 = (who: number[]) => S.lagrangeAtZero(who.map(pt)).reduce((s, l, p) => (s + l * shares[who[p]]) % G.q, 0n);
    for (let size = t; size <= n; size++) for (const who of subsets(n, size)) { assert.equal(at0(who), a[0]); right++; }
    if (t > 1) for (const who of subsets(n, t - 1)) {
      assert.equal(at0(who) === a[0], a[t - 1] === 0n, `t=${t} 계수 ${a} 위원 ${who}`); wrong++;
      assert.throws(() => S.thresholdWeights(who.map(pt), t)); // 계수를 내주지 않는다
    }
  }
  assert.ok(right > 10000 && wrong > 10000);
});

test("문턱(전수): t−1 명의 몫은 비밀에 대해 아무것도 알려 주지 않는다 (어떤 몫 값에서도 모든 비밀이 정확히 한 번씩 가능)", () => {
  const S = scheme(G);
  for (const [t, n] of [[2, 3], [3, 4]]) for (const who of subsets(n, t - 1)) {
    const seen = new Map<string, Set<bigint>>();
    for (const a of polys(t)) {
      const view = who.map((j) => S.polyEval(a, pt(j))).join(",");
      const set = seen.get(view) ?? new Set<bigint>();
      assert.ok(!set.has(a[0]), "같은 몫에 같은 비밀이 두 번"); set.add(a[0]); seen.set(view, set);
    }
    assert.equal(seen.size, Q ** (t - 1)); // 가능한 몫 값 전부
    for (const set of seen.values()) assert.equal(set.size, Q); // 몫이 무엇이든 비밀 q 가지가 모두 가능
  }
});

test("문턱(전수): 커밋 검사는 맞는 몫 하나만 받아들이고, 커밋에서 계산한 검증 키는 g^몫 과 같다", () => {
  const S = scheme(G);
  let n = 0;
  for (const t of [1, 2, 3]) for (const a of polys(t)) {
    const C = S.polyCommit(a);
    for (let x = 1; x < Q; x++) {
      const fx = S.polyEval(a, BigInt(x));
      assert.ok(G.eq(S.commitEval(C, BigInt(x)), G.exp(G.g, fx)));
      for (let s = 0; s < Q; s++) { assert.equal(S.verifyDealt(C, BigInt(x), BigInt(s)), BigInt(s) === fx); n++; }
      assert.equal(S.verifyDealt(C, BigInt(x), fx + G.q), false); // 범위 밖의 스칼라
    }
  }
  assert.equal(n, (Q + Q ** 2 + Q ** 3) * (Q - 1) * Q);
});

test("문턱(전수): 위원 번호가 0 이거나 겹치면 계수를 내주지 않는다", () => {
  const S = scheme(G);
  for (let x = 0; x < Q; x++) for (let y = 0; y < Q; y++) {
    const bad = x === 0 || y === 0 || x === y;
    if (bad) assert.throws(() => S.lagrangeAtZero([BigInt(x), BigInt(y)])); else S.lagrangeAtZero([BigInt(x), BigInt(y)]);
  }
  assert.throws(() => S.lagrangeAtZero([1n, 12n])); // mod q 로 같은 점
  assert.throws(() => S.thresholdWeights([1n, 2n], 3));
  assert.throws(() => S.thresholdWeights([], 0));
});

test("문턱(전수): 분배자 없는 키 생성 뒤, 모든 평문과 모든 t 명 이상의 부분집합에서 복호화가 맞고 증명이 통과한다", () => {
  let checked = 0;
  for (const [t, n, seed] of [[2, 3, [3, 1, 4, 1, 5, 9, 2, 6]], [3, 4, [2, 7, 1, 8, 2, 8, 1, 8, 2, 8, 4, 5]], [3, 3, [5, 3, 5, 8, 9, 7, 9, 3, 2]], [1, 2, [6, 2]]] as [number, number, number[]][]) {
    const S = scheme(G, seq([7, 3, 9, 2, 8, 4, 6, 1, 10, 5]));
    // 위원마다 다항식 하나: 계수는 정해 둔 수열에서 (상수항은 0 이 아니게)
    const fs = Array.from({ length: n }, (_, i) => Array.from({ length: t }, (_, k) => BigInt(seed[(i * t + k) % seed.length] % Q || 1)));
    const Cs = fs.map(S.polyCommit);
    // 받은 몫은 모두 커밋과 맞는다. 선거 공개키 = 상수항 커밋의 곱, 검증 키 = 커밋에서 계산
    for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) assert.ok(S.verifyDealt(Cs[i], pt(j), S.polyEval(fs[i], pt(j))));
    const h = Cs.reduce((p, c) => G.mul(p, c[0]), G.id);
    if (G.eq(h, G.id)) continue; // 장난감 군에서는 비밀의 합이 0 일 수 있다 (실제 군에서는 무시할 확률이고, 그때는 의식을 거부한다)
    const F = Array.from({ length: t }, (_, k) => Cs.reduce((p, c) => G.mul(p, c[k]), G.id));
    const xs = Array.from({ length: n }, (_, j) => fs.reduce((s, f) => (s + S.polyEval(f, pt(j))) % G.q, 0n));
    const hs = xs.map((_, j) => S.commitEval(F, pt(j)));
    xs.forEach((x, j) => assert.ok(G.eq(hs[j], G.exp(G.g, x))));
    for (let m = 0; m < Q; m++) for (let r = 0; r < Q; r++) {
      const ct = S.encrypt(h, BigInt(m), BigInt(r));
      const parts = xs.map((x) => S.partialDecrypt(ctx, x, ct));
      parts.forEach((p, j) => assert.ok(S.verifyShare(ctx, hs[j], ct, p))); // 다른 위원의 키로는 통과하지 않는다는 것은 실제 군에서 본다 (위수 11 에서는 도전값이 우연히 맞을 수 있다)
      for (let size = t; size <= n; size++) for (const who of subsets(n, size)) {
        assert.equal(S.combine(ct, who.map((j) => parts[j].d), Q - 1, S.thresholdWeights(who.map(pt), t)), m); checked++;
      }
      // 계수 없이 그대로 곱하면(전원 방식의 합치기) 맞지 않는다: 두 방식의 조각은 섞어 쓸 수 없다
      if (t < n && !G.eq(ct.a, G.id)) {
        const who = subsets(n, t)[0], plain = () => S.combine(ct, who.map((j) => parts[j].d), Q - 1);
        const sum = who.reduce((s, j) => s + xs[j], 0n) % G.q, x0 = fs.reduce((s, f) => s + f[0], 0n) % G.q;
        if (sum !== x0) assert.notEqual(plain(), m);
      }
    }
  }
  assert.ok(checked > 1000);
});
