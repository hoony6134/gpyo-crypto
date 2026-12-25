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
