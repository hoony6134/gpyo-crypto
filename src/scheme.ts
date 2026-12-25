// 지수 ElGamal + 영지식 증명 + 분할 복호화 (Helios / Belenios 의 동형 집계 부분집합).
// 모든 증명은 하나의 핵심으로 환원된다: "log_{b1} y1 = log_{b2} y2" (Chaum–Pedersen).
//   - 표의 각 칸이 0..max 중 하나: 위 증명의 OR 합성
//   - 칸의 합이 정확히 total: 합친 암호문에 대한 위 증명
//   - 개표 위원의 부분 복호화가 올바름: 위 증명
//   - 개표 위원이 자기 비밀키를 안다: Schnorr (b2 = y2 = 항등원인 특수한 경우로 처리하지 않고 따로 둔다)
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { Group } from "./group.ts";

export type Ct<E> = { a: E; b: E }; // (g^r, h^r · g^m)
export type EqProof = { c: bigint; z: bigint };
export type OrProof = { c: bigint[]; z: bigint[] };
export type Ballot<E> = { cts: Ct<E>[]; range: OrProof[]; sum: EqProof };
export type Share<E> = { d: E; proof: EqProof };

const te = new TextEncoder();
const u32 = (n: number) => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);

export function scheme<E>(G: Group<E>, rnd: () => bigint = defaultRnd(G.q)) {
  const mod = (x: bigint) => ((x % G.q) + G.q) % G.q;
  const scalarOk = (x: unknown) => typeof x === "bigint" && x >= 0n && x < G.q;

  /** 강한 Fiat–Shamir: 도메인, 문맥, 명제, 커밋을 모두 길이 접두로 넣는다. */
  function H(domain: string, ctx: Uint8Array, elems: E[]): bigint {
    const parts = [te.encode("gpyo/v1/" + G.name), te.encode(domain), ctx, ...elems.map(G.enc)];
    const h = sha512.create();
    for (const p of parts) h.update(u32(p.length)).update(p);
    return mod(BigInt("0x" + bytesToHex(h.digest())));
  }

  // ── 고정 밑의 거듭제곱 ──
  // 거의 모든 거듭제곱의 밑이 g 아니면 선거 공개키 h 다. 밑마다 4비트 창의 표를 한 번 만들어 두면
  // 거듭제곱 한 번이 덧셈 64번으로 끝난다 (순위 선택처럼 칸이 많은 표에서 차이가 크다). 값은 G.exp 와 같다.
  function fixedBase(base: E): (k: bigint) => E {
    const rows: E[][] = [];
    for (let bits = G.q, p = base; bits > 0n; bits >>= 4n) {
      const row = [G.id];
      for (let j = 1; j < 16; j++) row.push(G.mul(row[j - 1], p));
      rows.push(row);
      p = G.mul(row[15], p);
    }
    return (k) => {
      let r = G.id;
      for (let i = 0, e = mod(k); i < rows.length; i++, e >>= 4n) r = G.mul(r, rows[i][Number(e & 15n)]); // 자릿수가 0 이어도 건너뛰지 않는다
      return r;
    };
  }
  let gTable: ((k: bigint) => E) | undefined, hTable: { h: E; pow: (k: bigint) => E } | undefined;
  /** b^k. 밑이 g 이거나 마지막으로 쓴 공개키와 같은 객체면 표를 쓴다. */
  function pow(b: E, k: bigint): E {
    if (b === G.g) return (gTable ??= fixedBase(G.g))(k);
    if (hTable && b === hTable.h) return hTable.pow(k);
    return G.exp(b, k);
  }
  /** 공개키 h 의 표를 준비한다 (같은 h 로 여러 칸을 다룰 때 한 번만 만든다). */
  function useKey(h: E): void {
    if (G.valid(h) && !(hTable && hTable.h === h)) hTable = { h, pow: fixedBase(h) };
  }

  // ── 핵심: Chaum–Pedersen 의 검증식 ──
  /** 응답 (c, z) 로부터 커밋 (A, B) 를 되살린다. A = b1^z · y1^-c, B = b2^z · y2^-c */
  function recommit(b1: E, b2: E, y1: E, y2: E, c: bigint, z: bigint): [E, E] {
    return [G.mul(pow(b1, z), G.inv(G.exp(y1, c))), G.mul(pow(b2, z), G.inv(G.exp(y2, c)))];
  }

  /** w 는 보통 비워 둔다(난수). 키 생성 의식처럼 같은 입력에서 같은 증명이 나와야 할 때만 넘긴다. */
  function proveEq(domain: string, ctx: Uint8Array, b1: E, b2: E, y1: E, y2: E, x: bigint, w: bigint = rnd()): EqProof {
    const c = H(domain, ctx, [b1, b2, y1, y2, pow(b1, w), pow(b2, w)]);
    return { c, z: mod(w + c * x) };
  }
  function verifyEq(domain: string, ctx: Uint8Array, b1: E, b2: E, y1: E, y2: E, p: EqProof): boolean {
    if (!p || !scalarOk(p.c) || !scalarOk(p.z)) return false;
    if (![b1, b2, y1, y2].every(G.valid)) return false;
    const [A, B] = recommit(b1, b2, y1, y2, p.c, p.z);
    return H(domain, ctx, [b1, b2, y1, y2, A, B]) === p.c;
  }

  // ── 키 ──
  function keygen(ctx: Uint8Array) {
    let x = rnd();
    while (x === 0n) x = rnd();
    const h = pow(G.g, x);
    return { x, h, pok: proveKnow("pok", ctx, x) };
  }
  /** Schnorr: y = g^x 의 x 를 안다. 문맥에 메시지를 넣으면 y 를 공개키로 하는 서명이 된다. */
  function proveKnow(domain: string, ctx: Uint8Array, x: bigint, w: bigint = rnd()): EqProof {
    const c = H(domain, ctx, [pow(G.g, x), pow(G.g, w)]);
    return { c, z: mod(w + c * x) };
  }
  function verifyKnow(domain: string, ctx: Uint8Array, y: E, pok: EqProof): boolean {
    if (!pok || !scalarOk(pok.c) || !scalarOk(pok.z) || !G.valid(y) || G.eq(y, G.id)) return false;
    const A = G.mul(pow(G.g, pok.z), G.inv(G.exp(y, pok.c)));
    return H(domain, ctx, [y, A]) === pok.c;
  }
  const verifyKey = (ctx: Uint8Array, h: E, pok: EqProof): boolean => verifyKnow("pok", ctx, h, pok);
  const combineKeys = (hs: E[]) => hs.reduce(G.mul, G.id);

  // ── 암호화 ──
  const encrypt = (h: E, m: bigint, r: bigint): Ct<E> => { useKey(h); return { a: pow(G.g, r), b: G.mul(pow(h, r), pow(G.g, m)) }; };
  const addCt = (x: Ct<E>, y: Ct<E>): Ct<E> => ({ a: G.mul(x.a, y.a), b: G.mul(x.b, y.b) });
  const zeroCt: Ct<E> = { a: G.id, b: G.id };

  /** ct 가 0..max 중 하나를 암호화한다는 OR 증명 (참인 가지 하나 + 나머지는 시뮬레이션) */
  function proveRange(ctx: Uint8Array, h: E, ct: Ct<E>, m: number, r: bigint, max: number): OrProof {
    const c: bigint[] = [], z: bigint[] = [], commits: E[] = [];
    let w = 0n;
    useKey(h);
    for (let j = 0; j <= max; j++) {
      const yj = G.mul(ct.b, G.inv(pow(G.g, BigInt(j))));
      if (j === m) { w = rnd(); c.push(0n); z.push(0n); commits.push(pow(G.g, w), pow(h, w)); }
      else { const cj = rnd(), zj = rnd(); c.push(cj); z.push(zj); commits.push(...recommit(G.g, h, ct.a, yj, cj, zj)); }
    }
    const total = H("range", ctx, [h, ct.a, ct.b, ...commits]);
    c[m] = mod(total - c.reduce((s, v) => s + v, 0n));
    z[m] = mod(w + c[m] * r);
    return { c, z };
  }
  function verifyRange(ctx: Uint8Array, h: E, ct: Ct<E>, p: OrProof, max: number): boolean {
    if (!p || !Array.isArray(p.c) || !Array.isArray(p.z) || p.c.length !== max + 1 || p.z.length !== max + 1) return false;
    if (![...p.c, ...p.z].every(scalarOk) || ![h, ct?.a, ct?.b].every(G.valid)) return false;
    const commits: E[] = [];
    useKey(h);
    for (let j = 0; j <= max; j++) {
      const yj = G.mul(ct.b, G.inv(pow(G.g, BigInt(j))));
      commits.push(...recommit(G.g, h, ct.a, yj, p.c[j], p.z[j]));
    }
    return H("range", ctx, [h, ct.a, ct.b, ...commits]) === mod(p.c.reduce((s, v) => s + v, 0n));
  }

  // ── 표 ──
  /** 표의 문맥: 선거·문항·투표권 토큰·암호문 전체를 묶는다. 남의 표를 베끼거나 증명을 옮겨 붙일 수 없게 한다. */
  const ballotCtx = (base: Uint8Array, cts: Ct<E>[], i: number): Uint8Array => ballotCtxOf(base, cts)(i);
  /** 같은 표의 문맥을 여러 번 만들 때 쓴다: 암호문은 한 번만 인코딩하고 끝의 번호만 바꾼다 (칸이 많은 문항에서 차이가 크다). */
  function ballotCtxOf(base: Uint8Array, cts: Ct<E>[]): (i: number) => Uint8Array {
    const parts = [base, u32(cts.length), ...cts.flatMap((c) => [G.enc(c.a), G.enc(c.b)]), u32(0)];
    const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(u32(p.length), o); out.set(p, o + 4); o += 4 + p.length; }
    return (i) => { const c = out.slice(); c.set(u32(i), c.length - 4); return c; };
  }

  /** 선택지 n 개 중 choice 하나에 1, 나머지에 0. (기권은 별도 선택지로 둔다) */
  function castBallotOpen(base: Uint8Array, h: E, n: number, choice: number): { ballot: Ballot<E>; rs: bigint[] } {
    if (!(Number.isInteger(choice) && choice >= 0 && choice < n)) throw new Error("choice out of range");
    const rs = Array.from({ length: n }, rnd);
    const cts = rs.map((r, i) => encrypt(h, i === choice ? 1n : 0n, r));
    const ctx = ballotCtxOf(base, cts);
    const range = cts.map((ct, i) => proveRange(ctx(i), h, ct, i === choice ? 1 : 0, rs[i], 1));
    const S = cts.reduce(addCt, zeroCt), R = mod(rs.reduce((s, v) => s + v, 0n));
    useKey(h);
    const sum = proveEq("sum", ctx(n), G.g, h, S.a, G.mul(S.b, G.inv(G.g)), R);
    return { ballot: { cts, range, sum }, rs };
  }
  const castBallot = (base: Uint8Array, h: E, n: number, choice: number): Ballot<E> => castBallotOpen(base, h, n, choice).ballot;

  /** 제출 전 표 감사(Benaloh): 공개된 난수로 다시 암호화해, 암호문이 정말 그 선택인지 확인한다. */
  function checkOpening(h: E, cts: Ct<E>[], choice: number, rs: bigint[]): boolean {
    if (rs.length !== cts.length || !rs.every(scalarOk)) return false;
    return cts.every((ct, i) => { const e = encrypt(h, i === choice ? 1n : 0n, rs[i]); return G.eq(e.a, ct.a) && G.eq(e.b, ct.b); });
  }
  function verifyBallot(base: Uint8Array, h: E, n: number, b: Ballot<E>): boolean {
    if (!b || !Array.isArray(b.cts) || b.cts.length !== n || !Array.isArray(b.range) || b.range.length !== n) return false;
    if (!b.cts.every((c) => c && G.valid(c.a) && G.valid(c.b))) return false;
    const ctx = ballotCtxOf(base, b.cts);
    for (let i = 0; i < n; i++) if (!verifyRange(ctx(i), h, b.cts[i], b.range[i], 1)) return false;
    const S = b.cts.reduce(addCt, zeroCt);
    useKey(h);
    return verifyEq("sum", ctx(n), G.g, h, S.a, G.mul(S.b, G.inv(G.g)), b.sum);
  }

  // ── 개표 ──
  const aggregate = (ballots: Ballot<E>[], n: number): Ct<E>[] =>
    Array.from({ length: n }, (_, i) => ballots.reduce((s, b) => addCt(s, b.cts[i]), zeroCt));

  /** 개표 위원 한 명의 부분 복호화 d = a^x 와 그 증명 */
  function partialDecrypt(ctx: Uint8Array, x: bigint, ct: Ct<E>): Share<E> {
    const d = G.exp(ct.a, x);
    return { d, proof: proveEq("dec", ctx, G.g, ct.a, pow(G.g, x), d, x) };
  }
  const verifyShare = (ctx: Uint8Array, hi: E, ct: Ct<E>, s: Share<E>) =>
    !!s && G.valid(s.d) && verifyEq("dec", ctx, G.g, ct.a, hi, s.d, s.proof);

  /**
   * 조각을 곱해 g^m 을 얻고, m 을 0..maxVotes 에서 찾는다. 칸이 많으면 dlogTable 로 만든 표를 대신 넘긴다.
   * weights 가 없으면 위원 전원의 조각을 그대로 곱한다 (n-of-n). 문턱 방식에서는 thresholdWeights 가 준 계수를 넘겨
   * ∏ d_j^λ_j 를 쓴다. 조각이 t 개 이상이고 서로 다른 위원의 것인지는 thresholdWeights 가 확인한다.
   */
  function combine(ct: Ct<E>, shares: E[], maxVotes: number | ((gm: E) => number), weights?: bigint[]): number {
    if (weights && weights.length !== shares.length) throw new Error("조각 수와 계수 수가 다릅니다");
    const d = weights ? shares.reduce((s, x, i) => G.mul(s, G.exp(x, weights[i])), G.id) : shares.reduce(G.mul, G.id);
    const gm = G.mul(ct.b, G.inv(d));
    if (typeof maxVotes === "function") return maxVotes(gm);
    let acc = G.id;
    for (let m = 0; m <= maxVotes; m++, acc = G.mul(acc, G.g)) if (G.eq(acc, gm)) return m;
    throw new Error("합계가 범위를 벗어났습니다 (표 수보다 큼)");
  }
  /** g^0..g^maxVotes 를 한 번만 계산해 두는 이산로그 표. 칸마다 다시 세지 않도록 순위 선택처럼 칸이 많은 문항에서 쓴다. */
  function dlogTable(maxVotes: number): (gm: E) => number {
    const t = new Map<string, number>();
    let acc = G.id;
    for (let m = 0; m <= maxVotes; m++, acc = G.mul(acc, G.g)) t.set(bytesToHex(G.enc(acc)), m);
    return (gm) => {
      const m = t.get(bytesToHex(G.enc(gm)));
      if (m === undefined) throw new Error("합계가 범위를 벗어났습니다 (표 수보다 큼)");
      return m;
    };
  }

  // ── 문턱 (t-of-n): Shamir 다항식, Feldman 커밋, 지수에서의 Lagrange 보간 ──
  const inverse = (x: bigint): bigint => {
    let r = 1n;
    for (let b = mod(x), e = G.q - 2n; e > 0n; e >>= 1n, b = (b * b) % G.q) if (e & 1n) r = (r * b) % G.q; // q 는 소수
    return r;
  };
  /** f(x) = Σ coefs[k]·x^k mod q */
  const polyEval = (coefs: bigint[], x: bigint): bigint => coefs.reduceRight((r, a) => mod(r * x + a), 0n);
  /** 계수의 커밋 C_k = g^coefs[k] */
  const polyCommit = (coefs: bigint[]): E[] => coefs.map((a) => pow(G.g, a));
  /** g^f(x) = ∏ C_k^(x^k). 계수를 몰라도 커밋만으로 계산한다. */
  const commitEval = (commits: E[], x: bigint): E => commits.reduceRight((r, c) => G.mul(G.exp(r, x), c), G.id);
  /** 받은 몫 s 가 커밋된 다항식의 x 에서의 값인가 (Feldman) */
  const verifyDealt = (commits: E[], x: bigint, s: bigint): boolean =>
    scalarOk(s) && commits.every(G.valid) && G.eq(pow(G.g, s), commitEval(commits, x));
  /** 점 xs 에서 0 으로의 Lagrange 계수 λ_j = ∏_{m≠j} x_m / (x_m − x_j). 점은 0 이 아니고 서로 달라야 한다. */
  function lagrangeAtZero(xs: bigint[]): bigint[] {
    const p = xs.map(mod);
    if (p.some((x) => x === 0n) || new Set(p).size !== p.length) throw new Error("위원 번호가 0 이거나 겹칩니다");
    return p.map((xj, j) => p.reduce((l, xm, m) => (m === j ? l : mod(l * xm * inverse(xm - xj))), 1n));
  }
  /** 문턱 복호화에 쓸 계수. 서로 다른 점이 t 개 이상이어야 한다 (모자라면 예외: t−1 개로는 복호화하지 않는다). */
  function thresholdWeights(xs: bigint[], t: number): bigint[] {
    if (!Number.isInteger(t) || t < 1 || xs.length < t) throw new Error("개표 위원 수가 문턱보다 적습니다");
    return lagrangeAtZero(xs);
  }

  return { G, H, recommit, proveEq, verifyEq, keygen, proveKnow, verifyKnow, verifyKey, combineKeys,
    polyEval, polyCommit, commitEval, verifyDealt, lagrangeAtZero, thresholdWeights, encrypt, addCt, proveRange, verifyRange,
    ballotCtx, castBallot, castBallotOpen, checkOpening, verifyBallot, aggregate, partialDecrypt, verifyShare, combine, dlogTable };
}

function defaultRnd(q: bigint) {
  return () => {
    const b = new Uint8Array(64); // 64바이트를 뽑아 줄이므로 편향은 무시할 수 있다
    globalThis.crypto.getRandomValues(b);
    return BigInt("0x" + bytesToHex(b)) % q;
  };
}
