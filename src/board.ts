// 게시판 기록 형식 (gpyo-board/v1) 과 그 검증.
// 웹(표 만들기), 투표함(표 받기), 검증 도구가 모두 이 파일의 함수를 쓴다.
// 형식 명세는 PROTOCOL.md. 독립 검증기(gpyo-verify)는 이 코드를 쓰지 않고 명세만 보고 따로 구현한다.
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { ristretto as G, type RistrettoPoint as Pt } from "./group.ts";
import { scheme, type Ballot, type Ct, type EqProof } from "./scheme.ts";
import { verifySig, type IssuerPublic } from "./token.ts";

const S = scheme(G);
const te = new TextEncoder();
const HEX = /^[0-9a-f]*$/;
const hex = bytesToHex;
const unhex = (s: string, len?: number): Uint8Array => {
  if (typeof s !== "string" || !HEX.test(s) || s.length % 2 || (len !== undefined && s.length !== len * 2)) throw new Error("hex");
  return hexToBytes(s);
};
const hexS = (x: bigint) => x.toString(16).padStart(64, "0");
const parseS = (s: string): bigint => { const x = BigInt("0x" + hex(unhex(s, 32))); if (x >= G.q) throw new Error("scalar"); return x; };
const hexP = (p: Pt) => hex(G.enc(p));
const parseP = (s: string): Pt => G.dec(unhex(s, 32));

export type ProofJson = { c: string; z: string };
export type TrusteeJson = { h: string; pok: ProofJson };
export type ElectionJson = {
  id: string;
  title?: string;
  contests: { title?: string; options: string[] }[];
  issuerKey: { n: string; e: string };
  trustees: TrusteeJson[];
  allowRevote: boolean;
};
export type EntryJson = { token: string; signature: string; revision: number; ballot: string; receipt: string; chainHash: string };
export type ShareJson = { d: string; proof: ProofJson };
export type TallyJson = { decryptions: ShareJson[][][]; counts: number[][] }; // [문항][선택지][위원]
export type BoardJson = { format: "gpyo-board/v1"; election: ElectionJson; entries: EntryJson[]; tally: TallyJson | null };

// ── 문맥 문자열 ──
export const trusteeCtx = (id: string, i: number) => te.encode(`gpyo/trustee|${id}|${i}`);
export const ballotBase = (id: string, contest: number, token: string) => te.encode(`gpyo/ballot|${id}|${contest}|${token}`);
export const decCtx = (id: string, contest: number, option: number, trustee: number) => te.encode(`gpyo/dec|${id}|${contest}|${option}|${trustee}`);
export const tokenMessage = (id: string, token: string) => te.encode(`gpyo/token|${id}|${token}`);
export const genesis = (id: string) => hex(sha256(te.encode(`gpyo/chain|${id}`)));
export const receiptOf = (ballot: string) => hex(sha256(te.encode(ballot)));
export const chainNext = (prev: string, token: string, revision: number, receipt: string) =>
  hex(sha256(te.encode(`${prev}|${token}|${revision}|${receipt}`)));
export const issuerKey = (e: ElectionJson): IssuerPublic => ({ n: BigInt("0x" + e.issuerKey.n), e: BigInt("0x" + e.issuerKey.e) });
export const newToken = () => hex(globalThis.crypto.getRandomValues(new Uint8Array(32)));

// ── 개표 위원 ──
/** [개표 위원의 기기] 키 쌍을 만든다. x 는 기기 밖으로 내보내지 않는다. */
export function trusteeKeygen(electionId: string, index: number): { x: string; pub: TrusteeJson } {
  const k = S.keygen(trusteeCtx(electionId, index));
  return { x: hexS(k.x), pub: { h: hexP(k.h), pok: { c: hexS(k.pok.c), z: hexS(k.pok.z) } } };
}
/** 위원 공개키의 증명을 모두 확인하고 선거 공개키를 계산한다. */
export function electionKey(e: ElectionJson): { h: Pt; hs: Pt[] } {
  if (!Array.isArray(e.trustees) || e.trustees.length < 1) throw new Error("개표 위원이 없습니다");
  const hs = e.trustees.map((t, i) => {
    const h = parseP(t.h);
    if (!S.verifyKey(trusteeCtx(e.id, i), h, { c: parseS(t.pok.c), z: parseS(t.pok.z) })) throw new Error(`위원 ${i} 키 증명`);
    return h;
  });
  return { h: S.combineKeys(hs), hs };
}

// ── 표 ──
type Raw = [string[][], [string[], string[]][], [string, string]]; // [암호문들, 범위 증명들, 합계 증명]
function encodeBallots(bs: Ballot<Pt>[]): string {
  const raw: Raw[] = bs.map((b) => [
    b.cts.map((c) => [hexP(c.a), hexP(c.b)]),
    b.range.map((p) => [p.c.map(hexS), p.z.map(hexS)] as [string[], string[]]),
    [hexS(b.sum.c), hexS(b.sum.z)],
  ]);
  return JSON.stringify([1, raw]);
}
/** 엄격한 해석: 표준 형태와 한 글자라도 다르면 거부한다 (같은 표가 다른 검증 코드를 갖지 못하게). */
export function parseBallot(e: ElectionJson, ballot: string): Ballot<Pt>[] {
  const v = JSON.parse(ballot);
  if (!Array.isArray(v) || v.length !== 2 || v[0] !== 1 || !Array.isArray(v[1]) || v[1].length !== e.contests.length) throw new Error("표 형식");
  const bs: Ballot<Pt>[] = v[1].map((r: Raw, k: number) => {
    const n = e.contests[k].options.length;
    if (!Array.isArray(r) || r.length !== 3 || r[0].length !== n || r[1].length !== n || r[2].length !== 2) throw new Error("칸 수");
    return {
      cts: r[0].map((c) => { if (c.length !== 2) throw new Error("암호문"); return { a: parseP(c[0]), b: parseP(c[1]) }; }),
      range: r[1].map((p) => { if (p.length !== 2 || p[0].length !== 2 || p[1].length !== 2) throw new Error("증명"); return { c: p[0].map(parseS), z: p[1].map(parseS) }; }),
      sum: { c: parseS(r[2][0]), z: parseS(r[2][1]) },
    };
  });
  if (encodeBallots(bs) !== ballot) throw new Error("표준 형태가 아님");
  return bs;
}

/** [유권자의 브라우저] 문항별 선택으로 표를 만든다. opening 은 제출 전 감사에만 쓰고, 제출하는 표에서는 버린다. */
export function castVote(e: ElectionJson, token: string, choices: number[]): { ballot: string; receipt: string; opening: string[][] } {
  if (choices.length !== e.contests.length) throw new Error("문항 수");
  const { h } = electionKey(e);
  const parts = choices.map((c, k) => S.castBallotOpen(ballotBase(e.id, k, token), h, e.contests[k].options.length, c));
  const ballot = encodeBallots(parts.map((p) => p.ballot));
  return { ballot, receipt: receiptOf(ballot), opening: parts.map((p) => p.rs.map(hexS)) };
}

/** [투표함·누구나] 표의 모든 증명을 확인한다. 틀리면 예외. */
export function checkBallot(e: ElectionJson, h: Pt, token: string, ballot: string): Ballot<Pt>[] {
  const bs = parseBallot(e, ballot);
  bs.forEach((b, k) => { if (!S.verifyBallot(ballotBase(e.id, k, token), h, e.contests[k].options.length, b)) throw new Error(`문항 ${k}: 증명`); });
  return bs;
}

/** [유권자·독립 도구] 제출 전 감사: 이 표가 정말 choices 를 담고 있는가. 감사한 표는 제출하지 않고 새로 만든다. */
export function auditBallot(e: ElectionJson, ballot: string, choices: number[], opening: string[][]): boolean {
  try {
    const { h } = electionKey(e);
    return parseBallot(e, ballot).every((b, k) => S.checkOpening(h, b.cts, choices[k], opening[k].map(parseS)));
  } catch { return false; }
}

/** [투표함] 투표권 서명 확인 */
export function checkToken(e: ElectionJson, token: string, signature: string): boolean {
  try { unhex(token, 32); return verifySig(issuerKey(e), tokenMessage(e.id, token), unhex(signature)); } catch { return false; }
}

// ── 게시판 전체 ──
/** 집계에 들어가는 표를 고른다: 토큰마다 마지막 revision 하나. 체인·서명·증명을 모두 확인한다. */
export function countedBallots(doc: BoardJson): Ballot<Pt>[][] {
  const e = doc.election, { h } = electionKey(e);
  const last = new Map<string, { rev: number; bs: Ballot<Pt>[] }>();
  let prev = genesis(e.id);
  doc.entries.forEach((en, i) => {
    if (!checkToken(e, en.token, en.signature)) throw new Error(`기록 ${i}: 투표권 서명`);
    const seen = last.get(en.token);
    if (!Number.isInteger(en.revision) || en.revision !== (seen ? seen.rev + 1 : 0)) throw new Error(`기록 ${i}: 투표권 중복 또는 revision 오류`);
    if (seen && !e.allowRevote) throw new Error(`기록 ${i}: 재투표가 허용되지 않은 선거`);
    const bs = checkBallot(e, h, en.token, en.ballot);
    if (receiptOf(en.ballot) !== en.receipt) throw new Error(`기록 ${i}: 검증 코드`);
    prev = chainNext(prev, en.token, en.revision, en.receipt);
    if (prev !== en.chainHash) throw new Error(`기록 ${i}: 체인`);
    last.set(en.token, { rev: en.revision, bs });
  });
  return [...last.values()].map((v) => v.bs);
}
export function aggregateBoard(doc: BoardJson): Ct<Pt>[][] {
  const counted = countedBallots(doc);
  return doc.election.contests.map((c, k) => S.aggregate(counted.map((bs) => bs[k]), c.options.length));
}

/** [개표 위원의 기기] 합친 암호문에 대한 자기 몫의 부분 복호화. 결과는 [문항][선택지]. */
export function trusteeDecrypt(doc: BoardJson, index: number, x: string): ShareJson[][] {
  const xi = parseS(x);
  return aggregateBoard(doc).map((row, k) => row.map((ct, o) => {
    const s = S.partialDecrypt(decCtx(doc.election.id, k, o, index), xi, ct);
    return { d: hexP(s.d), proof: { c: hexS(s.proof.c), z: hexS(s.proof.z) } };
  }));
}
/** 위원별 결과 [위원][문항][선택지] 를 게시판 형식 [문항][선택지][위원] 으로 묶고 합계를 낸다. */
export function assembleTally(doc: BoardJson, perTrustee: ShareJson[][][]): TallyJson {
  const decryptions = doc.election.contests.map((c, k) => c.options.map((_, o) => perTrustee.map((t) => t[k][o])));
  const counts = verifyBoard({ ...doc, tally: { decryptions, counts: [] } }, true);
  return { decryptions, counts };
}

/**
 * [투표함] 이미 받을 때 검증해 둔 표들로 합친 암호문을 만든다. 증명·서명·체인은 다시 확인하지 않는다.
 * 게시판 전체를 매번 다시 검증하지 않고 부분 복호화를 확인하려는 투표함 전용이다. 남이 준 기록에는 aggregateBoard 를 쓴다.
 */
export function aggregateTrusted(e: ElectionJson, entries: Pick<EntryJson, "token" | "revision" | "ballot">[]): { agg: Ct<Pt>[][]; counted: number } {
  const last = new Map<string, { rev: number; ballot: string }>();
  for (const en of entries) { const s = last.get(en.token); if (!s || en.revision > s.rev) last.set(en.token, { rev: en.revision, ballot: en.ballot }); }
  const bs = [...last.values()].map((v) => parseBallot(e, v.ballot));
  return { agg: e.contests.map((c, k) => S.aggregate(bs.map((b) => b[k]), c.options.length)), counted: bs.length };
}

/** 위원 한 명의 부분 복호화 [문항][선택지] 를 합친 암호문에 대해 확인한다. 틀리면 예외. */
export function checkTrusteeShares(e: ElectionJson, agg: Ct<Pt>[][], trustee: number, shares: ShareJson[][]): Pt[][] {
  const { hs } = electionKey(e);
  if (!Number.isInteger(trustee) || trustee < 0 || trustee >= hs.length) throw new Error("위원 번호");
  if (!Array.isArray(shares) || shares.length !== agg.length) throw new Error("문항 수");
  return agg.map((row, k) => {
    if (!Array.isArray(shares[k]) || shares[k].length !== row.length) throw new Error("선택지 수");
    return row.map((ct, o) => {
      const s = shares[k][o];
      const d = parseP(s.d), proof: EqProof = { c: parseS(s.proof.c), z: parseS(s.proof.z) };
      if (!S.verifyShare(decCtx(e.id, k, o, trustee), hs[trustee], ct, { d, proof })) throw new Error(`문항 ${k} 선택지 ${o} 위원 ${trustee}: 복호화 증명`);
      return d;
    });
  });
}

/** 합친 암호문과 위원 전원의 부분 복호화로 득표를 낸다. decryptions 는 [문항][선택지][위원]. */
export function tallyFromAggregate(e: ElectionJson, agg: Ct<Pt>[][], decryptions: ShareJson[][][], counted: number): number[][] {
  const n = e.trustees.length;
  const perTrustee = Array.from({ length: n }, (_, t) =>
    checkTrusteeShares(e, agg, t, agg.map((row, k) => row.map((_, o) => {
      if (decryptions[k]?.[o]?.length !== n) throw new Error("조각 수");
      return decryptions[k][o][t];
    }))));
  return agg.map((row, k) => {
    const r = row.map((ct, o) => S.combine(ct, perTrustee.map((p) => p[k][o]), counted));
    if (r.reduce((a, b) => a + b, 0) !== counted) throw new Error(`문항 ${k}: 득표 합 ≠ 표 수`);
    return r;
  });
}

/** [누구나] 게시판 전체 검증. 성공하면 [문항][선택지] 득표를 돌려주고, 하나라도 틀리면 예외. */
export function verifyBoard(doc: BoardJson, skipCountCheck = false): number[][] {
  if (doc.format !== "gpyo-board/v1") throw new Error("형식");
  const e = doc.election;
  const counted = countedBallots(doc);
  if (!doc.tally) throw new Error("아직 개표되지 않았습니다");
  const agg = e.contests.map((c, k) => S.aggregate(counted.map((bs) => bs[k]), c.options.length));
  const counts = tallyFromAggregate(e, agg, doc.tally.decryptions, counted.length);
  if (!skipCountCheck && JSON.stringify(counts) !== JSON.stringify(doc.tally.counts)) throw new Error("발표된 결과와 다시 계산한 결과가 다릅니다");
  return counts;
}
