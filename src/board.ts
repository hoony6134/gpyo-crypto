// 게시판 기록 형식 (gpyo-board/v1) 과 그 검증.
// 웹(표 만들기), 투표함(표 받기), 검증 도구가 모두 이 파일의 함수를 쓴다.
// 형식 명세는 PROTOCOL.md. 독립 검증기(gpyo-verify)는 이 코드를 쓰지 않고 명세만 보고 따로 구현한다.
import { sha256 } from "@noble/hashes/sha2.js";
import { ristretto as G, type RistrettoPoint as Pt } from "./group.ts";
import { type Ballot, type Ct, type EqProof } from "./scheme.ts";
import { checkIssuerPublic, verifySig, type IssuerPublic } from "./token.ts";
import { S, hex, hexP, hexS, parseP, parseS, te, unhex, type ProofJson } from "./codec.ts";
import { dkgSecretShare, thresholdKey, transcriptHash, type KeygenJson } from "./dkg.ts";

export type { ProofJson };
export type TrusteeJson = { h: string; pok: ProofJson };
/** 순위 선택의 개표 규칙. 선거 설정이며 암호 검증과는 무관하다 (PROTOCOL.md 8절). */
export type RankedRule = {
  denominator?: "continuing" | "valid" | "counted"; // 과반의 분모. 기본 continuing
  tieBreak?: "lookback" | "stop"; // 최저 득표 동률 처리. 기본 lookback
  order?: number[]; // 그래도 동률일 때 쓸 외부 결정(추첨 등): 앞에 적힌 후보부터 탈락
};
/** type 이 없으면 단일 선택(choice). ranked 는 순위 조합 하나를 고르는 문항이다 (PROTOCOL.md 3.1절). */
export type ContestJson = {
  title?: string;
  options: string[];
  type?: "choice" | "ranked";
  depth?: number; // ranked: 적을 수 있는 순위 수. 기본 2
  allowBlank?: boolean; // ranked: 아무 순위도 적지 않은 표(기권)를 허용. 기본 false
} & Pick<RankedRule, "denominator" | "tieBreak">;
export type ElectionJson = {
  id: string;
  title?: string;
  contests: ContestJson[];
  issuerKey: { n: string; e: string };
  trustees?: TrusteeJson[]; // 전원 방식(n-of-n): 위원마다 따로 만든 키. keygen 과 함께 쓸 수 없다
  keygen?: KeygenJson; // 문턱 방식(t-of-n): 끝난 키 생성 의식의 기록 (PROTOCOL.md 9절)
  allowRevote: boolean;
};
export type EntryJson = { token: string; signature: string; revision: number; ballot: string; receipt: string; chainHash: string };
export type ShareJson = { d: string; proof: ProofJson };
/** decryptions 는 [문항][칸][위원]. 문턱 방식에서는 trustees 에 복호화에 참여한 위원 번호를 오름차순으로 적고, 조각도 그 순서로 놓는다. */
export type TallyJson = { trustees?: number[]; decryptions: ShareJson[][][]; counts: number[][] };
export type BoardJson = { format: "gpyo-board/v1"; election: ElectionJson; entries: EntryJson[]; tally: TallyJson | null };

// ── 문맥 문자열 ──
// tag 는 키 꼬리표(keyTag)다. 전원 방식에서는 빈 문자열이라 이전과 한 바이트도 다르지 않고,
// 문턱 방식에서는 "|threshold|<t>|<n>|<R2>" 가 붙어 표·복호화 증명·체인이 그 키 생성 의식에 묶인다.
export const trusteeCtx = (id: string, i: number) => te.encode(`gpyo/trustee|${id}|${i}`);
export const ballotBase = (id: string, contest: number, token: string, tag = "") => te.encode(`gpyo/ballot|${id}|${contest}|${token}${tag}`);
export const rankedBase = (id: string, contest: number, token: string, options: number, depth: number, blank: boolean, tag = "") =>
  te.encode(`gpyo/ranked|${id}|${contest}|${token}|${options}|${depth}|${blank ? 1 : 0}${tag}`);
export const decCtx = (id: string, contest: number, option: number, trustee: number, tag = "") =>
  te.encode(`gpyo/dec|${id}|${contest}|${option}|${trustee}${tag}`);
export const tokenMessage = (id: string, token: string) => te.encode(`gpyo/token|${id}|${token}`);
export const genesis = (id: string, tag = "") => hex(sha256(te.encode(`gpyo/chain|${id}${tag}`)));
export const receiptOf = (ballot: string) => hex(sha256(te.encode(ballot)));
export const chainNext = (prev: string, token: string, revision: number, receipt: string) =>
  hex(sha256(te.encode(`${prev}|${token}|${revision}|${receipt}`)));
const ISSUER_HEX = /^[1-9a-f][0-9a-f]*$/; // 16진 소문자, 앞자리 0 없음: 같은 키를 적는 방법은 하나뿐이다
/**
 * 선거 설정의 발급 공개키. 표기(앞자리 0 없는 16진 소문자)와 값(e = 65537, n 은 2048~8192비트의 홀수)을 확인하고, 틀리면 예외 (PROTOCOL.md 4절).
 * 투표권을 청하는 브라우저, 받는 투표함, 검증하는 누구나 이 함수를 거친다.
 */
export function issuerKey(e: ElectionJson): IssuerPublic {
  const k = e?.issuerKey;
  if (!k || typeof k.n !== "string" || typeof k.e !== "string" || k.n.length > 2048 || k.e.length > 8 || !ISSUER_HEX.test(k.n) || !ISSUER_HEX.test(k.e))
    throw new Error("발급 공개키의 형식");
  const pk = { n: BigInt("0x" + k.n), e: BigInt("0x" + k.e) };
  checkIssuerPublic(pk);
  return pk;
}
export const newToken = () => hex(globalThis.crypto.getRandomValues(new Uint8Array(32)));

// ── 선거 지문 (PROTOCOL.md 5.1절) ──
const wellFormed = (s: string): boolean => {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { const d = s.charCodeAt(i + 1); if (!(d >= 0xdc00 && d <= 0xdfff)) return false; i++; }
    else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
};
const NAME = /^[A-Za-z0-9_]+$/;
/**
 * 표준형 C(x): 공백 없는 JSON, 객체의 항목은 이름순. 같은 값이면 어느 구현에서나 같은 문자열이 나온다.
 * 정수가 아닌 수, 짝 없는 대리 문자가 든 문자열, ASCII 영숫자·밑줄이 아닌 항목 이름은 거부한다. 값이 undefined 인 항목은 적지 않는다.
 */
export function canonicalJson(v: unknown): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") { if (!Number.isSafeInteger(v)) throw new Error("표준형: 정수가 아닌 수"); return String(v === 0 ? 0 : v); }
  if (typeof v === "string") { if (!wellFormed(v)) throw new Error("표준형: 올바른 유니코드가 아닌 문자열"); return JSON.stringify(v); }
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    const o = v as Record<string, unknown>, keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
    if (!keys.every((k) => NAME.test(k))) throw new Error("표준형: 항목 이름");
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(o[k])).join(",") + "}";
  }
  throw new Error("표준형: 쓸 수 없는 값");
}
/**
 * 선거 지문 F = SHA-256("gpyo/election|" + C(선거 설정)). 설정의 모든 것(id, 제목, 문항과 선택지의 이름·순서, 개표 규칙, 재투표 여부, 발급 키, 위원 키)을 덮는다.
 * v1 에서는 증명·체인에 들어가지 않는다: 공고된 값과 **견줄 때만** 뜻이 있다 (서버가 준 설정에서 계산한 값끼리 견주면 아무것도 견주지 않는 것과 같다).
 */
export const electionFingerprint = (e: ElectionJson): string => hex(sha256(te.encode("gpyo/election|" + canonicalJson(e))));
/**
 * 선거 설정의 모양을 확인한다 (PROTOCOL.md 5절). 틀리면 예외.
 * 템플릿 문자열과 참·거짓 판정은 아무 값이나 받아 준다: id 가 ["x"] 여도 "x" 로 읽히고, allowRevote 가 [] 여도 참이다.
 * 독립 검증기는 그런 기록을 거부하므로, 여기서 자료형까지 보아 두 구현의 판정이 갈리지 않게 한다.
 * 표준형으로 적을 수 없는 설정(정수가 아닌 수, 올바른 유니코드가 아닌 문자열, 영숫자·밑줄이 아닌 항목 이름)도 거부한다.
 */
export function checkElectionShape(e: ElectionJson): void {
  if (!e || typeof e !== "object" || Array.isArray(e)) throw new Error("선거 설정의 형식");
  if (typeof e.id !== "string" || e.id.length === 0) throw new Error("선거 id 는 빈 문자열이 아닌 문자열이어야 합니다");
  if (typeof e.allowRevote !== "boolean") throw new Error("allowRevote 는 true 또는 false 여야 합니다");
  if (e.title !== undefined && typeof e.title !== "string") throw new Error("선거 제목의 형식");
  if (!Array.isArray(e.contests) || e.contests.length < 1) throw new Error("문항이 없습니다");
  e.contests.forEach((c, k) => {
    if (!c || typeof c !== "object" || !Array.isArray(c.options) || c.options.length < 1 || !c.options.every((o) => typeof o === "string") || (c.title !== undefined && typeof c.title !== "string"))
      throw new Error(`문항 ${k}: 형식`);
  });
  canonicalJson(e);
}
/** 발급 키 지문 = SHA-256("gpyo/issuer|<n>|<e>"). 키가 4절의 조건에 맞지 않으면 예외. */
export function issuerKeyFingerprint(e: ElectionJson): string {
  issuerKey(e);
  return hex(sha256(te.encode(`gpyo/issuer|${e.issuerKey.n}|${e.issuerKey.e}`)));
}

// ── 개표 위원 ──
/** [개표 위원의 기기] 키 쌍을 만든다. x 는 기기 밖으로 내보내지 않는다. */
export function trusteeKeygen(electionId: string, index: number): { x: string; pub: TrusteeJson } {
  const k = S.keygen(trusteeCtx(electionId, index));
  return { x: hexS(k.x), pub: { h: hexP(k.h), pok: { c: hexS(k.pok.c), z: hexS(k.pok.z) } } };
}
/** 키 방식. 전원 방식이면 t = n. keygen 이 있으면 문턱 방식이고, 그때 trustees 가 함께 있으면 거부한다. */
export function keyMode(e: ElectionJson): { mode: "all" | "threshold"; t: number; n: number } {
  if (e.keygen !== undefined) {
    if (e.trustees !== undefined) throw new Error("trustees 와 keygen 을 함께 쓸 수 없습니다");
    transcriptHash(e.id, e.keygen); // 형식 확인
    return { mode: "threshold", t: e.keygen.t, n: e.keygen.n };
  }
  if (!Array.isArray(e.trustees) || e.trustees.length < 1) throw new Error("개표 위원이 없습니다");
  return { mode: "all", t: e.trustees.length, n: e.trustees.length };
}
/** 키 꼬리표: 전원 방식은 "", 문턱 방식은 "|threshold|<t>|<n>|<R2>" (R2 = 키 생성 의식의 기록 해시). 서명·증명은 electionKey 가 확인한다. */
export function keyTag(e: ElectionJson): string {
  const m = keyMode(e);
  return m.mode === "all" ? "" : `|threshold|${m.t}|${m.n}|${transcriptHash(e.id, e.keygen!)}`;
}
/** 이 선거의 체인 시작값. 투표함은 genesis(id) 대신 이것을 써야 한다 (문턱 방식에서는 값이 다르다). */
export const genesisOf = (e: ElectionJson) => genesis(e.id, keyTag(e));
/** 개표에 필요한 위원 수: 전원 방식은 n, 문턱 방식은 t */
export const decryptionsRequired = (e: ElectionJson) => keyMode(e).t;
let verified: { text: string; h: Pt; hs: Pt[] } | undefined;
/**
 * 키 기록의 증명을 모두 확인하고 선거 공개키 h 와 위원별 검증 키 hs 를 계산한다.
 * 전원 방식: hs = 위원 공개키, h = ∏ hs. 문턱 방식: 키 생성 의식을 처음부터 검증하고 커밋에서 h 와 hs 를 유도한다.
 */
export function electionKey(e: ElectionJson): { h: Pt; hs: Pt[] } {
  if (keyMode(e).mode === "threshold") {
    // 의식 전체의 검증은 표 한 장의 검증보다 훨씬 무겁다. 마지막으로 검증한 기록을 내용으로 기억해 둔다 (객체가 아니라 내용이 같아야 한다).
    const text = JSON.stringify([e.id, e.keygen]);
    if (verified?.text !== text) { const k = thresholdKey(e.id, e.keygen!); verified = { text, h: k.h, hs: k.hs }; }
    return { h: verified.h, hs: [...verified.hs] };
  }
  if (!Array.isArray(e.trustees) || e.trustees.length < 1) throw new Error("개표 위원이 없습니다");
  const hs = e.trustees.map((t, i) => {
    const h = parseP(t.h);
    if (!S.verifyKey(trusteeCtx(e.id, i), h, { c: parseS(t.pok.c), z: parseS(t.pok.z) })) throw new Error(`위원 ${i} 키 증명`);
    return h;
  });
  return { h: S.combineKeys(hs), hs };
}
/** 선거 공개키 (16진). 유권자에게 보여 줄 키 지문으로 쓸 수 있다. */
export const electionPublicKey = (e: ElectionJson): string => hexP(electionKey(e).h);
/** 위원별 검증 키 (16진). 문턱 방식에서는 누구나 공개된 커밋에서 계산한다. */
export const trusteeVerificationKeys = (e: ElectionJson): string[] => electionKey(e).hs.map(hexP);

// ── 문항의 모양 ──
/** 순위 선택 문항 하나의 칸 수 상한. 넘으면 선거를 만들 수 없다 (후보가 많으면 섞음 방식이 필요하다). */
export const MAX_RANKED_CELLS = 256;

/**
 * 순위 조합의 표준 순서. 칸 번호 = 이 배열에서의 위치.
 * (기권 허용이면 빈 조합 [] 이 맨 앞) → 길이 1 → 길이 2 → … → 길이 depth, 같은 길이 안에서는 선택지 번호의 사전순.
 * 예) k=3, depth=2: [0] [1] [2] [0,1] [0,2] [1,0] [1,2] [2,0] [2,1]
 */
export function rankedTuples(options: number, depth: number, blank = false): number[][] {
  if (!Number.isInteger(options) || options < 1 || !Number.isInteger(depth) || depth < 1 || depth > options) throw new Error("순위 선택 설정");
  let n = blank ? 1 : 0;
  for (let l = 1, w = 1; l <= depth; l++) { w *= options - l + 1; n += w; if (n > MAX_RANKED_CELLS) throw new Error("순위 조합이 너무 많습니다"); }
  const out: number[][] = blank ? [[]] : [];
  let level: number[][] = [[]];
  for (let l = 1; l <= depth; l++) {
    level = level.flatMap((t) => Array.from({ length: options }, (_, o) => o).filter((o) => !t.includes(o)).map((o) => [...t, o]));
    out.push(...level);
  }
  return out;
}

export type ContestShape = { ranked: boolean; options: number; depth: number; blank: boolean; cells: number; tuples: number[][] | null };
/** 문항 설정을 해석한다. 모르는 유형이나 잘못된 값은 거부한다. */
export function contestShape(c: ContestJson): ContestShape {
  if (!c || !Array.isArray(c.options) || c.options.length < 1) throw new Error("문항 형식");
  const options = c.options.length;
  if (c.type === undefined || c.type === "choice") {
    if (c.depth !== undefined || c.allowBlank !== undefined) throw new Error("단일 선택 문항에 순위 설정이 있습니다");
    return { ranked: false, options, depth: 1, blank: false, cells: options, tuples: null };
  }
  if (c.type !== "ranked") throw new Error("모르는 문항 유형");
  if (c.allowBlank !== undefined && typeof c.allowBlank !== "boolean") throw new Error("순위 선택 설정");
  const depth = c.depth === undefined ? 2 : c.depth, blank = c.allowBlank ?? false;
  const tuples = rankedTuples(options, depth, blank);
  return { ranked: true, options, depth, blank, cells: tuples.length, tuples };
}
/** 증명의 문맥 바탕. 순위 선택은 영역 이름이 다르고 조합을 정하는 값(선택지 수·순위 수·기권 허용)이 함께 묶인다. */
export function contestBase(e: ElectionJson, contest: number, token: string): Uint8Array {
  const s = contestShape(e.contests[contest]), tag = keyTag(e);
  return s.ranked ? rankedBase(e.id, contest, token, s.options, s.depth, s.blank, tag) : ballotBase(e.id, contest, token, tag);
}
/** 유권자의 선택을 칸 번호로 바꾼다. 단일 선택은 선택지 번호, 순위 선택은 [1순위, 2순위, …] (뒤 순위는 생략 가능). */
export function choiceCell(c: ContestJson, choice: number | number[]): number {
  const s = contestShape(c);
  if (!s.ranked) {
    if (typeof choice !== "number" || !Number.isInteger(choice) || choice < 0 || choice >= s.cells) throw new Error("선택이 범위를 벗어났습니다");
    return choice;
  }
  if (!Array.isArray(choice) || !choice.every((o) => Number.isInteger(o))) throw new Error("순위 선택은 [1순위, 2순위, …] 로 적습니다");
  const key = choice.join(","), i = s.tuples!.findIndex((t) => t.join(",") === key);
  if (i < 0) throw new Error("허용되지 않는 순위 조합입니다");
  return i;
}

// ── 표 ──
type Raw = [string[][], [string[], string[]][], [string, string]]; // [암호문들, 범위 증명들, 합계 증명]
/** 문항별 표를 표준 형태의 문자열로 적는다. */
export function encodeBallots(bs: Ballot<Pt>[]): string {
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
    const n = contestShape(e.contests[k]).cells;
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
export type Choice = number | number[]; // 단일 선택: 선택지 번호. 순위 선택: [1순위, 2순위, …]
export function castVote(e: ElectionJson, token: string, choices: Choice[]): { ballot: string; receipt: string; opening: string[][] } {
  if (choices.length !== e.contests.length) throw new Error("문항 수");
  const { h } = electionKey(e);
  const parts = choices.map((c, k) => S.castBallotOpen(contestBase(e, k, token), h, contestShape(e.contests[k]).cells, choiceCell(e.contests[k], c)));
  const ballot = encodeBallots(parts.map((p) => p.ballot));
  return { ballot, receipt: receiptOf(ballot), opening: parts.map((p) => p.rs.map(hexS)) };
}

/** [투표함·누구나] 표의 모든 증명을 확인한다. 틀리면 예외. */
export function checkBallot(e: ElectionJson, h: Pt, token: string, ballot: string): Ballot<Pt>[] {
  const bs = parseBallot(e, ballot);
  bs.forEach((b, k) => { if (!S.verifyBallot(contestBase(e, k, token), h, contestShape(e.contests[k]).cells, b)) throw new Error(`문항 ${k}: 증명`); });
  return bs;
}

/** [유권자·독립 도구] 제출 전 감사: 이 표가 정말 choices 를 담고 있는가. 감사한 표는 제출하지 않고 새로 만든다. */
export function auditBallot(e: ElectionJson, ballot: string, choices: Choice[], opening: string[][]): boolean {
  try {
    const { h } = electionKey(e);
    if (choices.length !== e.contests.length || opening.length !== e.contests.length) return false;
    return parseBallot(e, ballot).every((b, k) => S.checkOpening(h, b.cts, choiceCell(e.contests[k], choices[k]), opening[k].map(parseS)));
  } catch { return false; }
}

/**
 * 제출 전 감사의 기록 (PROTOCOL.md 7절). "표 열어 보기"를 고른 유권자에게 이 기록을 내려 주고, 유권자는 독립 도구(gpyo-verify 의 --audit)로 확인한다.
 * 토큰은 넣지 않는다 (v1 의 투표권은 가진 사람이면 누구나 쓸 수 있다). 열어 본 표는 제출하지 않는다.
 */
export type AuditRecordJson = { format: "gpyo-audit/v1"; election: ElectionJson; ballot: string; choices: Choice[]; opening: string[][] };
export const auditRecord = (e: ElectionJson, ballot: string, choices: Choice[], opening: string[][]): AuditRecordJson =>
  ({ format: "gpyo-audit/v1", election: e, ballot, choices: choices.map((c) => (typeof c === "number" ? c : [...c])), opening: opening.map((r) => [...r]) });
/**
 * 감사 기록을 확인한다 (auditBallot 과 같은 계산). 독립 도구와 같은 판정을 내는지 시험하기 위한 것이다.
 * 표를 만든 코드가 스스로 "확인됨"이라고 하는 것은 감사가 아니다: 화면에는 이 결과가 아니라 "독립 도구로 확인하세요"를 보여 줘야 한다.
 */
export function checkAuditRecord(r: AuditRecordJson): boolean {
  try {
    if (!r || typeof r !== "object" || r.format !== "gpyo-audit/v1" || Object.keys(r).sort().join() !== "ballot,choices,election,format,opening") return false;
    if (typeof r.ballot !== "string" || !Array.isArray(r.choices) || !Array.isArray(r.opening) || !r.opening.every((row) => Array.isArray(row))) return false;
    checkElectionShape(r.election); // 게시판과 같은 기준: 자료형이 다른 설정은 독립 검증기도 거부한다
    return auditBallot(r.election, r.ballot, r.choices, r.opening);
  } catch { return false; }
}

/** [투표함] 투표권 서명 확인 */
export function checkToken(e: ElectionJson, token: string, signature: string): boolean {
  try { unhex(token, 32); return verifySig(issuerKey(e), tokenMessage(e.id, token), unhex(signature)); } catch { return false; }
}

// ── 게시판 전체 ──
/** 집계에 들어가는 표를 고른다: 토큰마다 마지막 revision 하나. 체인·서명·증명을 모두 확인한다. */
export function countedBallots(doc: BoardJson): Ballot<Pt>[][] {
  if (!doc || typeof doc !== "object") throw new Error("형식");
  checkElectionShape(doc.election);
  if (!Array.isArray(doc.entries)) throw new Error("기록의 형식");
  const e = doc.election, { h } = electionKey(e);
  issuerKey(e); // 발급 공개키가 조건에 맞지 않으면 기록을 보기 전에 이유를 밝혀 거부한다
  const last = new Map<string, { rev: number; bs: Ballot<Pt>[] }>();
  let prev = genesisOf(e);
  doc.entries.forEach((en, i) => {
    if (!en || typeof en !== "object" || ![en.token, en.signature, en.ballot, en.receipt, en.chainHash].every((x) => typeof x === "string")) throw new Error(`기록 ${i}: 형식`);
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
  return doc.election.contests.map((c, k) => S.aggregate(counted.map((bs) => bs[k]), contestShape(c).cells));
}

/** 게시판의 머리: 기록 수와 마지막 체인 해시 (기록이 없으면 체인의 시작값). 검증은 하지 않는다. */
export type BoardHead = { entries: number; head: string };
/** 머리 확인을 건너뛰겠다는 명시적인 표시. 위원 프로그램에서는 쓰지 않는다 (PROTOCOL.md 10.2절). */
export type UnsafeNoHeadCheck = { unsafeSkipHeadCheck: true };
const HEAD = /^[0-9a-f]{64}$/;
export function boardHead(doc: BoardJson): BoardHead {
  const n = doc.entries.length;
  return { entries: n, head: n ? doc.entries[n - 1].chainHash : genesisOf(doc.election) };
}

/**
 * 검증 코드(또는 투표권 토큰)가 게시판에서 어떤 상태인지: 집계됨(counted) / 같은 투표권의 뒤 기록으로 대체됨(superseded) / 없음(missing).
 * index 는 그 기록의 번호, by 는 대체한 기록의 번호. 검증은 하지 않는다 (먼저 verifyBoard 나 countedBallots 로 기록을 확인한 뒤에 쓴다).
 * 내가 다시 투표하지 않았는데 superseded 라면 누군가 내 투표권으로 표를 덮어쓴 것이다.
 */
export type ReceiptStatus = { status: "counted"; index: number; revision: number } | { status: "superseded"; index: number; revision: number; by: number } | { status: "missing" };
export function receiptStatus(entries: Pick<EntryJson, "token" | "revision" | "receipt">[], receiptOrToken: string): ReceiptStatus {
  const last = new Map<string, number>(); // 토큰 → 마지막 기록의 번호
  entries.forEach((en, i) => last.set(en.token, i));
  let found: ReceiptStatus = { status: "missing" };
  entries.forEach((en, i) => {
    if (en.receipt !== receiptOrToken && en.token !== receiptOrToken) return;
    const by = last.get(en.token)!;
    if (by === i) found = { status: "counted", index: i, revision: en.revision };
    else if (found.status !== "counted") found = { status: "superseded", index: i, revision: en.revision, by };
  });
  return found;
}

/**
 * [개표 위원의 기기] 합친 암호문에 대한 자기 몫의 부분 복호화. 결과는 [문항][칸]. 게시판 전체를 먼저 검증한다.
 * secret: 전원 방식에서는 trusteeKeygen 의 x, 문턱 방식에서는 키 생성 의식에 쓴 32바이트 비밀 (복호화 몫은 기록에서 다시 계산한다).
 * expected: 공고된 게시판의 머리(기록 수와 마지막 체인 해시). 받은 게시판이 그것과 다르면 복호화하지 않는다.
 * 두 키 방식 모두에서 반드시 넘겨야 한다 (PROTOCOL.md 10.2절): 투표함이 일부만 담은 게시판(예: 표 한 장)을 주고
 * 그 "합계"의 복호화를 받아 가지 못하게 한다. 값은 서버가 준 게시판이 아니라 다른 경로(마감 공고 등)로 받은 것이어야 한다.
 * 확인 없이 복호화해야 하는 곳(시험, 모의 실험, 게시판을 스스로 만든 쪽)은 { unsafeSkipHeadCheck: true } 를 명시해야 한다.
 */
export function trusteeDecrypt(doc: BoardJson, index: number, secret: string, expected: BoardHead | UnsafeNoHeadCheck): ShareJson[][] {
  const e = doc.election, tag = keyTag(e);
  if (expected === undefined || expected === null || typeof expected !== "object")
    throw new Error("공고된 게시판 머리({ entries, head })가 없습니다: 확인 없이는 복호화하지 않습니다 (PROTOCOL.md 10.2절)");
  if ("unsafeSkipHeadCheck" in expected) {
    // 건너뛰기는 정확히 { unsafeSkipHeadCheck: true } 일 때만: 머리와 섞어 쓰거나 다른 값을 주면 실수로 본다
    if (expected.unsafeSkipHeadCheck !== true || Object.keys(expected).length !== 1) throw new Error("공고된 게시판 머리의 형식");
  } else {
    const got = boardHead(doc);
    if (!Number.isInteger(expected.entries) || expected.entries < 0 || typeof expected.head !== "string" || !HEAD.test(expected.head)) throw new Error("공고된 게시판 머리의 형식");
    if (got.entries !== expected.entries) throw new Error(`받은 게시판의 기록 수(${got.entries})가 공고된 수(${expected.entries})와 다릅니다: 복호화하지 않습니다`);
    if (got.head !== expected.head) throw new Error("받은 게시판의 마지막 체인 해시가 공고된 값과 다릅니다: 복호화하지 않습니다");
  }
  const agg = aggregateBoard(doc); // 체인·서명·증명을 모두 확인한다 (머리가 실제 기록에서 나온 값인지도 여기서 확인된다)
  const xi = parseS(e.keygen ? dkgSecretShare(e.id, e.keygen, index, secret) : secret);
  if (!e.keygen) {
    // 전원 방식: 게시판에 적힌 내 자리의 공개키가 정말 내 키인지 확인한다 (문턱 방식은 dkgSecretShare 가 같은 확인을 한다).
    // 서버가 내 자리의 키를 바꿔 적은 게시판이라면 여기서 알 수 있다.
    const { hs } = electionKey(e);
    if (!Number.isInteger(index) || index < 0 || index >= hs.length) throw new Error("위원 번호");
    if (!G.eq(G.exp(G.g, xi), hs[index])) throw new Error(`위원 ${index} 자리의 공개키는 이 비밀로 만든 것이 아닙니다: 복호화하지 않습니다`);
  }
  return agg.map((row, k) => row.map((ct, o) => {
    const s = S.partialDecrypt(decCtx(e.id, k, o, index, tag), xi, ct);
    return { d: hexP(s.d), proof: { c: hexS(s.proof.c), z: hexS(s.proof.z) } };
  }));
}
export const partialDecrypt = trusteeDecrypt;
/**
 * 위원별 결과 [위원][문항][칸] 를 게시판 형식 [문항][칸][위원] 으로 묶고 합계를 낸다.
 * 문턱 방식에서는 trustees 에 perTrustee 와 같은 순서로 위원 번호를 적는다 (오름차순, t 명 이상).
 */
export function assembleTally(doc: BoardJson, perTrustee: ShareJson[][][], trustees?: number[]): TallyJson {
  const decryptions = doc.election.contests.map((c, k) => Array.from({ length: contestShape(c).cells }, (_, o) => perTrustee.map((t) => t[k][o])));
  const head = trustees === undefined ? {} : { trustees };
  const counts = verifyBoard({ ...doc, tally: { ...head, decryptions, counts: [] } }, true);
  return { ...head, decryptions, counts };
}

/**
 * [투표함] 이미 받을 때 검증해 둔 표들로 합친 암호문을 만든다. 증명·서명·체인은 다시 확인하지 않는다.
 * 게시판 전체를 매번 다시 검증하지 않고 부분 복호화를 확인하려는 투표함 전용이다. 남이 준 기록에는 aggregateBoard 를 쓴다.
 */
export function aggregateTrusted(e: ElectionJson, entries: Pick<EntryJson, "token" | "revision" | "ballot">[]): { agg: Ct<Pt>[][]; counted: number } {
  const last = new Map<string, { rev: number; ballot: string }>();
  for (const en of entries) { const s = last.get(en.token); if (!s || en.revision > s.rev) last.set(en.token, { rev: en.revision, ballot: en.ballot }); }
  const bs = [...last.values()].map((v) => parseBallot(e, v.ballot));
  return { agg: e.contests.map((c, k) => S.aggregate(bs.map((b) => b[k]), contestShape(c).cells)), counted: bs.length };
}

/** 위원 한 명의 부분 복호화 [문항][선택지] 를 합친 암호문에 대해 확인한다. 틀리면 예외. */
export function checkTrusteeShares(e: ElectionJson, agg: Ct<Pt>[][], trustee: number, shares: ShareJson[][]): Pt[][] {
  return checkSharesWith(e, electionKey(e).hs, keyTag(e), agg, trustee, shares);
}
export const checkPartial = checkTrusteeShares;
function checkSharesWith(e: ElectionJson, hs: Pt[], tag: string, agg: Ct<Pt>[][], trustee: number, shares: ShareJson[][]): Pt[][] {
  if (!Number.isInteger(trustee) || trustee < 0 || trustee >= hs.length) throw new Error("위원 번호");
  if (!Array.isArray(shares) || shares.length !== agg.length) throw new Error("문항 수");
  return agg.map((row, k) => {
    if (!Array.isArray(shares[k]) || shares[k].length !== row.length) throw new Error("선택지 수");
    return row.map((ct, o) => {
      const s = shares[k][o];
      const d = parseP(s.d), proof: EqProof = { c: parseS(s.proof.c), z: parseS(s.proof.z) };
      if (!S.verifyShare(decCtx(e.id, k, o, trustee, tag), hs[trustee], ct, { d, proof })) throw new Error(`문항 ${k} 선택지 ${o} 위원 ${trustee}: 복호화 증명`);
      return d;
    });
  });
}

/** 문턱 방식의 개표에 참여한 위원 목록을 확인한다: 범위 안의 번호가 오름차순으로(겹치지 않게) t 개 이상. */
export function checkTallyTrustees(e: ElectionJson, trustees: unknown): number[] {
  const { mode, t, n } = keyMode(e);
  if (mode === "all") throw new Error("전원 방식의 개표에는 위원 목록을 적지 않습니다");
  if (!Array.isArray(trustees) || !trustees.every((j, p) => Number.isInteger(j) && j >= 0 && j < n && (p === 0 || j > trustees[p - 1])))
    throw new Error("위원 목록: 범위 안의 번호를 겹치지 않게 오름차순으로 적어야 합니다");
  if (trustees.length < t) throw new Error(`위원 수 부족: ${trustees.length}명으로는 복호화할 수 없습니다 (문턱 ${t})`);
  return trustees as number[];
}

/**
 * 합친 암호문과 부분 복호화로 득표를 낸다. decryptions 는 [문항][칸][위원].
 * 전원 방식: 위원 전원의 조각이 위원 번호 순서로 있어야 한다 (trustees 는 비운다).
 * 문턱 방식: trustees 에 적힌 위원(t 명 이상)의 조각이 그 순서로 있어야 하고, 모두 확인한 뒤 Lagrange 계수로 합친다.
 */
export function tallyFromAggregate(e: ElectionJson, agg: Ct<Pt>[][], decryptions: ShareJson[][][], counted: number, trustees?: number[]): number[][] {
  const { mode, n } = keyMode(e), { hs } = electionKey(e), tag = keyTag(e);
  if (mode === "all" && trustees !== undefined) throw new Error("전원 방식의 개표에는 위원 목록을 적지 않습니다");
  const who = mode === "all" ? Array.from({ length: n }, (_, t) => t) : checkTallyTrustees(e, trustees);
  const weights = mode === "all" ? undefined : S.thresholdWeights(who.map((j) => BigInt(j + 1)), keyMode(e).t);
  // 조각의 배열은 문항 수·칸 수·위원 수와 정확히 맞아야 한다 (남는 줄이나 배열 아닌 객체를 못 본 척하지 않는다)
  if (!Array.isArray(decryptions) || decryptions.length !== agg.length) throw new Error("문항 수");
  agg.forEach((row, k) => {
    if (!Array.isArray(decryptions[k]) || decryptions[k].length !== row.length) throw new Error(`문항 ${k}: 칸 수`);
    row.forEach((_, o) => { if (!Array.isArray(decryptions[k][o]) || decryptions[k][o].length !== who.length) throw new Error("조각 수"); });
  });
  const perTrustee = who.map((t, pos) => checkSharesWith(e, hs, tag, agg, t, agg.map((row, k) => row.map((_, o) => decryptions[k][o][pos]))));
  const dlog = S.dlogTable(counted); // g^0..g^표 수 를 한 번만 만든다
  return agg.map((row, k) => {
    const r = row.map((ct, o) => S.combine(ct, perTrustee.map((p) => p[k][o]), dlog, weights));
    if (r.reduce((a, b) => a + b, 0) !== counted) throw new Error(`문항 ${k}: 득표 합 ≠ 표 수`);
    return r;
  });
}

/** [누구나] 게시판 전체 검증. 성공하면 [문항][칸] 득표를 돌려주고 (순위 선택 문항은 조합별 표 수, rankedTuples 순서), 하나라도 틀리면 예외. */
export function verifyBoard(doc: BoardJson, skipCountCheck = false): number[][] {
  if (!doc || typeof doc !== "object" || doc.format !== "gpyo-board/v1") throw new Error("형식");
  const e = doc.election;
  const counted = countedBallots(doc);
  if (!doc.tally) throw new Error("아직 개표되지 않았습니다");
  if (typeof doc.tally !== "object" || Array.isArray(doc.tally)) throw new Error("개표 기록의 형식");
  const agg = e.contests.map((c, k) => S.aggregate(counted.map((bs) => bs[k]), contestShape(c).cells));
  const counts = tallyFromAggregate(e, agg, doc.tally.decryptions, counted.length, doc.tally.trustees);
  if (!skipCountCheck) {
    const pub = doc.tally.counts;
    if (!Array.isArray(pub) || !pub.every((r) => Array.isArray(r) && r.every((x) => Number.isInteger(x)))) throw new Error("발표된 결과의 형식: 득표는 정수의 배열이어야 합니다");
    if (JSON.stringify(counts) !== JSON.stringify(pub)) throw new Error("발표된 결과와 다시 계산한 결과가 다릅니다");
  }
  return counts;
}

// ── 순위 선택의 개표 (탈락·이양) ──
export type RankedRound = {
  tallies: (number | null)[]; // 후보별 이 단계의 득표. 이미 탈락한 후보는 null
  exhausted: number; // 남은 후보를 하나도 적지 않아 이 단계에서 기권 처리된 표 (누적)
  denominator: number; // 이 단계에서 과반을 따진 분모
  eliminated: number | null; // 이 단계에서 탈락한 후보
  tie?: "lookback" | "order"; // 최저 득표 동률을 무엇으로 풀었는가
};
export type RankedOutcome = {
  status: "elected" | "no-majority" | "tie"; // tie: 최저 득표 동률을 규칙으로 풀지 못함 → 선거관리 기구의 결정 필요
  winner: number | null;
  tied: number[];
  blank: number; // 아무 순위도 적지 않은 표
  valid: number; // 1순위를 적은 표
  rounds: RankedRound[];
};

/**
 * 조합별 표 수만으로 탈락·이양을 계산한다 (PROTOCOL.md 8절). 표를 한 장씩 열지 않고도 결과가 정확히 같다:
 * 표의 내용은 조합이 전부이고, 같은 조합의 표는 모든 단계에서 똑같이 움직이기 때문이다.
 * 입력만으로 결과가 정해지는 순수 함수다.
 */
export function rankedRounds(options: number, tuples: number[][], counts: number[], rule: RankedRule = {}): RankedOutcome {
  if (tuples.length !== counts.length || !counts.every((n) => Number.isInteger(n) && n >= 0)) throw new Error("조합별 표 수");
  const denominator = rule.denominator ?? "continuing", tieBreak = rule.tieBreak ?? "lookback";
  if (!["continuing", "valid", "counted"].includes(denominator) || !["lookback", "stop"].includes(tieBreak)) throw new Error("개표 규칙");
  const total = counts.reduce((a, b) => a + b, 0);
  const blank = tuples.reduce((s, t, i) => s + (t.length ? 0 : counts[i]), 0), valid = total - blank;
  const active = Array<boolean>(options).fill(true);
  const rounds: RankedRound[] = [];
  const done = (status: RankedOutcome["status"], winner: number | null, tied: number[] = []): RankedOutcome => ({ status, winner, tied, blank, valid, rounds });
  for (;;) {
    const t = Array<number>(options).fill(0);
    let exhausted = 0;
    tuples.forEach((tu, i) => {
      if (!tu.length) return;
      const first = tu.find((o) => active[o]);
      if (first === undefined) exhausted += counts[i]; else t[first] += counts[i];
    });
    const den = denominator === "continuing" ? valid - exhausted : denominator === "valid" ? valid : total;
    const round: RankedRound = { tallies: t.map((n, o) => (active[o] ? n : null)), exhausted, denominator: den, eliminated: null };
    rounds.push(round);
    const alive = t.map((_, o) => o).filter((o) => active[o]);
    const max = Math.max(...alive.map((o) => t[o]));
    if (2 * max > den) return done("elected", alive.find((o) => t[o] === max)!);
    if (alive.length === 1 || valid - exhausted === 0) return done("no-majority", null);
    const min = Math.min(...alive.map((o) => t[o]));
    let lowest = alive.filter((o) => t[o] === min);
    if (lowest.length > 1 && tieBreak === "lookback") {
      // 바로 앞 단계부터 거슬러 올라가며, 그 단계에서 더 적게 얻은 후보만 남긴다
      for (let r = rounds.length - 2; r >= 0 && lowest.length > 1; r--) {
        const m = Math.min(...lowest.map((o) => rounds[r].tallies[o]!));
        lowest = lowest.filter((o) => rounds[r].tallies[o] === m);
      }
      if (lowest.length === 1) round.tie = "lookback";
    }
    if (lowest.length > 1 && rule.order) {
      const pick = rule.order.find((o) => lowest.includes(o));
      if (pick !== undefined) { lowest = [pick]; round.tie = "order"; }
    }
    if (lowest.length > 1) return done("tie", null, lowest);
    round.eliminated = lowest[0];
    active[lowest[0]] = false;
  }
}

/** 순위 선택 문항의 조합별 표 수(verifyBoard 결과의 한 줄)로 개표 결과를 낸다. 규칙은 문항 설정을 따르고 rule 로 덮어쓸 수 있다. */
export function rankedOutcome(c: ContestJson, counts: number[], rule: RankedRule = {}): RankedOutcome {
  const s = contestShape(c);
  if (!s.ranked) throw new Error("순위 선택 문항이 아닙니다");
  return rankedRounds(s.options, s.tuples!, counts, { denominator: c.denominator, tieBreak: c.tieBreak, ...rule });
}
