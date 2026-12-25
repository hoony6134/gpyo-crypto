// 선거 한 번을 처음부터 끝까지 흉내 낸다 (발급 서비스·유권자·투표함·개표 위원의 역할을 차례로 수행).
import { blind, blindSign, finalize, generateIssuerKey } from "../src/token.ts";
import { assembleTally, castVote, chainNext, choiceCell, contestShape, genesis, issuerKey, newToken, tokenMessage, trusteeDecrypt, trusteeKeygen,
  type BoardJson, type Choice, type ContestJson, type ElectionJson } from "../src/board.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const pick = (n: number) => Number(crypto.getRandomValues(new Uint32Array(1))[0] % n);

/** 문항: 숫자는 선택지 n 개의 단일 선택, 객체는 순위 선택 (k = 후보 수) */
export type ContestSpec = number | { k: number; depth?: number; allowBlank?: boolean };
const contestOf = (c: ContestSpec, i: number): ContestJson => typeof c === "number"
  ? { title: `문항 ${i + 1}`, options: Array.from({ length: c }, (_, j) => `선택지 ${j + 1}`) }
  : { title: `문항 ${i + 1}`, options: Array.from({ length: c.k }, (_, j) => `후보 ${j + 1}`), type: "ranked",
      ...(c.depth === undefined ? {} : { depth: c.depth }), ...(c.allowBlank === undefined ? {} : { allowBlank: c.allowBlank }) };
/** 무작위 선택. 순위 선택은 허용된 조합 가운데 하나를 고르되, 앞 순위일수록 번호가 작은 후보 쪽으로 조금 치우치게 한다. */
function randomChoice(c: ContestJson): Choice {
  const s = contestShape(c);
  if (!s.ranked) return pick(s.cells);
  const len = s.blank && pick(10) === 0 ? 0 : 1 + pick(s.depth), left = c.options.map((_, i) => i), out: number[] = [];
  for (let r = 0; r < len; r++) out.push(left.splice(Math.min(pick(left.length), pick(left.length)), 1)[0]);
  return out;
}

export async function simulate(o: { voters: number; contests: ContestSpec[]; revote: boolean; trustees?: number; id?: string }) {
  const id = o.id ?? "sim-" + hex(crypto.getRandomValues(new Uint8Array(4)));
  const sk = await generateIssuerKey(2048);
  const keys = Array.from({ length: o.trustees ?? 3 }, (_, i) => trusteeKeygen(id, i));
  const election: ElectionJson = {
    id, title: "모의 선거", allowRevote: o.revote,
    contests: o.contests.map(contestOf),
    issuerKey: { n: sk.n.toString(16), e: sk.e.toString(16) },
    trustees: keys.map((k) => k.pub),
  };
  const doc: BoardJson = { format: "gpyo-board/v1", election, entries: [], tally: null };
  const truth = election.contests.map((c) => Array(contestShape(c).cells).fill(0) as number[]); // [문항][칸]
  const final: Choice[][] = []; // 유권자별로 마지막에 낸 선택
  let prev = genesis(id);
  const submit = (token: string, signature: string, revision: number, choices: Choice[]) => {
    const v = castVote(election, token, choices);
    prev = chainNext(prev, token, revision, v.receipt);
    doc.entries.push({ token, signature, revision, ballot: v.ballot, receipt: v.receipt, chainHash: prev });
  };
  for (let i = 0; i < o.voters; i++) {
    const token = newToken(), msg = tokenMessage(id, token);
    const { blinded, inv } = blind(issuerKey(election), msg); // 유권자
    const signature = hex(finalize(issuerKey(election), msg, blindSign(sk, blinded), inv)); // 발급 서비스 → 유권자
    let choices = election.contests.map(randomChoice);
    submit(token, signature, 0, choices);
    if (o.revote && i % 4 === 0) { choices = election.contests.map(randomChoice); submit(token, signature, 1, choices); } // 표 수정
    choices.forEach((c, k) => truth[k][choiceCell(election.contests[k], c)]++);
    final.push(choices);
  }
  doc.tally = assembleTally(doc, keys.map((k, i) => trusteeDecrypt(doc, i, k.x)));
  return { doc, truth, final, keys };
}
