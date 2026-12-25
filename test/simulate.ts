// 선거 한 번을 처음부터 끝까지 흉내 낸다 (발급 서비스·유권자·투표함·개표 위원의 역할을 차례로 수행).
import { blind, blindSign, finalize, generateIssuerKey } from "../src/token.ts";
import { assembleTally, castVote, chainNext, genesis, issuerKey, newToken, tokenMessage, trusteeDecrypt, trusteeKeygen,
  type BoardJson, type ElectionJson } from "../src/board.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const pick = (n: number) => Number(crypto.getRandomValues(new Uint32Array(1))[0] % n);

export async function simulate(o: { voters: number; contests: number[]; revote: boolean; trustees?: number; id?: string }) {
  const id = o.id ?? "sim-" + hex(crypto.getRandomValues(new Uint8Array(4)));
  const sk = await generateIssuerKey(2048);
  const keys = Array.from({ length: o.trustees ?? 3 }, (_, i) => trusteeKeygen(id, i));
  const election: ElectionJson = {
    id, title: "모의 선거", allowRevote: o.revote,
    contests: o.contests.map((n, k) => ({ title: `문항 ${k + 1}`, options: Array.from({ length: n }, (_, i) => `선택지 ${i + 1}`) })),
    issuerKey: { n: sk.n.toString(16), e: sk.e.toString(16) },
    trustees: keys.map((k) => k.pub),
  };
  const doc: BoardJson = { format: "gpyo-board/v1", election, entries: [], tally: null };
  const truth = o.contests.map((n) => Array(n).fill(0) as number[]);
  let prev = genesis(id);
  const submit = (token: string, signature: string, revision: number, choices: number[]) => {
    const v = castVote(election, token, choices);
    prev = chainNext(prev, token, revision, v.receipt);
    doc.entries.push({ token, signature, revision, ballot: v.ballot, receipt: v.receipt, chainHash: prev });
  };
  for (let i = 0; i < o.voters; i++) {
    const token = newToken(), msg = tokenMessage(id, token);
    const { blinded, inv } = blind(issuerKey(election), msg); // 유권자
    const signature = hex(finalize(issuerKey(election), msg, blindSign(sk, blinded), inv)); // 발급 서비스 → 유권자
    let choices = o.contests.map(pick);
    submit(token, signature, 0, choices);
    if (o.revote && i % 4 === 0) { choices = o.contests.map(pick); submit(token, signature, 1, choices); } // 표 수정
    choices.forEach((c, k) => truth[k][c]++);
  }
  doc.tally = assembleTally(doc, keys.map((k, i) => trusteeDecrypt(doc, i, k.x)));
  return { doc, truth };
}
