// 선거 한 번을 처음부터 끝까지 흉내 낸다 (발급 서비스·유권자·투표함·개표 위원의 역할을 차례로 수행).
import { blind, blindSign, finalize, generateIssuerKey } from "../src/token.ts";
import { assembleTally, boardHead, castVote, chainNext, choiceCell, contestShape, genesisOf, issuerKey, newToken, tokenMessage, trusteeDecrypt, trusteeKeygen,
  type BoardJson, type Choice, type ContestJson, type ElectionJson } from "../src/board.ts";
import { dkgAccept, dkgNew, dkgNewSecret, dkgStep, type KeygenJson } from "../src/dkg.ts";

/**
 * 키 생성 의식을 처음부터 끝까지 돌린다: 위원마다 "올릴 것이 있으면 올린다"를 되풀이하고, 투표함 역할은 dkgAccept 가 한다.
 * order 는 한 바퀴 안에서 위원이 움직이는 순서 (며칠에 걸쳐 제각각 접속하는 것을 흉내 낸다).
 */
export function ceremony(id: string, t: number, n: number, o: { name?: string; secrets?: string[]; order?: number[]; noConfirm?: number[] } = {}): { keygen: KeygenJson; secrets: string[] } {
  const secrets = o.secrets ?? Array.from({ length: n }, dkgNewSecret);
  let kg = dkgNew(t, n, o.name ?? "1");
  for (let round = 0; round < 3; round++) for (const i of o.order ?? secrets.map((_, i) => i)) {
    const step = dkgStep(id, kg, i, secrets[i]);
    if (step.action === "confirm" && o.noConfirm?.includes(i)) continue; // 확인을 올리지 않는 위원
    if (step.action === "key" || step.action === "deal" || step.action === "confirm") kg = dkgAccept(id, kg, { kind: step.action, trustee: i, record: step.record } as Parameters<typeof dkgAccept>[2]);
    else if (step.action !== "wait" && step.action !== "done") throw new Error("의식이 중단됨: " + JSON.stringify(step));
  }
  return { keygen: kg, secrets };
}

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

/** threshold 를 주면 문턱 방식: n 명이 키 생성 의식을 치르고, decryptors(기본: 앞의 t 명)만 개표에 참여한다. */
export async function simulate(o: { voters: number; contests: ContestSpec[]; revote: boolean; trustees?: number; id?: string;
  threshold?: { t: number; n: number; decryptors?: number[]; secrets?: string[] } }) {
  const id = o.id ?? "sim-" + hex(crypto.getRandomValues(new Uint8Array(4)));
  const sk = await generateIssuerKey(2048);
  const th = o.threshold, dkg = th ? ceremony(id, th.t, th.n, { secrets: th.secrets }) : null;
  const keys = th ? [] : Array.from({ length: o.trustees ?? 3 }, (_, i) => trusteeKeygen(id, i));
  const election: ElectionJson = {
    id, title: "모의 선거", allowRevote: o.revote,
    contests: o.contests.map(contestOf),
    issuerKey: { n: sk.n.toString(16), e: sk.e.toString(16) },
    ...(dkg ? { keygen: dkg.keygen } : { trustees: keys.map((k) => k.pub) }),
  };
  const doc: BoardJson = { format: "gpyo-board/v1", election, entries: [], tally: null };
  const truth = election.contests.map((c) => Array(contestShape(c).cells).fill(0) as number[]); // [문항][칸]
  const final: Choice[][] = []; // 유권자별로 마지막에 낸 선택
  let prev = genesisOf(election);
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
  const who = th ? th.decryptors ?? Array.from({ length: th.t }, (_, i) => i) : [];
  const head = boardHead(doc); // 모의 실험에서는 게시판을 만든 쪽이 곧 공고하는 쪽이다
  doc.tally = dkg ? assembleTally(doc, who.map((i) => trusteeDecrypt(doc, i, dkg.secrets[i], head)), who) : assembleTally(doc, keys.map((k, i) => trusteeDecrypt(doc, i, k.x, head)));
  return { doc, truth, final, keys, secrets: dkg?.secrets ?? [] };
}
