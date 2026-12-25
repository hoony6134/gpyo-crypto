// 순위 선택 문항의 크기와 시간을 잰다. 사용: npx tsx test/bench-ranked.ts <후보 수> [유권자 수=1300] [위원 수=3]
// 투표권 서명(RSA)은 재지 않는다. 표 만들기·표 검증·합치기·부분 복호화·득표 찾기(이산로그)·탈락 이양 계산을 따로 잰다.
import { ristretto as G } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";
import { aggregateTrusted, castVote, checkBallot, contestShape, decCtx, electionKey, newToken, rankedOutcome, tallyFromAggregate, trusteeKeygen,
  type ElectionJson, type ShareJson } from "../src/board.ts";

const [k, voters, nTrustees] = [+process.argv[2], +(process.argv[3] ?? 1300), +(process.argv[4] ?? 3)];
const S = scheme(G), id = "bench", hexS = (x: bigint) => x.toString(16).padStart(64, "0");
const keys = Array.from({ length: nTrustees }, (_, i) => trusteeKeygen(id, i));
const e: ElectionJson = { id, allowRevote: false, issuerKey: { n: "0", e: "0" }, trustees: keys.map((x) => x.pub),
  contests: [{ options: Array.from({ length: k }, (_, i) => `후보 ${i + 1}`), type: "ranked" }] };
const shape = contestShape(e.contests[0]), pick = (n: number) => Math.floor(Math.random() * n);
const clock = () => performance.now(), ms = (t: number) => +(clock() - t).toFixed(1);
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[xs.length >> 1];

const { h } = electionKey(e);
const entries: { token: string; revision: number; ballot: string }[] = [], truth = Array(shape.cells).fill(0), prove: number[] = [], check: number[] = [];
for (let i = 0; i < voters; i++) {
  const cell = pick(shape.cells), token = newToken();
  let t = clock(); const v = castVote(e, token, [shape.tuples![cell]]); prove.push(clock() - t);
  t = clock(); checkBallot(e, h, token, v.ballot); check.push(clock() - t);
  entries.push({ token, revision: 0, ballot: v.ballot }); truth[cell]++;
}
let t = clock(); const { agg, counted } = aggregateTrusted(e, entries); const tAgg = ms(t);
t = clock();
const perTrustee: ShareJson[][] = keys.map((key, i) => agg[0].map((ct, o) => {
  const s = S.partialDecrypt(decCtx(id, 0, o, i), BigInt("0x" + key.x), ct);
  return { d: s.d.toHex(), proof: { c: hexS(s.proof.c), z: hexS(s.proof.z) } };
}));
const tDec = ms(t);
const decryptions = [agg[0].map((_, o) => perTrustee.map((p) => p[o]))];
t = clock(); const counts = tallyFromAggregate(e, agg, decryptions, counted); const tTally = ms(t);
t = clock(); const table = S.dlogTable(counted); const tTable = ms(t);
t = clock(); agg[0].forEach((ct, o) => S.combine(ct, perTrustee.map((p) => G.dec(Buffer.from(p[o].d, "hex"))), table)); const tLookup = ms(t);
t = clock(); const outcome = rankedOutcome(e.contests[0], counts[0]); const tRounds = ms(t);
if (JSON.stringify(counts[0]) !== JSON.stringify(truth)) throw new Error("득표가 다름");
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
console.log(JSON.stringify({ k, cells: shape.cells, voters, trustees: nTrustees, ballotBytes: entries[0].ballot.length,
  proveMs: { median: +median(prove).toFixed(1), total: +sum(prove).toFixed(0) }, checkMs: { median: +median(check).toFixed(1), total: +sum(check).toFixed(0) },
  aggregateMs: tAgg, decryptAllTrusteesMs: tDec, tallyFromAggregateMs: tTally, ofWhich: { dlogTableMs: tTable, dlogLookupsMs: tLookup }, roundsMs: tRounds,
  rounds: outcome.rounds.length, status: outcome.status }));
