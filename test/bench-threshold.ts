// 문턱 방식의 크기와 시간을 잰다. 사용: npx tsx test/bench-threshold.ts <t> <n> [유권자 수=1300] [후보 수=5]
// 키 생성 의식: 위원 한 명이 라운드마다 쓰는 시간과 올리는 기록의 크기, 투표함이 기록 하나를 확인하는 시간.
// 개표: 순위 선택 문항 하나(후보 k명, 칸 k²개)에 표를 실제로 만들어 넣고, 위원 한 명의 부분 복호화·투표함의 조각 확인·합치기를 잰다.
// 투표권 서명(RSA)과 표의 검증은 재지 않는다 (방식과 무관하다. bench-ranked.ts 참고).
import { aggregateTrusted, castVote, checkPartial, contestShape, decCtx, electionKey, keyTag, newToken, tallyFromAggregate, type ElectionJson, type ShareJson } from "../src/board.ts";
import { dkgAccept, dkgNew, dkgNewSecret, dkgRound1, dkgRound2, dkgRound3, dkgSecretShare, dkgStatus, dkgStep, thresholdKey, type ConfirmRecord } from "../src/dkg.ts";
import { ristretto as G } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";

const [t, n, voters, k] = [+process.argv[2], +process.argv[3], +(process.argv[4] ?? 1300), +(process.argv[5] ?? 5)];
const S = scheme(G), id = "bench", hexS = (x: bigint) => x.toString(16).padStart(64, "0");
const clock = () => performance.now();
const median = (xs: number[]) => +[...xs].sort((a, b) => a - b)[xs.length >> 1].toFixed(1);
const timed = <T>(into: number[], f: () => T): T => { const t0 = clock(), r = f(); into.push(clock() - t0); return r; };
const bytes = (x: unknown) => JSON.stringify(x).length;

// ── 키 생성 의식 ──
const secrets = Array.from({ length: n }, dkgNewSecret);
const T = { r1: [] as number[], r2: [] as number[], r3: [] as number[], share: [] as number[], step: [] as number[], accept: [[], [], []] as number[][] };
let kg = dkgNew(t, n, "1");
const size = { key: 0, deal: 0, confirm: 0 };
for (let i = 0; i < n; i++) { const record = timed(T.r1, () => dkgRound1(id, kg, i, secrets[i])); size.key = bytes(record); kg = timed(T.accept[0], () => dkgAccept(id, kg, { kind: "key", trustee: i, record })); }
for (let i = 0; i < n; i++) { const record = timed(T.r2, () => dkgRound2(id, kg, i, secrets[i])); size.deal = bytes(record); kg = timed(T.accept[1], () => dkgAccept(id, kg, { kind: "deal", trustee: i, record })); }
for (let i = 0; i < n; i++) { const record = (timed(T.r3, () => dkgRound3(id, kg, i, secrets[i])) as { confirm: ConfirmRecord }).confirm; size.confirm = bytes(record); kg = timed(T.accept[2], () => dkgAccept(id, kg, { kind: "confirm", trustee: i, record })); }
for (let i = 0; i < n; i++) { timed(T.share, () => dkgSecretShare(id, kg, i, secrets[i])); timed(T.step, () => dkgStep(id, kg, i, secrets[i])); }
const tStatus: number[] = [], tKey: number[] = [];
for (let r = 0; r < 5; r++) { timed(tStatus, () => dkgStatus(id, kg)); timed(tKey, () => thresholdKey(id, kg)); }

// ── 개표 ──
const e: ElectionJson = { id, allowRevote: false, issuerKey: { n: "0", e: "0" }, keygen: kg,
  contests: [{ options: Array.from({ length: k }, (_, i) => `후보 ${i + 1}`), type: "ranked" }] };
const shape = contestShape(e.contests[0]), truth = Array(shape.cells).fill(0);
const entries: { token: string; revision: number; ballot: string }[] = [];
let t0 = clock();
for (let i = 0; i < voters; i++) {
  const cell = Math.floor(Math.random() * shape.cells), token = newToken();
  entries.push({ token, revision: 0, ballot: castVote(e, token, [shape.tuples![cell]]).ballot }); truth[cell]++;
}
const tCast = clock() - t0;
t0 = clock(); const { agg, counted } = aggregateTrusted(e, entries); const tAgg = clock() - t0;
const tag = keyTag(e), who = Array.from({ length: t }, (_, i) => n - 1 - i).reverse(); // 뒤의 t 명이 개표한다
const tDerive: number[] = [], tDec: number[] = [], tCheck: number[] = [];
const per: ShareJson[][][] = who.map((j) => {
  const x = BigInt("0x" + timed(tDerive, () => dkgSecretShare(id, kg, j, secrets[j])));
  const shares = timed(tDec, () => [agg[0].map((ct, o) => { const s = S.partialDecrypt(decCtx(id, 0, o, j, tag), x, ct); return { d: Buffer.from(s.d.toBytes()).toString("hex"), proof: { c: hexS(s.proof.c), z: hexS(s.proof.z) } }; })]);
  timed(tCheck, () => checkPartial(e, agg, j, shares));
  return shares;
});
const decryptions = [agg[0].map((_, o) => per.map((p) => p[0][o]))];
t0 = clock(); const counts = tallyFromAggregate(e, agg, decryptions, counted, who); const tTally = clock() - t0;
if (JSON.stringify(counts[0]) !== JSON.stringify(truth)) throw new Error("득표가 다름");
// 합치기만: 조각은 이미 확인했다고 보고 Lagrange 계수로 곱해 득표를 찾는다
const points = per.map((p) => p[0].map((s) => G.dec(Buffer.from(s.d, "hex"))));
t0 = clock(); const table = S.dlogTable(counted); const tTable = clock() - t0;
t0 = clock(); const w = S.thresholdWeights(who.map((j) => BigInt(j + 1)), t); agg[0].forEach((ct, o) => S.combine(ct, points.map((p) => p[o]), table, w)); const tCombine = clock() - t0;
t0 = clock(); electionKey(e); const tElectionKey = clock() - t0;

console.log(JSON.stringify({
  t, n,
  dkg: {
    trusteeMs: { round1: median(T.r1), round2: median(T.r2), round3: median(T.r3), secretShare: median(T.share), stepWhenDone: median(T.step) },
    trusteeTotalMs: +(median(T.r1) + median(T.r2) + median(T.r3)).toFixed(1),
    boxAcceptMs: { key: median(T.accept[0]), deal: median(T.accept[1]), confirm: median(T.accept[2]) },
    verifyWholeCeremonyMs: median(tKey), statusMs: median(tStatus),
    bytes: { key: size.key, deal: size.deal, confirm: size.confirm, perTrustee: size.key + size.deal + size.confirm, keygenRecord: bytes(kg) },
  },
  tally: {
    voters, cells: shape.cells, castAllBallotsMs: +tCast.toFixed(0), aggregateMs: +tAgg.toFixed(0),
    trusteeMs: { deriveShare: median(tDerive), partialDecryptAllCells: median(tDec) }, partialBytes: bytes(per[0]),
    boxMs: { checkOnePartial: median(tCheck), tallyFromAggregate: +tTally.toFixed(1), ofWhich: { electionKey: +tElectionKey.toFixed(1), dlogTable: +tTable.toFixed(1), lagrangeCombine: +tCombine.toFixed(1) } },
  },
}));
