// 문턱 방식의 시험 기록을 내보낸다. gpyo-verify 가 이 파일들만 보고 검증하고, 위원 쪽 계산도 따로 구현해 견준다.
// 사용: npx tsx test/export-threshold.ts <board-threshold.json> <dkg.json> [유권자 수]
// 비밀은 시험용으로 공개된 값이다 (SHA-256("gpyo test secret|<선거 id>|<위원>")). 실제 선거에 쓰면 안 된다.
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { ceremony, simulate } from "./simulate.ts";
import { complaint, dealWithBadShare } from "./dkg-forge.ts";
import { dkgAccept, dkgNew, dkgRound1, dkgRound2, dkgRound3, dkgSecretShare, dkgStatus, thresholdKey, type KeygenJson } from "../src/dkg.ts";
import { electionPublicKey, trusteeVerificationKeys, type ElectionJson } from "../src/board.ts";

const [boardOut, dkgOut, voters = "10"] = process.argv.slice(2);
const secretsOf = (id: string, n: number) => Array.from({ length: n }, (_, i) => createHash("sha256").update(`gpyo test secret|${id}|${i}`).digest("hex"));
const expectOf = (id: string, kg: KeygenJson, secrets: string[]) => {
  const st = dkgStatus(id, kg);
  if (st.stage !== "complete") return st;
  const e = { id, keygen: kg } as ElectionJson;
  return { ...st, h: electionPublicKey(e), hs: trusteeVerificationKeys(e), r2: thresholdKey(id, kg).r2, x: secrets.map((s, i) => dkgSecretShare(id, kg, i, s)) };
};
const cases: { name: string; id: string; secrets: string[]; keygen: KeygenJson; expect: unknown }[] = [];
const add = (name: string, id: string, secrets: string[], keygen: KeygenJson) => cases.push({ name, id, secrets, keygen, expect: expectOf(id, keygen, secrets) });

// 1. 게시판 기록: 위원 3명 가운데 2명 (0번과 2번이 개표). 문항은 순위 선택 기록(vector-2)과 같은 모양이다.
const id = "vector-3", secrets = secretsOf(id, 3);
const { doc, truth } = await simulate({ voters: +voters, contests: [3, 2, { k: 3 }, { k: 3 }, { k: 4, depth: 1, allowBlank: true }], revote: true, id,
  threshold: { t: 2, n: 3, decryptors: [0, 2], secrets } });
writeFileSync(boardOut, JSON.stringify(doc, null, 1));
add("끝난 의식: 3명 가운데 2명 (board-threshold.json 의 선거)", id, secrets, doc.election.keygen!);

// 2. 끝난 의식: 여러 (t, n). 위원이 움직이는 순서를 섞는다
for (const [t, n, order] of [[3, 5, [4, 2, 0, 3, 1]], [3, 3, [2, 1, 0]], [1, 1, [0]], [1, 3, [1, 0, 2]], [5, 9, [8, 0, 7, 1, 6, 2, 5, 3, 4]]] as const) {
  const cid = `vector-dkg-${t}-of-${n}`, ss = secretsOf(cid, n);
  add(`끝난 의식: ${n}명 가운데 ${t}명`, cid, ss, ceremony(cid, t, n, { name: "attempt-2", secrets: ss, order: [...order] }).keygen);
}

// 3. 진행 중인 의식과 중단된 의식 (위원 4명 가운데 3명)
const pid = "vector-dkg-partial", ps = secretsOf(pid, 4);
let kg = dkgNew(3, 4, "1");
for (const i of [2, 0]) kg = dkgAccept(pid, kg, { kind: "key", trustee: i, record: dkgRound1(pid, kg, i, ps[i]) });
add("진행 중: 통신 키가 둘만 모임", pid, ps, kg);
for (const i of [1, 3]) kg = dkgAccept(pid, kg, { kind: "key", trustee: i, record: dkgRound1(pid, kg, i, ps[i]) });
const keysDone = kg;
for (const i of [3, 1, 0]) kg = dkgAccept(pid, kg, { kind: "deal", trustee: i, record: dkgRound2(pid, kg, i, ps[i]) });
add("진행 중: 분배가 셋만 모임", pid, ps, kg);
kg = dkgAccept(pid, kg, { kind: "deal", trustee: 2, record: dkgRound2(pid, kg, 2, ps[2]) });
const dealsDone = kg;
for (const i of [1, 2]) { const r = dkgRound3(pid, kg, i, ps[i]); if (!("confirm" in r)) throw new Error("불만"); kg = dkgAccept(pid, kg, { kind: "confirm", trustee: i, record: r.confirm }); }
add("진행 중: 확인이 둘만 모임", pid, ps, kg);
// 거짓 불만: 위원 0 이 맞는 몫을 받고도 위원 2 를 상대로 불만을 낸다
add("중단: 위원 0 의 거짓 불만 (위원 0 의 잘못)", pid, ps, dkgAccept(pid, kg, { kind: "complaint", record: complaint(pid, dealsDone, 0, 2, ps[0]) }));
// 틀린 몫: 위원 1 이 위원 3 에게 틀린 몫을 보낸다 (서명과 인증 태그는 맞다). 위원 3 이 불만을 내고, 나머지는 확인한다
kg = keysDone;
for (const i of [0, 2, 3]) kg = dkgAccept(pid, kg, { kind: "deal", trustee: i, record: dkgRound2(pid, kg, i, ps[i]) });
kg = dkgAccept(pid, kg, { kind: "deal", trustee: 1, record: dealWithBadShare(pid, keysDone, 1, 3, ps[1], dkgRound2(pid, keysDone, 1, ps[1])) });
for (const i of [0, 2, 3]) {
  const r = dkgRound3(pid, kg, i, ps[i]);
  if ("confirm" in r) kg = dkgAccept(pid, kg, { kind: "confirm", trustee: i, record: r.confirm });
  else for (const c of r.complaints) kg = dkgAccept(pid, kg, { kind: "complaint", record: c });
}
add("중단: 위원 1 이 위원 3 에게 틀린 몫을 보냄 (위원 1 의 잘못)", pid, ps, kg);

writeFileSync(dkgOut, JSON.stringify({ note: "시험용으로 공개된 비밀입니다. 실제 선거에 쓰지 마세요.", cases }, null, 1));
console.log("실제 득표:", JSON.stringify(truth), "기록된 결과:", JSON.stringify(doc.tally!.counts), "기록 수:", doc.entries.length, "의식 사례:", cases.length);
for (const c of cases) console.log(" ", c.name, "→", (c.expect as { stage: string }).stage, JSON.stringify((c.expect as { verdicts: unknown }).verdicts));
