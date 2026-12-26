// 문턱(t-of-n) 개표 위원 키: 분배자 없는 키 생성 의식과 문턱 복호화 (PROTOCOL.md 9절).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ceremony, simulate } from "./simulate.ts";
import { blindConfirm, coefficients, complaint, dealWithBadShare, resignDeal } from "./dkg-forge.ts";
import { ristretto as G } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";
import {
  aggregateBoard, aggregateTrusted, assembleTally, ballotBase, boardHead, castVote, checkBallot, checkPartial, checkTallyTrustees, decCtx, decryptionsRequired,
  dkgAccept, dkgNew, dkgNewSecret, dkgRound1, dkgRound2, dkgRound3, dkgSecretShare, dkgStatus, dkgStep, electionKey, electionPublicKey, genesis, genesisOf,
  keyMode, keyTag, newToken, parseBallot, partialDecrypt, tallyFromAggregate, thresholdKey, transcriptHash, trusteeDecrypt, trusteeVerificationKeys, verifyBoard,
  type BoardJson, type ElectionJson, type KeygenJson,
} from "../src/index.ts";

const S = scheme(G);
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const hexP = (p: { toBytes(): Uint8Array }) => Buffer.from(p.toBytes()).toString("hex");
const subsets = (n: number, size: number): number[][] =>
  size === 0 ? [[]] : n < size ? [] : [...subsets(n - 1, size), ...subsets(n - 1, size - 1).map((s) => [...s, n - 1])];
const el = (id: string, keygen: KeygenJson) => ({ id, keygen } as ElectionJson);
const ds = (rows: { d: string }[][]) => rows.map((r) => r.map((x) => x.d));
const shuffled = (n: number) => Array.from({ length: n }, (_, i) => i).sort(() => Math.random() - 0.5);

test("키 생성 의식: 여러 (t, n) 에서 끝까지 가고, 공개키·검증 키·복호화 몫이 서로 맞는다", () => {
  for (const [t, n] of [[1, 1], [2, 2], [2, 3], [3, 5], [4, 4], [5, 9]]) {
    const id = `dkg-${t}-${n}`, { keygen: kg, secrets } = ceremony(id, t, n, { order: shuffled(n) });
    assert.deepEqual(dkgStatus(id, kg), { stage: "complete", waiting: [], verdicts: [] });
    const key = thresholdKey(id, kg), xs = secrets.map((s, i) => BigInt("0x" + dkgSecretShare(id, kg, i, s)));
    // 검증 키 = g^몫. 선거 공개키 = 상수항 커밋의 곱
    xs.forEach((x, j) => assert.ok(G.eq(G.exp(G.g, x), key.hs[j])));
    assert.ok(G.eq(key.h, kg.deals.reduce((p, d) => G.mul(p, G.dec(Buffer.from(d!.commitments[0], "hex"))), G.id)));
    assert.equal(electionPublicKey(el(id, kg)), hexP(key.h));
    assert.deepEqual(trusteeVerificationKeys(el(id, kg)), key.hs.map(hexP));
    assert.deepEqual(keyMode(el(id, kg)), { mode: "threshold", t, n });
    assert.equal(decryptionsRequired(el(id, kg)), t);
    assert.equal(keyTag(el(id, kg)), `|threshold|${t}|${n}|${transcriptHash(id, kg)}`);
    // 선거 개인키(어디에도 만들어지지 않는 값)는 위원 전원의 상수항의 합이다. 어느 t 명의 몫으로 보간해도 그 값이 나온다
    const x0 = secrets.reduce((s, sec) => (s + coefficients(id, kg, sec)[0]) % G.q, 0n);
    assert.ok(G.eq(G.exp(G.g, x0), key.h));
    for (const who of subsets(n, t).slice(0, 12)) {
      const l = S.lagrangeAtZero(who.map((j) => BigInt(j + 1)));
      assert.equal(who.reduce((s, j, p) => (s + l[p] * xs[j]) % G.q, 0n), x0);
    }
    if (t > 1) for (const who of subsets(n, t - 1).slice(0, 12)) {
      const l = S.lagrangeAtZero(who.map((j) => BigInt(j + 1)));
      assert.notEqual(who.reduce((s, j, p) => (s + l[p] * xs[j]) % G.q, 0n), x0);
    }
  }
});

test("키 생성 의식: 같은 비밀과 같은 기록에서는 바이트까지 같은 기록이 나온다 (비밀 하나만 간직하면 된다)", () => {
  const id = "dkg-det", secrets = [dkgNewSecret(), dkgNewSecret(), dkgNewSecret()];
  let kg = dkgNew(2, 3, "1");
  const k0 = dkgRound1(id, kg, 0, secrets[0]);
  assert.deepEqual(dkgRound1(id, kg, 0, secrets[0]), k0);
  assert.notDeepEqual(dkgRound1(id, kg, 1, secrets[0]).sig, k0.sig); // 자리가 서명에 묶인다
  assert.notEqual(dkgRound1(id + "x", kg, 0, secrets[0]).e, k0.e); // 선거마다, 의식마다, (t, n) 마다 다른 통신 키
  assert.notEqual(dkgRound1(id, dkgNew(2, 3, "2"), 0, secrets[0]).e, k0.e);
  assert.notEqual(dkgRound1(id, dkgNew(3, 3, "1"), 0, secrets[0]).e, k0.e);
  for (let i = 0; i < 3; i++) kg = dkgAccept(id, kg, { kind: "key", trustee: i, record: dkgRound1(id, kg, i, secrets[i]) });
  const d0 = dkgRound2(id, kg, 0, secrets[0]);
  assert.deepEqual(dkgRound2(id, kg, 0, secrets[0]), d0);
  for (let i = 0; i < 3; i++) kg = dkgAccept(id, kg, { kind: "deal", trustee: i, record: dkgRound2(id, kg, i, secrets[i]) });
  assert.deepEqual(dkgRound3(id, kg, 0, secrets[0]), dkgRound3(id, kg, 0, secrets[0]));
  for (let i = 0; i < 3; i++) kg = dkgAccept(id, kg, { kind: "confirm", trustee: i, record: (dkgRound3(id, kg, i, secrets[i]) as { confirm: { sig: { c: string; z: string } } }).confirm });
  // 처음부터 다시 돌려도 같은 기록이다. JSON 으로 저장했다 읽어도 같다
  assert.deepEqual(ceremony(id, 2, 3, { secrets, order: [2, 0, 1] }).keygen, kg);
  assert.equal(dkgSecretShare(id, clone(kg), 1, secrets[1]), dkgSecretShare(id, kg, 1, secrets[1]));
  assert.deepEqual(dkgStep(id, kg, 2, secrets[2]), { action: "done" });
});

test("키 생성 의식: 명단이 다르면 전혀 다른 다항식을 쓴다 (투표함이 위원마다 다른 명단을 보여 줘도 몫이 새지 않는다)", () => {
  const id = "dkg-roster", secrets = [dkgNewSecret(), dkgNewSecret(), dkgNewSecret()], puppet = dkgNewSecret();
  let real = dkgNew(2, 3, "1"), fake = dkgNew(2, 3, "1");
  for (let i = 0; i < 3; i++) real = dkgAccept(id, real, { kind: "key", trustee: i, record: dkgRound1(id, real, i, secrets[i]) });
  // 투표함이 위원 0 에게만 2번 자리를 자기 키로 바꾼 명단을 보여 준다
  for (let i = 0; i < 3; i++) fake = dkgAccept(id, fake, { kind: "key", trustee: i, record: dkgRound1(id, fake, i, i === 2 ? puppet : secrets[i]) });
  const a = dkgRound2(id, real, 0, secrets[0]), b = dkgRound2(id, fake, 0, secrets[0]);
  a.commitments.forEach((c, k) => assert.notEqual(c, b.commitments[k]));
  assert.notDeepEqual(coefficients(id, real, secrets[0]), coefficients(id, fake, secrets[0]));
  // 가짜 명단에서 만든 분배는 진짜 명단의 기록에 들어갈 수 없다
  assert.throws(() => dkgAccept(id, real, { kind: "deal", trustee: 0, record: b }), /분배 서명/);
});

test("키 생성 의식: 투표함은 틀린 기록·남의 자리·단계를 건너뛴 기록·바꿔치기를 받지 않는다", () => {
  const id = "dkg-box", secrets = [dkgNewSecret(), dkgNewSecret(), dkgNewSecret()];
  const k = (kg: KeygenJson, i: number, s = secrets[i]) => ({ kind: "key" as const, trustee: i, record: dkgRound1(id, kg, i, s) });
  let kg = dkgNew(2, 3, "1");
  assert.deepEqual(dkgStatus(id, kg), { stage: "keys", waiting: [0, 1, 2], verdicts: [] });
  kg = dkgAccept(id, kg, k(kg, 0));
  assert.deepEqual(dkgAccept(id, kg, k(kg, 0)), kg); // 같은 기록을 다시 올리는 것은 괜찮다
  assert.throws(() => dkgAccept(id, kg, k(kg, 0, dkgNewSecret())), /이미 다른 기록/);
  assert.throws(() => dkgAccept(id, kg, { ...k(kg, 0), trustee: 1 }), /통신 키 서명/); // 남의 자리에
  assert.throws(() => dkgAccept(id, kg, k(kg, 1, secrets[0])), /같은 통신 키/); // 한 사람이 두 자리를 차지
  assert.throws(() => dkgAccept(id, kg, { ...k(kg, 1), trustee: 3 }), /위원 번호/);
  assert.throws(() => dkgAccept(id + "x", kg, k(kg, 1)), /통신 키 서명/); // 다른 선거
  assert.throws(() => dkgAccept(id, { ...kg, ceremony: "2" }, k(kg, 1)), /통신 키 서명/); // 다른 의식
  assert.throws(() => dkgAccept(id, kg, { kind: "key", trustee: 1, record: { ...k(kg, 1).record, extra: 1 } as never }), /형식/);
  assert.throws(() => dkgRound2(id, kg, 0, secrets[0]), /아직/);
  assert.deepEqual(dkgStep(id, kg, 0, secrets[0]), { action: "wait", stage: "keys", waiting: [1, 2] });
  kg = dkgAccept(id, dkgAccept(id, kg, k(kg, 1)), k(kg, 2));
  // 같은 통신 키를 두 자리에 둘 수 없다 (자리가 서명에 묶여 있어 애초에 서명이 맞지 않는다)
  assert.throws(() => dkgStatus(id, { ...kg, keys: [kg.keys[0], kg.keys[0], kg.keys[2]] }), /통신 키 서명/);
  assert.throws(() => dkgRound2(id, kg, 0, secrets[1]), /내 것이 아닙니다/);
  const d = (kg2: KeygenJson, i: number) => ({ kind: "deal" as const, trustee: i, record: dkgRound2(id, kg2, i, secrets[i]) });
  assert.throws(() => dkgAccept(id, kg, { ...d(kg, 0), trustee: 1 }), /몫의 형식/); // 자기 자리가 null 이 아니다
  const moved = d(kg, 0); moved.record.shares = [moved.record.shares[1], null, moved.record.shares[2]];
  assert.throws(() => dkgAccept(id, kg, { ...moved, trustee: 1 }), /분배 서명/);
  const tampered = d(kg, 0); tampered.record.commitments[1] = tampered.record.commitments[0];
  assert.throws(() => dkgAccept(id, kg, tampered), /분배 서명/);
  assert.throws(() => dkgAccept(id, kg, { kind: "deal", trustee: 0, record: { ...d(kg, 0).record, commitments: d(kg, 0).record.commitments.slice(0, 1) } }), /커밋 수/);
  kg = dkgAccept(id, kg, d(kg, 0));
  assert.throws(() => dkgRound3(id, kg, 0, secrets[0]), /아직/);
  assert.throws(() => thresholdKey(id, kg), /끝나지 않았습니다/);
  assert.throws(() => electionKey(el(id, kg)), /끝나지 않았습니다/);
  kg = dkgAccept(id, dkgAccept(id, kg, d(kg, 1)), d(kg, 2));
  const c = (i: number) => ({ kind: "confirm" as const, trustee: i, record: (dkgRound3(id, kg, i, secrets[i]) as { confirm: { sig: { c: string; z: string } } }).confirm });
  assert.throws(() => dkgAccept(id, kg, { ...c(0), trustee: 1 }), /확인 서명/);
  kg = dkgAccept(id, dkgAccept(id, kg, c(0)), c(1));
  assert.deepEqual(dkgStatus(id, kg), { stage: "confirms", waiting: [2], verdicts: [] });
  assert.throws(() => electionKey(el(id, kg)), /끝나지 않았습니다/); // 한 명이라도 확인하지 않으면 선거 공개키는 없다
  assert.throws(() => dkgSecretShare(id, kg, 0, secrets[0]), /끝나지 않았습니다/);
  kg = dkgAccept(id, kg, c(2));
  assert.equal(dkgStatus(id, kg).stage, "complete");
  assert.throws(() => dkgSecretShare(id, kg, 0, secrets[1]), /내 것이 아닙니다/);
  assert.throws(() => dkgSecretShare(id, kg, 1, dkgNewSecret()), /내 것이 아닙니다/);
  // 순서가 뒤섞인 기록: 통신 키가 빠졌는데 분배가 있다
  assert.throws(() => dkgStatus(id, { ...kg, keys: [null, kg.keys[1], kg.keys[2]] }), /모이기 전에/);
  // 형식: 문턱 설정, 의식 이름, 선거 id
  for (const bad of [{ t: 0 }, { t: 4 }, { n: 33 }, { t: 2.5 }, { ceremony: "a|b" }, { ceremony: "" }, { mode: "all" }, { extra: 1 }])
    assert.throws(() => dkgStatus(id, { ...kg, ...bad } as never), Error, JSON.stringify(bad));
  assert.throws(() => dkgStatus("a|b", kg), /선거 id/);
});

test("틀린 몫: 받은 위원이 불만을 내고, 누구나 보낸 위원의 잘못임을 확인하며, 의식은 무효가 된다", () => {
  const id = "dkg-bad", secrets = Array.from({ length: 4 }, dkgNewSecret);
  let kg = dkgNew(3, 4, "1");
  for (let i = 0; i < 4; i++) kg = dkgAccept(id, kg, { kind: "key", trustee: i, record: dkgRound1(id, kg, i, secrets[i]) });
  const keys = kg;
  // 위원 1 이 위원 3 에게 틀린 몫을 보낸다. 서명과 인증 태그는 맞아서 투표함은 알 수 없다
  for (let i = 0; i < 4; i++) {
    const honest = dkgRound2(id, keys, i, secrets[i]);
    kg = dkgAccept(id, kg, { kind: "deal", trustee: i, record: i === 1 ? dealWithBadShare(id, keys, 1, 3, secrets[1], honest) : honest });
  }
  const r3 = dkgRound3(id, kg, 3, secrets[3]);
  assert.ok("complaints" in r3 && r3.complaints.length === 1 && r3.complaints[0].against === 1);
  assert.deepEqual(dkgRound3(id, kg, 3, secrets[3]), r3); // 불만도 같은 입력에서 같은 바이트
  for (const i of [0, 2]) kg = dkgAccept(id, kg, { kind: "confirm", trustee: i, record: (dkgRound3(id, kg, i, secrets[i]) as { confirm: never }).confirm });
  // 위원 1 은 자기 분배가 규약대로 만든 것과 달라 스스로도 확인하지 않는다. 확인을 지어내 서명해도 위원 3 의 확인은 만들 수 없다
  assert.throws(() => dkgRound3(id, kg, 1, secrets[1]), /내가 만든 것과 다릅니다/);
  kg = dkgAccept(id, kg, { kind: "confirm", trustee: 1, record: blindConfirm(id, kg, 1, secrets[1]) });
  assert.deepEqual(dkgStatus(id, kg), { stage: "confirms", waiting: [3], verdicts: [] });
  assert.throws(() => dkgAccept(id, kg, { kind: "confirm", trustee: 3, record: blindConfirm(id, kg, 3, secrets[1]) }), /확인 서명/);
  assert.throws(() => electionKey(el(id, kg)), /끝나지 않았습니다/);
  const before = kg;
  kg = dkgAccept(id, kg, { kind: "complaint", record: (r3 as { complaints: never[] }).complaints[0] });
  assert.deepEqual(dkgStatus(id, kg), { stage: "aborted", waiting: [], verdicts: [{ by: 3, against: 1, atFault: 1 }] });
  assert.throws(() => electionKey(el(id, kg)), /불만 제기로 중단/);
  assert.deepEqual(dkgStep(id, kg, 0, secrets[0]), { action: "aborted", verdicts: [{ by: 3, against: 1, atFault: 1 }] });
  assert.deepEqual(dkgStep(id, before, 3, secrets[3]), { action: "complaints", records: (r3 as { complaints: never[] }).complaints });
  // 불만은 지어낼 수 없다: 공유 비밀이 틀리거나, 남의 불만을 다른 이름·다른 상대로 옮기면 거부
  const good = (r3 as { complaints: { by: number; against: number; k: string; proof: { c: string; z: string } }[] }).complaints[0];
  for (const bad of [{ ...good, k: before.keys[0]!.e }, { ...good, by: 2 }, { ...good, against: 0 }, { ...good, by: 1, against: 3 }])
    assert.throws(() => dkgAccept(id, before, { kind: "complaint", record: bad }), /공유 비밀 증명/);
  assert.throws(() => dkgAccept(id, before, { kind: "complaint", record: { ...good, against: 3 } }), /위원 번호/);
  // 인증 태그가 틀린 암호문(쓰레기)을 서명해 보낸 경우도 보낸 위원의 잘못이다
  const junk = clone(dkgRound2(id, keys, 1, secrets[1])); junk.shares[3] = "00".repeat(64);
  let kg2 = keys;
  for (let i = 0; i < 4; i++) kg2 = dkgAccept(id, kg2, { kind: "deal", trustee: i, record: i === 1 ? resignDeal(id, keys, 1, secrets[1], junk) : dkgRound2(id, keys, i, secrets[i]) });
  const r = dkgRound3(id, kg2, 3, secrets[3]) as { complaints: never[] };
  assert.deepEqual(dkgStatus(id, dkgAccept(id, kg2, { kind: "complaint", record: r.complaints[0] })).verdicts, [{ by: 3, against: 1, atFault: 1 }]);
});

test("거짓 불만: 맞는 몫을 받고 불만을 내면 불만을 낸 위원의 잘못으로 판정된다 (의식은 역시 무효)", () => {
  const id = "dkg-false", { keygen: kg, secrets } = ceremony(id, 2, 3, { noConfirm: [0] });
  assert.deepEqual(dkgStatus(id, kg), { stage: "confirms", waiting: [0], verdicts: [] });
  const c = complaint(id, kg, 0, 2, secrets[0]);
  const aborted = dkgAccept(id, kg, { kind: "complaint", record: c });
  assert.deepEqual(dkgStatus(id, aborted), { stage: "aborted", waiting: [], verdicts: [{ by: 0, against: 2, atFault: 0 }] });
  assert.throws(() => electionKey(el(id, aborted)), /불만 제기로 중단/);
  assert.throws(() => dkgSecretShare(id, aborted, 1, secrets[1]), /불만 제기로 중단/);
  assert.deepEqual(dkgAccept(id, aborted, { kind: "complaint", record: c }), aborted); // 같은 불만을 다시 올려도 그대로
  // 다른 의식·다른 선거에서 만든 불만은 옮겨 올 수 없다
  const other = ceremony(id, 2, 3, { secrets, name: "2", noConfirm: [0] }).keygen;
  assert.throws(() => dkgAccept(id, other, { kind: "complaint", record: c }), /공유 비밀 증명/);
});

test("확인과 불만은 둘 중 하나: 확인한 위원의 불만도, 불만을 낸 위원의 확인도 받지 않는다. n 명이 확인한 의식은 뒤집을 수 없다", () => {
  const id = "dkg-final", { keygen: open, secrets } = ceremony(id, 2, 3, { noConfirm: [0] });
  const confirm0 = (dkgRound3(id, open, 0, secrets[0]) as { confirm: { sig: { c: string; z: string } } }).confirm;
  const done = dkgAccept(id, open, { kind: "confirm", trustee: 0, record: confirm0 });
  assert.equal(dkgStatus(id, done).stage, "complete");
  const key = electionPublicKey(el(id, done));
  // 끝난 의식: 누가 내든 불만은 거부된다 (진짜 공유 비밀과 증명을 붙여도)
  for (const [by, against] of [[0, 2], [1, 0], [2, 1]]) {
    const c = complaint(id, done, by, against, secrets[by]);
    assert.throws(() => dkgAccept(id, done, { kind: "complaint", record: c }), /확인한 위원은 불만을 낼 수 없습니다/);
    // 투표함을 거치지 않고 기록에 끼워 넣어도 검증에서 거부된다 (중단으로 판정되지 않는다)
    assert.throws(() => dkgStatus(id, { ...done, complaints: [c] }), /확인한 위원은 불만을 낼 수 없습니다/);
    assert.throws(() => electionKey(el(id, { ...done, complaints: [c] })), /확인한 위원은 불만을 낼 수 없습니다/);
  }
  assert.equal(electionPublicKey(el(id, done)), key);
  // 진행 중: 이미 확인한 위원 1 은 불만을 낼 수 없고, 아직 확인하지 않은 위원 0 은 낼 수 있다
  assert.throws(() => dkgAccept(id, open, { kind: "complaint", record: complaint(id, open, 1, 0, secrets[1]) }), /확인한 위원은 불만을 낼 수 없습니다/);
  const aborted = dkgAccept(id, open, { kind: "complaint", record: complaint(id, open, 0, 2, secrets[0]) });
  assert.equal(dkgStatus(id, aborted).stage, "aborted");
  // 불만을 낸 위원 0 의 확인은 받지 않는다
  assert.throws(() => dkgAccept(id, aborted, { kind: "confirm", trustee: 0, record: confirm0 }), /확인한 위원은 불만을 낼 수 없습니다/);
  assert.throws(() => dkgStatus(id, { ...aborted, confirms: [confirm0, aborted.confirms[1], aborted.confirms[2]] }), /확인한 위원은 불만을 낼 수 없습니다/);
});

/** 객체마다 항목 순서를 뒤집고 섞는다 (배열의 순서는 그대로). 저장소가 JSON 객체의 항목 순서를 지켜 주지 않는 경우를 흉내 낸다. */
function reorder<T>(v: T, flip = true): T {
  if (Array.isArray(v)) return v.map((x) => reorder(x, flip)) as T;
  if (v === null || typeof v !== "object") return v;
  const keys = Object.keys(v as object);
  const order = flip ? [...keys].reverse() : [...keys].sort(() => Math.random() - 0.5);
  return Object.fromEntries(order.map((k) => [k, reorder((v as Record<string, unknown>)[k], flip)])) as T;
}

test("항목 순서: 기록의 JSON 객체 항목 순서가 바뀌어 돌아와도 위원·투표함·검증이 모두 그대로 돌아간다", async () => {
  const { doc, secrets } = await board(), e = doc.election, id = e.id, kg = e.keygen!;
  for (const flip of [true, false]) {
    const kg2 = reorder(kg, flip);
    if (flip) assert.notEqual(JSON.stringify(kg2), JSON.stringify(kg));
    assert.deepEqual(kg2, kg); // 내용은 같다
    assert.deepEqual(dkgStatus(id, kg2), { stage: "complete", waiting: [], verdicts: [] });
    assert.equal(transcriptHash(id, kg2), transcriptHash(id, kg));
    secrets.forEach((s, i) => {
      assert.deepEqual(dkgStep(id, kg2, i, s), { action: "done" });
      assert.equal(dkgSecretShare(id, kg2, i, s), dkgSecretShare(id, kg, i, s));
    });
    // 같은 기록을 (원래 순서로든 바뀐 순서로든) 다시 올리는 것은 괜찮고, 기록은 달라지지 않는다
    for (const [from, to] of [[kg, kg2], [kg2, kg], [kg2, kg2]]) for (let i = 0; i < kg.n; i++) {
      assert.deepEqual(dkgAccept(id, to, { kind: "key", trustee: i, record: from.keys[i]! }), kg);
      assert.deepEqual(dkgAccept(id, to, { kind: "deal", trustee: i, record: from.deals[i]! }), kg);
      assert.deepEqual(dkgAccept(id, to, { kind: "confirm", trustee: i, record: from.confirms[i]! }), kg);
    }
    // 그래도 다른 기록으로 바꿔치기는 못 한다
    assert.throws(() => dkgAccept(id, kg2, { kind: "key", trustee: 0, record: kg.keys[1]! }), /이미 다른 기록/);
    assert.throws(() => dkgAccept(id, kg2, { kind: "deal", trustee: 0, record: { ...kg.deals[0]!, sig: kg.deals[1]!.sig } }), /이미 다른 기록/);
    assert.throws(() => dkgAccept(id, kg2, { kind: "confirm", trustee: 0, record: kg.confirms[1]! }), /이미 다른 기록/);
    // 게시판 전체도 마찬가지: 복호화 조각이 바이트까지 같고 검증 결과가 같다
    const doc2 = reorder(doc, flip);
    assert.deepEqual(verifyBoard(doc2), doc.tally!.counts);
    assert.equal(keyTag(doc2.election), keyTag(e));
    const d2 = trusteeDecrypt(doc2, 2, secrets[2], boardHead(doc));
    assert.deepEqual(ds(d2), ds(trusteeDecrypt(doc, 2, secrets[2], boardHead(doc2)))); // 증명은 매번 새 난수를 쓰므로 조각만 견준다
    checkPartial(e, aggregateBoard(doc), 2, d2);
  }
  // 진행 중인 기록과 중단된 기록에서도: 다음에 올릴 기록이 같고, 같은 불만을 다시 올려도 하나만 남는다
  const pid = "dkg-order", ss = [dkgNewSecret(), dkgNewSecret(), dkgNewSecret()];
  let p = dkgNew(2, 3, "1");
  for (const kind of ["key", "deal"] as const) for (let i = 0; i < 3; i++) {
    const step = dkgStep(pid, reorder(p), i, ss[i]);
    assert.deepEqual(step, dkgStep(pid, p, i, ss[i]));
    assert.equal(step.action, kind);
    p = reorder(dkgAccept(pid, reorder(p), { kind, trustee: i, record: reorder((step as unknown as { record: never }).record) }));
    assert.deepEqual(dkgStep(pid, p, i, ss[i]).action, i === 2 && kind === "key" ? "deal" : i === 2 ? "confirm" : "wait");
  }
  assert.deepEqual(dkgRound3(pid, reorder(p), 1, ss[1]), dkgRound3(pid, p, 1, ss[1]));
  const c = complaint(pid, p, 0, 1, ss[0]);
  const ab = dkgAccept(pid, p, { kind: "complaint", record: c });
  assert.equal(dkgAccept(pid, reorder(ab), { kind: "complaint", record: reorder(c) }).complaints!.length, 1);
});

test("남의 기록이 든 자리: 내 자리의 통신 키·분배가 이 비밀로 만든 것이 아니면 기다리지 않고 알린다", () => {
  const id = "dkg-slot", ss = [dkgNewSecret(), dkgNewSecret(), dkgNewSecret()], intruder = dkgNewSecret();
  const keyBy = (kg: KeygenJson, i: number, s: string) => dkgAccept(id, kg, { kind: "key", trustee: i, record: dkgRound1(id, kg, i, s) });
  const dealBy = (kg: KeygenJson, i: number, s: string) => dkgAccept(id, kg, { kind: "deal", trustee: i, record: dkgRound2(id, kg, i, s) });
  const confirmBy = (kg: KeygenJson, i: number, s: string) => dkgAccept(id, kg, { kind: "confirm", trustee: i, record: (dkgRound3(id, kg, i, s) as { confirm: never }).confirm });
  const notMineKey = /위원 0 자리의 통신 키는 이 비밀로 만든 것이 아닙니다: 다른 사람이 이 자리를 채웠거나/;
  const notMineDeal = /위원 0 자리의 분배는 이 비밀로 만든 것이 아닙니다: 다른 사람이 이 자리를 채웠거나/;
  // 통신 키 단계: 위원 0 의 자리를 다른 사람이 먼저 채웠다
  let kg = keyBy(dkgNew(2, 3, "1"), 0, intruder);
  assert.throws(() => dkgStep(id, kg, 0, ss[0]), notMineKey);
  assert.deepEqual(dkgStep(id, kg, 1, ss[1]).action, "key"); // 다른 위원은 그대로 진행한다
  assert.deepEqual(dkgStep(id, kg, 0, intruder), { action: "wait", stage: "keys", waiting: [1, 2] });
  // 분배 단계
  kg = keyBy(keyBy(kg, 1, ss[1]), 2, ss[2]);
  assert.throws(() => dkgStep(id, kg, 0, ss[0]), notMineKey);
  kg = dealBy(kg, 0, intruder);
  assert.throws(() => dkgStep(id, kg, 0, ss[0]), notMineKey);
  // 확인 단계와 끝난 뒤
  kg = dealBy(dealBy(kg, 1, ss[1]), 2, ss[2]);
  assert.equal(dkgStatus(id, kg).stage, "confirms");
  assert.throws(() => dkgStep(id, kg, 0, ss[0]), notMineKey);
  kg = confirmBy(confirmBy(confirmBy(kg, 0, intruder), 1, ss[1]), 2, ss[2]);
  assert.equal(dkgStatus(id, kg).stage, "complete");
  assert.throws(() => dkgStep(id, kg, 0, ss[0]), notMineKey);
  assert.deepEqual(dkgStep(id, kg, 0, intruder), { action: "done" });
  // 통신 키는 내 것인데 분배가 규약대로 만든 것이 아닌 경우 (내 통신 키를 아는 누군가가, 또는 고장 난 프로그램이 올렸다): 분배·확인 단계 모두에서 알린다
  let k2 = dkgNew(2, 3, "2");
  for (let i = 0; i < 3; i++) k2 = keyBy(k2, i, ss[i]);
  const forged = dealWithBadShare(id, k2, 0, 2, ss[0], dkgRound2(id, k2, 0, ss[0]));
  let d2 = dkgAccept(id, k2, { kind: "deal", trustee: 0, record: forged });
  assert.throws(() => dkgStep(id, d2, 0, ss[0]), notMineDeal); // 분배 단계
  assert.deepEqual(dkgStep(id, d2, 1, ss[1]).action, "deal");
  d2 = dealBy(dealBy(d2, 1, ss[1]), 2, ss[2]);
  assert.throws(() => dkgStep(id, d2, 0, ss[0]), notMineDeal); // 확인 단계
  assert.deepEqual(dkgStep(id, d2, 1, ss[1]).action, "confirm");
  assert.deepEqual(dkgStep(id, d2, 2, ss[2]).action, "complaints");
  // 위원 번호를 잘못 넣은 경우도 같은 안내를 받는다
  assert.throws(() => dkgStep(id, k2, 1, ss[0]), /위원 1 자리의 통신 키는 이 비밀로 만든 것이 아닙니다/);
});

let shared: Awaited<ReturnType<typeof simulate>> | undefined;
const board = async () => (shared ??= await simulate({ voters: 9, contests: [3, { k: 3 }, { k: 3, depth: 1, allowBlank: true }], revote: true, id: "th-board", threshold: { t: 3, n: 5, decryptors: [0, 2, 4] } }));

test("선거 전체(문턱): 5명 가운데 3명. 단일 선택과 순위 선택이 섞인 선거를 어느 3명 이상이 개표해도 같은 결과", async () => {
  const { doc, truth, secrets } = await board();
  assert.deepEqual(verifyBoard(doc), truth);
  assert.deepEqual(doc.tally!.trustees, [0, 2, 4]);
  const head = boardHead(doc);
  const parts = secrets.map((s, i) => trusteeDecrypt(doc, i, s, head));
  const { agg, counted } = aggregateTrusted(doc.election, doc.entries);
  const dec = (who: number[]) => agg.map((row, k) => row.map((_, o) => who.map((j) => parts[j][k][o])));
  for (const who of [...subsets(5, 3), ...subsets(5, 4), ...subsets(5, 5)]) assert.deepEqual(tallyFromAggregate(doc.election, agg, dec(who), counted, who), truth, `위원 ${who}`);
  for (const who of [[1, 2, 3], [0, 1, 2, 3, 4]]) {
    const tally = assembleTally(doc, who.map((j) => parts[j]), who);
    assert.deepEqual(tally, { trustees: who, decryptions: dec(who), counts: truth });
    assert.deepEqual(verifyBoard({ ...doc, tally }), truth);
  }
  assert.equal(partialDecrypt, trusteeDecrypt);
  // 2명 이하로는 안 된다. 틀린 비밀·남의 자리로는 조각을 만들 수도 없다
  for (const who of [...subsets(5, 2), ...subsets(5, 1), []]) assert.throws(() => tallyFromAggregate(doc.election, agg, dec(who), counted, who), /위원 수 부족/, `위원 ${who}`);
  assert.throws(() => assembleTally(doc, [parts[0], parts[1]], [0, 1]), /위원 수 부족/);
  assert.throws(() => trusteeDecrypt(doc, 1, secrets[0], head), /내 것이 아닙니다/);
  assert.throws(() => trusteeDecrypt(doc, 0, dkgNewSecret(), head), /내 것이 아닙니다/);
});

test("선거 전체(문턱): t = n (3명 가운데 3명) 과 1명 가운데 1명도 된다", async () => {
  for (const [t, n] of [[3, 3], [1, 1]]) {
    const { doc, truth } = await simulate({ voters: 4, contests: [2, { k: 2 }], revote: false, threshold: { t, n } });
    assert.deepEqual(verifyBoard(doc), truth);
    if (n > 1) assert.throws(() => verifyBoard({ ...doc, tally: { ...doc.tally!, trustees: [0, 1], decryptions: doc.tally!.decryptions.map((r) => r.map((c) => c.slice(0, 2))) } }), /위원 수 부족/);
  }
});

test("게시판 변조(문턱): 위원 목록·조각·키 생성 기록·방식을 바꾸면 모두 거부", async () => {
  const { doc, secrets } = await board(), e = doc.election;
  const parts = secrets.map((s, i) => trusteeDecrypt(doc, i, s, boardHead(doc)));
  const withTally = (who: number[], per = who.map((j) => parts[j])): BoardJson =>
    ({ ...doc, tally: { trustees: who, counts: doc.tally!.counts, decryptions: e.contests.map((_, k) => parts[0][k].map((_, o) => per.map((p) => p[k][o]))) } });
  const cases: [string, RegExp, () => BoardJson][] = [
    ["t−1 명", /위원 수 부족/, () => withTally([0, 2])],
    ["같은 위원 두 번", /위원 목록/, () => withTally([0, 2, 2])],
    ["같은 위원 두 번 (세 번째 자리에 다른 번호를 적음)", /복호화 증명/, () => withTally([0, 2, 3], [parts[0], parts[2], parts[2]])],
    ["내림차순", /위원 목록/, () => withTally([4, 2, 0])],
    ["범위 밖", /위원 목록/, () => withTally([0, 2, 5], [parts[0], parts[2], parts[4]])],
    ["목록만 바꿈", /복호화 증명/, () => withTally([0, 1, 4], [parts[0], parts[2], parts[4]])],
    ["목록 없음", /위원 목록/, () => { const d = clone(doc); delete d.tally!.trustees; return d; }],
    ["조각 하나 빠짐", /조각 수/, () => { const d = clone(doc); d.tally!.decryptions[1][0].pop(); return d; }],
    ["남는 조각이 틀림", /복호화 증명/, () => withTally([0, 1, 2, 4], [parts[0], parts[0], parts[2], parts[4]])],
    ["문턱을 낮춤", /커밋 수/, () => { const d = clone(doc); d.election.keygen!.t = 2; return d; }],
    ["문턱을 낮추고 커밋도 줄임", /통신 키 서명/, () => { const d = clone(doc), k = d.election.keygen!; k.t = 2; k.deals.forEach((x) => x!.commitments.pop()); return d; }],
    ["위원 수를 바꿈", /자리 수/, () => { const d = clone(doc); d.election.keygen!.n = 4; return d; }],
    ["의식 이름을 바꿈", /통신 키 서명/, () => { const d = clone(doc); d.election.keygen!.ceremony = "2"; return d; }],
    ["선거 id 를 바꿈", /통신 키 서명/, () => { const d = clone(doc); d.election.id += "x"; return d; }],
    ["확인 하나를 뺌", /끝나지 않았습니다/, () => { const d = clone(doc); d.election.keygen!.confirms[3] = null; return d; }],
    ["커밋을 바꿈", /분배 서명/, () => { const d = clone(doc), k = d.election.keygen!; k.deals[2]!.commitments[1] = k.deals[1]!.commitments[1]; return d; }],
    ["끝난 의식에 불만을 덧붙임", /확인한 위원은 불만을 낼 수 없습니다/, () => { const d = clone(doc); d.election.keygen!.complaints = [complaint(e.id, e.keygen!, 4, 0, secrets[4])]; return d; }],
    ["확인 하나를 불만으로 바꿈", /불만 제기로 중단/, () => { const d = clone(doc), k = d.election.keygen!; k.confirms[4] = null; k.complaints = [complaint(e.id, e.keygen!, 4, 0, secrets[4])]; return d; }],
    ["trustees 와 keygen 을 함께", /함께/, () => { const d = clone(doc); d.election.trustees = []; return d; }],
    ["전원 방식으로 꾸밈", /키 증명|scalar/, () => {
      const d = clone(doc); delete d.election.keygen; delete d.tally!.trustees;
      d.election.trustees = trusteeVerificationKeys(e).map((h) => ({ h, pok: { c: "00".repeat(32), z: "00".repeat(32) } })); return d;
    }],
    ["다른 의식의 기록으로 바꿔치기 (같은 위원, 같은 선거 id)", /증명/, () => { const d = clone(doc); d.election.keygen = ceremony(e.id, 3, 5, { secrets, name: "2" }).keygen; return d; }],
  ];
  for (const [name, why, make] of cases) assert.throws(() => verifyBoard(make()), why, name);
  assert.throws(() => checkTallyTrustees({ ...e, keygen: undefined, trustees: [] } as never, [0]), Error);
});

test("문맥 묶기(문턱): 표·복호화 조각·체인이 키 생성 의식에 묶여, 전원 방식이나 다른 의식의 것과 섞이지 않는다", async () => {
  const { doc, secrets } = await board(), e = doc.election, tag = keyTag(e), { h, hs } = electionKey(e);
  assert.match(tag, /^\|threshold\|3\|5\|[0-9a-f]{64}$/);
  assert.notEqual(genesisOf(e), genesis(e.id));
  assert.equal(genesisOf(e), genesis(e.id, tag));
  // 표: 같은 공개키라도 꼬리표가 없는(전원 방식의) 문맥이나 다른 (t, n) 의 꼬리표로는 통과하지 않는다
  const token = newToken(), v = castVote(e, token, [1, [2, 0], []]);
  const b = parseBallot(e, v.ballot)[0];
  checkBallot(e, h, token, v.ballot);
  assert.ok(S.verifyBallot(ballotBase(e.id, 0, token, tag), h, 3, b));
  assert.equal(S.verifyBallot(ballotBase(e.id, 0, token), h, 3, b), false);
  assert.equal(S.verifyBallot(ballotBase(e.id, 0, token, tag.replace("|3|5|", "|2|5|")), h, 3, b), false);
  // 조각: 위원 번호·꼬리표·선거 id 가 문맥에 들어간다
  const agg = aggregateBoard(doc), x = BigInt("0x" + dkgSecretShare(e.id, e.keygen!, 2, secrets[2]));
  const share = S.partialDecrypt(decCtx(e.id, 0, 0, 2, tag), x, agg[0][0]);
  assert.ok(S.verifyShare(decCtx(e.id, 0, 0, 2, tag), hs[2], agg[0][0], share));
  for (const ctx of [decCtx(e.id, 0, 0, 2), decCtx(e.id, 0, 0, 1, tag), decCtx(e.id, 0, 1, 2, tag), decCtx(e.id + "x", 0, 0, 2, tag), decCtx(e.id, 0, 0, 2, tag.replace("|3|5|", "|3|6|"))])
    assert.equal(S.verifyShare(ctx, hs[2], agg[0][0], share), false);
  assert.equal(S.verifyShare(decCtx(e.id, 0, 0, 2, tag), hs[1], agg[0][0], share), false); // 다른 위원의 검증 키
  // 같은 위원들이 같은 선거 id 로 의식을 다시 치르면 키도 꼬리표도 달라진다
  const again: ElectionJson = { ...e, keygen: ceremony(e.id, 3, 5, { secrets, name: "2" }).keygen };
  assert.notEqual(electionPublicKey(again), electionPublicKey(e));
  assert.notEqual(keyTag(again), tag);
  assert.throws(() => checkBallot(again, electionKey(again).h, token, v.ballot), /증명/);
});

test("투표함용 빠른 경로(문턱): 조각을 하나씩 확인하고, t 명이 모이면 합계를 낸다", async () => {
  const { doc, truth, secrets } = await board(), e = doc.election;
  const { agg, counted } = aggregateTrusted(e, doc.entries);
  const head = boardHead(doc);
  const s1 = trusteeDecrypt(doc, 1, secrets[1], head), s3 = trusteeDecrypt(doc, 3, secrets[3], head), s4 = trusteeDecrypt(doc, 4, secrets[4], head);
  checkPartial(e, agg, 1, s1);
  assert.throws(() => checkPartial(e, agg, 2, s1), /복호화 증명/);
  const dec = (per: typeof s1[]) => agg.map((row, k) => row.map((_, o) => per.map((p) => p[k][o])));
  assert.deepEqual(tallyFromAggregate(e, agg, dec([s1, s3, s4]), counted, [1, 3, 4]), truth);
  assert.throws(() => tallyFromAggregate(e, agg, dec([s1, s3]), counted, [1, 3]), /위원 수 부족/);
  assert.throws(() => tallyFromAggregate(e, agg, dec([s1, s3, s4]), counted), /위원 목록/);
  assert.throws(() => tallyFromAggregate(e, agg, dec([s1, s3, s4]), counted, [1, 3, 3]), /위원 목록/);
  assert.throws(() => tallyFromAggregate(e, agg, dec([s3, s1, s4]), counted, [1, 3, 4]), /복호화 증명/);
});

test("공고된 게시판 머리: 위원은 기록 수와 마지막 체인 해시가 공고와 다른 게시판을 복호화하지 않는다", async () => {
  const { doc, secrets } = await board(), head = boardHead(doc), n = doc.entries.length;
  assert.deepEqual(head, { entries: n, head: doc.entries[n - 1].chainHash });
  const plain = trusteeDecrypt(doc, 0, secrets[0], head);
  assert.deepEqual(ds(partialDecrypt(doc, 0, secrets[0], head)), ds(plain)); // 같은 함수다 (증명의 난수만 다르다)
  // 머리 없이는 복호화하지 않는다. 형식에 맞지 않는 머리도 마찬가지다
  const loose = trusteeDecrypt as (...a: unknown[]) => unknown;
  for (const bad of [undefined, null, "head", 7]) assert.throws(() => loose(doc, 0, secrets[0], bad), /공고된 게시판 머리\(\{ entries, head \}\)가 없습니다/);
  for (const bad of [{}, { entries: n }, { head: head.head }, { entries: -1, head: head.head }, { entries: n, head: head.head.toUpperCase() }, { entries: n, head: head.head.slice(2) },
    { unsafeSkipHeadCheck: false }, { unsafeSkipHeadCheck: "true" }, { ...head, unsafeSkipHeadCheck: true }]) assert.throws(() => loose(doc, 0, secrets[0], bad), /형식/, JSON.stringify(bad));
  // 투표함이 마지막 표를 뺀 게시판을 준다: 그 자체로는 흠 없는 게시판이라 머리를 견주지 않으면 복호화해 준다.
  // 그래서 건너뛰기는 { unsafeSkipHeadCheck: true } 를 적어야만 된다 (시험·모의 실험용)
  const cut: BoardJson = { ...doc, entries: doc.entries.slice(0, n - 1), tally: null };
  assert.notDeepEqual(ds(trusteeDecrypt(cut, 0, secrets[0], { unsafeSkipHeadCheck: true })), ds(plain));
  assert.throws(() => loose(cut, 0, secrets[0]), /없습니다/);
  assert.throws(() => trusteeDecrypt(cut, 0, secrets[0], head), /기록 수\(\d+\)가 공고된 수\(\d+\)와 다릅니다/);
  // 수는 같고 내용이 다른 게시판 (마지막 표를 뺀 것의 머리를 공고했다고 하자)
  assert.throws(() => trusteeDecrypt(cut, 0, secrets[0], { entries: n - 1, head: head.head }), /마지막 체인 해시가 공고된 값과 다릅니다/);
  assert.deepEqual(boardHead(cut), { entries: n - 1, head: doc.entries[n - 2].chainHash });
  trusteeDecrypt(cut, 0, secrets[0], boardHead(cut));
  // 기록의 체인 해시만 공고에 맞춰 고쳐 쓴 게시판은 체인 검증에서 걸린다
  const forged = clone(cut); forged.entries.push({ ...doc.entries[n - 2], chainHash: head.head });
  assert.throws(() => trusteeDecrypt(forged, 0, secrets[0], head), /기록 \d+/);
  assert.throws(() => trusteeDecrypt(doc, 0, secrets[0], { entries: "9" as never, head: head.head }), /형식/);
  // 빈 게시판의 머리는 체인의 시작값이다
  assert.deepEqual(boardHead({ ...doc, entries: [] }), { entries: 0, head: genesisOf(doc.election) });
});

test("공고된 게시판 머리(전원 방식): 같은 확인을 하고, 표 한 장만 남긴 게시판의 '합계'를 복호화해 주지 않는다", async () => {
  const all = await simulate({ voters: 3, contests: [2], revote: false, trustees: 2 }), head = boardHead(all.doc);
  const loose = trusteeDecrypt as (...a: unknown[]) => unknown;
  const full = trusteeDecrypt(all.doc, 0, all.keys[0].x, head);
  assert.deepEqual(ds(full), ds(trusteeDecrypt(all.doc, 0, all.keys[0].x, { unsafeSkipHeadCheck: true })));
  assert.throws(() => loose(all.doc, 0, all.keys[0].x), /없습니다/);
  assert.throws(() => trusteeDecrypt(all.doc, 0, all.keys[0].x, { entries: 2, head: head.head }), /기록 수/);
  // 복호화 오라클: 첫 표만 남긴 게시판은 흠이 없고, 그 "합계"는 그 유권자의 표다. 위원 전원이 머리를 견주면 한 조각도 나오지 않는다
  const one: BoardJson = { ...all.doc, entries: all.doc.entries.slice(0, 1), tally: null };
  all.keys.forEach((k, i) => assert.throws(() => trusteeDecrypt(one, i, k.x, head), /기록 수\(1\)가 공고된 수\(3\)와 다릅니다/));
  // 내 자리의 공개키가 내 비밀과 맞지 않는 게시판(위원 키를 바꿔 적은 게시판)도 복호화하지 않는다
  assert.throws(() => trusteeDecrypt(all.doc, 1, all.keys[0].x, head), /위원 1 자리의 공개키는 이 비밀로 만든 것이 아닙니다/);
  assert.throws(() => trusteeDecrypt(all.doc, 2, all.keys[0].x, head), /위원 번호/);
});

test("전원 방식은 그대로다: 문턱 방식의 개표 기록 모양(위원 목록)을 붙이면 거부하고, 키 꼬리표는 비어 있다", async () => {
  const { doc, truth } = await simulate({ voters: 5, contests: [3], revote: false });
  assert.equal(keyTag(doc.election), "");
  assert.equal(genesisOf(doc.election), genesis(doc.election.id));
  assert.deepEqual(keyMode(doc.election), { mode: "all", t: 3, n: 3 });
  assert.deepEqual(verifyBoard(doc), truth);
  assert.throws(() => verifyBoard({ ...doc, tally: { ...doc.tally!, trustees: [0, 1, 2] } }), /위원 목록/);
  // 위원 2명의 조각만 내고 문턱 방식인 척 목록을 붙여도 마찬가지다
  assert.throws(() => verifyBoard({ ...doc, tally: { ...doc.tally!, trustees: [0, 1], decryptions: doc.tally!.decryptions.map((r) => r.map((c) => c.slice(0, 2))) } }), /위원 목록/);
  // 다른 선거의 키 생성 기록을 덧붙이면 거부
  assert.throws(() => verifyBoard({ ...doc, election: { ...doc.election, keygen: ceremony("x", 2, 3).keygen } }), /함께/);
});

test("저장소에 넣어 둔 문턱 방식 기록: 독립 검증기와 같은 파일을 같은 결과로 검증한다", () => {
  const doc: BoardJson = JSON.parse(readFileSync(new URL("./vectors/board-threshold.json", import.meta.url), "utf8"));
  assert.deepEqual(keyMode(doc.election), { mode: "threshold", t: 2, n: 3 });
  assert.deepEqual(doc.tally!.trustees, [0, 2]);
  assert.deepEqual(verifyBoard(doc), doc.tally!.counts);
  assert.deepEqual(doc.tally!.counts, [[1, 5, 4], [3, 7], [4, 0, 0, 4, 0, 1, 0, 1, 0], [3, 3, 1, 2, 0, 0, 0, 1, 0], [2, 3, 4, 1, 0]]);
});

test("저장소에 넣어 둔 키 생성 사례: 비밀에서 같은 기록·같은 몫이 다시 나오고, 진행 중·중단된 의식의 판정이 같다", () => {
  const { cases } = JSON.parse(readFileSync(new URL("./vectors/dkg.json", import.meta.url), "utf8"));
  assert.equal(cases.length, 11);
  const seen = new Set<string>();
  for (const c of cases as { name: string; id: string; secrets: string[]; keygen: KeygenJson; expect: { stage: string; waiting: number[]; verdicts: { atFault: number }[]; h?: string; hs?: string[]; r2?: string; x?: string[] } }[]) {
    const st = dkgStatus(c.id, c.keygen);
    assert.deepEqual(st, { stage: c.expect.stage, waiting: c.expect.waiting, verdicts: c.expect.verdicts }, c.name);
    seen.add(st.stage);
    c.keygen.keys.forEach((k, i) => { if (k) assert.deepEqual(dkgRound1(c.id, c.keygen, i, c.secrets[i]), k); });
    if (st.stage !== "complete") continue;
    const e = el(c.id, c.keygen);
    assert.equal(electionPublicKey(e), c.expect.h);
    assert.deepEqual(trusteeVerificationKeys(e), c.expect.hs);
    assert.equal(transcriptHash(c.id, c.keygen), c.expect.r2);
    assert.deepEqual(c.secrets.map((s, i) => dkgSecretShare(c.id, c.keygen, i, s)), c.expect.x);
    assert.deepEqual(ceremony(c.id, c.keygen.t, c.keygen.n, { secrets: c.secrets, name: c.keygen.ceremony }).keygen, c.keygen);
  }
  assert.deepEqual([...seen].sort(), ["aborted", "complete", "confirms", "deals", "keys"]);
});

test("독립 구현과의 대조(문턱): 파이썬 검증기가 새로 만든 문턱 방식 기록을 같은 결과로 검증하고, 변조는 거부한다", { skip: !python("verify.py") && "gpyo-verify 또는 python3 이 없음" }, async () => {
  const { doc, truth } = await board();
  const dir = mkdtempSync(join(tmpdir(), "gpyo-")), file = join(dir, "board.json");
  writeFileSync(file, JSON.stringify(doc));
  assert.deepEqual(JSON.parse(execFileSync("python3", [python("verify.py")!, file, "--json"], { encoding: "utf8" })).counts, truth);
  const bad = clone(doc); bad.tally!.trustees = [0, 2]; bad.tally!.decryptions = bad.tally!.decryptions.map((r) => r.map((c) => c.slice(0, 2)));
  writeFileSync(file, JSON.stringify(bad));
  const res = spawnSync("python3", [python("verify.py")!, file], { encoding: "utf8" });
  assert.notEqual(res.status, 0);
  assert.match(res.stdout, /위원 수 부족/);
  // 의식만 따로: 끝난 의식은 0, 중단된 의식은 1 로 끝나고 누구 잘못인지 알린다
  const cfile = join(dir, "ceremony.json");
  writeFileSync(cfile, JSON.stringify({ id: doc.election.id, keygen: doc.election.keygen }));
  assert.match(execFileSync("python3", [python("verify.py")!, "--ceremony", cfile], { encoding: "utf8" }), new RegExp(electionPublicKey(doc.election)));
  const { keygen, secrets } = ceremony("py-false", 2, 3, { noConfirm: [1] });
  writeFileSync(cfile, JSON.stringify({ id: "py-false", keygen: dkgAccept("py-false", keygen, { kind: "complaint", record: complaint("py-false", keygen, 1, 0, secrets[1]) }) }));
  const ab = spawnSync("python3", [python("verify.py")!, "--ceremony", cfile], { encoding: "utf8" });
  assert.equal(ab.status, 1);
  assert.match(ab.stdout, /위원 1 의 잘못/);
  // 정수의 표기 (9.1절): "t":3.0 이라고 적힌 파일은 JSON.parse 뒤에는 구별할 수 없어 이 구현은 받아들이고, 파이썬 검증기는 거부한다.
  // 다시 직렬화하면 정해진 표기로 돌아온다 (투표함이 받은 글자를 그대로 내보내지 않는 이유)
  const text = JSON.stringify(doc), odd = text.replace('"t":3,', '"t":3.0,').replace('"trustees":[0,', '"trustees":[0e0,');
  assert.notEqual(odd, text);
  assert.deepEqual(verifyBoard(JSON.parse(odd)), truth);
  assert.equal(JSON.stringify(JSON.parse(odd)), text);
  writeFileSync(file, odd);
  const spelled = spawnSync("python3", [python("verify.py")!, file], { encoding: "utf8" });
  assert.notEqual(spelled.status, 0);
  assert.match(spelled.stdout, /문턱 설정/);
  for (const bad of [{ t: true }, { t: "3" }, { t: 2.5 }, { n: 5.5 }]) assert.throws(() => dkgStatus(doc.election.id, { ...doc.election.keygen!, ...bad } as never), /문턱 설정/);
  for (const who of [[0, 2.5, 4], [0, "2", 4], [0, true, 4], [0, null, 4]]) assert.throws(() => verifyBoard({ ...doc, tally: { ...doc.tally!, trustees: who as never } }), /위원 목록/);
  // 끝에 줄바꿈이 붙은 값, 배열이 아닌 complaints 는 양쪽 모두 거부한다
  const kgOf = (f: (k: KeygenJson) => void) => { const k = clone(doc.election.keygen!); f(k); return k; };
  for (const [why, k] of [
    [/의식 이름/, kgOf((k) => { k.ceremony += "\n"; })], [/통신 키 기록의 형식/, kgOf((k) => { k.keys[0]!.e += "\n"; })],
    [/확인 기록의 형식/, kgOf((k) => { k.confirms[1]!.sig.z += "\n"; })], [/몫의 형식/, kgOf((k) => { k.deals[0]!.shares[1] += "\n"; })],
    [/불만 기록의 형식/, kgOf((k) => { k.complaints = null as never; })], [/불만 기록의 형식/, kgOf((k) => { k.complaints = {} as never; })],
    [/불만 기록의 형식/, kgOf((k) => { k.complaints = "" as never; })], [/불만 기록의 형식/, kgOf((k) => { k.complaints = 0 as never; })],
  ] as const) assert.throws(() => dkgStatus(doc.election.id, k), why);
  // 끝난 의식에 덧붙인 불만은 중단이 아니라 틀린 기록이다
  const full = ceremony("py-final", 2, 3);
  writeFileSync(cfile, JSON.stringify({ id: "py-final", keygen: { ...full.keygen, complaints: [complaint("py-final", full.keygen, 1, 0, full.secrets[1])] } }));
  const late = spawnSync("python3", [python("verify.py")!, "--ceremony", cfile], { encoding: "utf8" });
  assert.notEqual(late.status, 0);
  assert.match(late.stdout + late.stderr, /확인한 위원은 불만을 낼 수 없/);
});

test("독립 구현과의 대조(문턱): 파이썬으로 따로 구현한 위원 쪽 계산이 새로 치른 의식의 기록과 바이트까지 같다", { skip: !python("test_dkg.py") && "gpyo-verify 또는 python3 이 없음" }, () => {
  const cases = [[2, 3], [4, 6]].map(([t, n]) => {
    const id = `py-${t}-${n}`, { keygen, secrets } = ceremony(id, t, n, { order: shuffled(n) }), e = el(id, keygen);
    return { name: `${n}명 가운데 ${t}명`, id, secrets, keygen, expect: { ...dkgStatus(id, keygen), h: electionPublicKey(e), hs: trusteeVerificationKeys(e), r2: transcriptHash(id, keygen), x: secrets.map((s, i) => dkgSecretShare(id, keygen, i, s)) } };
  });
  const file = join(mkdtempSync(join(tmpdir(), "gpyo-")), "dkg.json");
  writeFileSync(file, JSON.stringify({ cases }));
  const res = spawnSync("python3", [python("test_dkg.py")!, file], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

function python(script: string): string | null {
  const p = new URL(`../../gpyo-verify/${script}`, import.meta.url).pathname;
  return existsSync(p) && spawnSync("python3", ["--version"]).status === 0 ? p : null;
}
