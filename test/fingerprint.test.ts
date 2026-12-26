// 선거 지문과 공고할 값 (PROTOCOL.md 5.1절): 표준형, 지문, 검증 코드의 상태.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { simulate } from "./simulate.ts";
import { boardHead, canonicalJson, electionFingerprint, electionPublicKey, issuerKeyFingerprint, receiptStatus, verifyBoard, type BoardJson, type ElectionJson } from "../src/board.ts";

const vectors = JSON.parse(readFileSync(new URL("./vectors/fingerprints.json", import.meta.url), "utf8"));
const board = (name: string): BoardJson => JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), "utf8"));
/** 객체의 항목 순서를 뒤집는다 (jsonb 같은 저장소를 거친 것처럼). 배열의 순서는 그대로 둔다. */
const reorder = (v: unknown): unknown => Array.isArray(v) ? v.map(reorder)
  : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reorder(x)])) : v;

test("표준형과 선거 지문: 저장소에 넣어 둔 사례와 같고, 항목 순서가 바뀌어도 같다 (파이썬 검증기도 같은 파일로 확인한다)", () => {
  assert.ok(vectors.accept.length >= 10 && vectors.reject.length >= 10);
  for (const c of vectors.accept) {
    assert.equal(canonicalJson(c.value), c.canonical, c.name);
    assert.equal(canonicalJson(reorder(c.value)), c.canonical, c.name);
    assert.deepEqual(JSON.parse(c.canonical), c.value, c.name); // 표준형은 그 값의 JSON 이다
    assert.equal(electionFingerprint(c.value as ElectionJson), c.fingerprint, c.name);
  }
  for (const c of vectors.reject) assert.throws(() => canonicalJson(JSON.parse(c.json)), /표준형/, c.name);
  // JSON 으로 적을 수 없는 값
  for (const bad of [undefined, 1n, () => 0, Symbol("x"), NaN, Infinity, new Date(0), new Map(), Object.create(null), [undefined]]) assert.throws(() => canonicalJson(bad), /표준형/);
  assert.equal(canonicalJson({ a: undefined, b: -0 }), '{"b":0}'); // 값이 없는 항목은 적지 않는다 (JSON.stringify 와 같다)
});

test("공고할 값: 시험 기록마다 선거 지문·선거 공개키·발급 키 지문·머리가 사례 파일과 같고, 설정을 한 글자만 바꿔도 지문이 달라진다", () => {
  for (const name of ["board-choice.json", "board-ranked.json", "board-threshold.json"]) {
    const doc = board(name), e = doc.election, want = vectors.boards.find((b: { id: string }) => b.id === e.id);
    assert.deepEqual({ id: e.id, fingerprint: electionFingerprint(e), electionKey: electionPublicKey(e), issuerKeyFingerprint: issuerKeyFingerprint(e), ...boardHead(doc) }, want, name);
    const F = electionFingerprint(e), clone = (): ElectionJson => JSON.parse(JSON.stringify(e));
    const changes: [string, (x: ElectionJson) => void][] = [
      ["선택지 이름의 순서", (x) => { x.contests[0].options.reverse(); }], ["선택지 이름", (x) => { x.contests[0].options[0] += " "; }],
      ["문항 제목", (x) => { x.contests[0].title = "다른 제목"; }], ["선거 제목", (x) => { x.title = (x.title ?? "") + "."; }],
      ["재투표 여부", (x) => { x.allowRevote = !x.allowRevote; }], ["발급 키", (x) => { x.issuerKey.n = x.issuerKey.n.slice(0, -1) + (x.issuerKey.n.endsWith("1") ? "3" : "1"); }],
      ["모르는 항목 추가", (x) => { (x as unknown as Record<string, unknown>).note = "x"; }],
      ["개표 규칙", (x) => { const c = x.contests.find((c) => c.type === "ranked") ?? x.contests[0]; c.denominator = "valid"; }],
    ];
    for (const [what, f] of changes) { const x = clone(); f(x); assert.notEqual(electionFingerprint(x), F, `${name}: ${what}`); }
    // 그런데 이런 변경은 게시판 검증만으로는 드러나지 않는다 (지문을 공고와 견줘야 하는 이유)
    const relabeled: BoardJson = JSON.parse(JSON.stringify(doc)); relabeled.election.contests[0].options.reverse();
    assert.deepEqual(verifyBoard(relabeled), doc.tally!.counts);
  }
  assert.throws(() => issuerKeyFingerprint({ issuerKey: { n: "c0ffee", e: "1" } } as ElectionJson), /발급 공개키/);
});

test("검증 코드의 상태: 집계됨 / 대체됨 / 없음", async () => {
  const { doc } = await simulate({ voters: 5, contests: [2], revote: true }); // 0번과 4번 유권자가 표를 고쳤다: 기록 0,1 과 5,6 이 같은 투표권
  const en = doc.entries;
  assert.equal(en[0].token, en[1].token); assert.equal(en.length, 7);
  assert.deepEqual(receiptStatus(en, en[0].receipt), { status: "superseded", index: 0, revision: 0, by: 1 });
  assert.deepEqual(receiptStatus(en, en[1].receipt), { status: "counted", index: 1, revision: 1 });
  assert.deepEqual(receiptStatus(en, en[2].receipt), { status: "counted", index: 2, revision: 0 });
  assert.deepEqual(receiptStatus(en, en[0].token), { status: "counted", index: 1, revision: 1 }); // 토큰으로 찾으면 그 투표권의 마지막 기록
  assert.deepEqual(receiptStatus(en, "00".repeat(32)), { status: "missing" });
  assert.deepEqual(receiptStatus([], en[0].receipt), { status: "missing" });
  // 남이 내 투표권으로 덮어쓴 경우(v1 의 재투표 선거에서 가능하다): 내 검증 코드는 "대체됨"으로 나온다
  assert.deepEqual(receiptStatus([...en, { ...en[2], revision: 1, receipt: "ab".repeat(32) }], en[2].receipt), { status: "superseded", index: 2, revision: 0, by: 7 });
});

test("독립 구현과의 대조: 파이썬 검증기가 같은 사례 파일에서 같은 표준형·지문을 낸다", { skip: !python("test_fingerprint.py") && "gpyo-verify 또는 python3 이 없음" }, () => {
  const res = spawnSync("python3", [python("test_fingerprint.py")!, new URL("./vectors/fingerprints.json", import.meta.url).pathname], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

function python(script: string): string | null {
  const p = new URL(`../../gpyo-verify/${script}`, import.meta.url).pathname;
  return existsSync(p) && spawnSync("python3", ["--version"]).status === 0 ? p : null;
}
