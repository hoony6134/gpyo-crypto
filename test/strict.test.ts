// 두 검증기의 판정이 갈리던 기록 ("한쪽만 받던 기록"): 사례 파일을 독립 검증기와 함께 쓴다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { simulate } from "./simulate.ts";
import { boardHead, checkElectionShape, tallyFromAggregate, aggregateTrusted, trusteeDecrypt, verifyBoard, type BoardJson, type ElectionJson } from "../src/board.ts";

type Case = { name: string; at: number; del: string; ins: string; expect: "accept" | "reject" | { js: "accept" | "reject"; py: "accept" | "reject" } };
const vectors: { base: string; cases: Case[] } = JSON.parse(readFileSync(new URL("./vectors/strict.json", import.meta.url), "utf8"));

test("판정이 갈리던 기록: 저장소에 넣어 둔 사례에 기대한 판정을 낸다 (파이썬 검증기도 같은 파일로 확인한다)", () => {
  const { base, cases } = vectors;
  assert.deepEqual(verifyBoard(JSON.parse(base)), [[1, 1]]);
  assert.ok(cases.length >= 50);
  for (const c of cases) {
    assert.equal(base.slice(c.at, c.at + c.del.length), c.del, c.name);
    const text = base.slice(0, c.at) + c.ins + base.slice(c.at + c.del.length);
    let got = "accept";
    try { verifyBoard(JSON.parse(text)); } catch { got = "reject"; }
    assert.equal(got, typeof c.expect === "string" ? c.expect : c.expect.js, c.name);
  }
  // 남아 있는 차이는 정수의 표기뿐이다 (PROTOCOL.md 9.1절): JSON.parse 뒤에는 1 과 1.0 을 구별할 수 없다
  const split = cases.filter((c) => typeof c.expect !== "string");
  assert.ok(split.length > 0);
  for (const c of split) { assert.deepEqual(c.expect, { js: "accept", py: "reject" }, c.name); assert.match(c.ins, /\.0|e0/, c.name); assert.match(c.name, /문서화된 차이/); }
});

test("선거 설정의 모양: 자료형이 다른 설정은 표를 보기 전에 거부하고, 위원의 기기도 그런 게시판을 복호화하지 않는다", async () => {
  const { doc, keys } = await simulate({ voters: 3, contests: [2], revote: true, trustees: 2 });
  const e = doc.election, head = boardHead(doc);
  checkElectionShape(e);
  const bad: [RegExp, Record<string, unknown>][] = [
    [/선거 id/, { id: [e.id] }], [/선거 id/, { id: "" }], [/선거 id/, { id: null }], [/allowRevote/, { allowRevote: [] }], [/allowRevote/, { allowRevote: 1 }], [/allowRevote/, { allowRevote: undefined }],
    [/선거 제목/, { title: 5 }], [/문항이 없습니다/, { contests: [] }], [/문항이 없습니다/, { contests: { 0: e.contests[0] } }], [/문항 0: 형식/, { contests: [{ ...e.contests[0], options: ["가", 2] }] }],
    [/문항 0: 형식/, { contests: [{ ...e.contests[0], title: ["x"] }] }], [/문항 0: 형식/, { contests: [null] }], [/표준형/, { title: "\ud800" }], [/표준형/, { weight: 1.5 }], [/표준형/, { "메모": "x" }],
  ];
  for (const [why, change] of bad) {
    const el = { ...e, ...change } as ElectionJson;
    assert.throws(() => checkElectionShape(el), why);
    assert.throws(() => verifyBoard({ ...doc, election: el }), why);
    assert.throws(() => trusteeDecrypt({ ...doc, election: el, tally: null }, 0, keys[0].x, head), why);
  }
  for (const d of [null, 5, "x", { ...doc, entries: { ...doc.entries } }, { ...doc, entries: null }, { ...doc, tally: [doc.tally] }]) assert.throws(() => verifyBoard(d as never), /형식/);
  // 개표 기록: 조각의 배열은 문항 수·칸 수·위원 수와 정확히 맞아야 한다 (투표함의 빠른 경로도 같다)
  const { agg, counted } = aggregateTrusted(e, doc.entries), dec = doc.tally!.decryptions;
  assert.deepEqual(tallyFromAggregate(e, agg, dec, counted), doc.tally!.counts);
  assert.throws(() => tallyFromAggregate(e, agg, [...dec, null as never], counted), /문항 수/);
  assert.throws(() => tallyFromAggregate(e, agg, { 0: dec[0] } as never, counted), /문항 수/);
  assert.throws(() => tallyFromAggregate(e, agg, [[...dec[0], dec[0][0]]], counted), /칸 수/);
  assert.throws(() => tallyFromAggregate(e, agg, [[dec[0][0], [...dec[0][1], dec[0][1][0]]]], counted), /조각 수/);
  assert.throws(() => verifyBoard({ ...doc, tally: { ...doc.tally!, counts: doc.tally!.counts.map((r) => r.map(String)) as never } }), /발표된 결과의 형식/);
});

test("독립 구현과의 대조: 파이썬 검증기가 같은 사례 파일에 기대한 판정을 낸다", { skip: !python("test_strict.py") && "gpyo-verify 또는 python3 이 없음" }, () => {
  const res = spawnSync("python3", [python("test_strict.py")!, new URL("./vectors/strict.json", import.meta.url).pathname], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

function python(script: string): string | null {
  const p = new URL(`../../gpyo-verify/${script}`, import.meta.url).pathname;
  return existsSync(p) && spawnSync("python3", ["--version"]).status === 0 ? p : null;
}
