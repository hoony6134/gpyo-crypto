// 선거 지문(PROTOCOL.md 5.1절)의 대조용 사례를 JSON 으로 내보낸다. gpyo-verify 가 같은 입력에서 같은 표준형·지문·공고할 값을 내는지 본다.
// 사용: npx tsx test/export-fingerprints.ts test/vectors/fingerprints.json
import { readFileSync, writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { boardHead, canonicalJson, electionFingerprint, electionPublicKey, issuerKeyFingerprint, type BoardJson } from "../src/board.ts";

const [out] = process.argv.slice(2);
const fp = (v: unknown) => bytesToHex(sha256(new TextEncoder().encode("gpyo/election|" + canonicalJson(v))));
const board = (name: string): BoardJson => JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), "utf8"));
const boards = ["board-choice.json", "board-ranked.json", "board-threshold.json"].map(board);

// 받아들이는 값: [이름, 값]. 표준형과 지문은 이 구현이 계산해 적는다.
const accept: [string, unknown][] = [
  ["항목은 이름순 (대문자 < 밑줄 < 소문자), 배열은 순서 그대로", { b: 1, a: [true, false, null], A: { z: 0, _: -5, Z: "" } }],
  ["빈 객체와 빈 배열", { a: {}, b: [], c: [[], {}] }],
  ["정수의 범위 끝", [0, -1, 9007199254740991, -9007199254740991]],
  ["한글, 따옴표, 역슬래시, 빗금", { title: "총학생회장 선거 \"2026\"", options: ["기호 1 가람", "기호 2 나래\\", "a/b"] }],
  ["제어 문자: \\b \\t \\n \\f \\r 과 \\u00xx (소문자), U+007F 는 그대로", "\u0000\u0001\b\t\n\u000b\f\r\u001f\u007f"],
  ["U+2028, U+2029 와 그림 문자는 그대로", "줄\u2028바꿈\u2029 🗳️ 𝒳"],
  ["정규화하지 않는다: 합친 글자와 풀어 쓴 글자는 다른 문자열", ["é", "e\u0301", "가", "\u1100\u1161"]],
  ["선거 설정의 모양", { id: "demo-1", title: "모의 선거", allowRevote: true, contests: [{ title: "안건", options: ["찬성", "반대"] },
    { title: "회장", options: ["갑", "을", "병"], type: "ranked", depth: 2, allowBlank: false, denominator: "valid", tieBreak: "stop" }], issuerKey: { n: "c0ffee", e: "10001" }, trustees: [] }],
  ...boards.map((b): [string, unknown] => [`시험 기록의 선거 설정 (${b.election.id})`, b.election]),
];
// 거부해야 하는 값: [이름, JSON 글]. 글로 적는 것은 값으로는 적을 수 없는 것(짝 없는 대리 문자 등)이 있어서다.
const reject: [string, string][] = [
  ["정수가 아닌 수", "1.5"], ["객체 안의 정수가 아닌 수", '{"a":[1,2,{"b":0.1}]}'], ["2^53", "9007199254740992"], ["−2^53", "-9007199254740992"], ["너무 큰 수", "1e400"],
  ["짝 없는 앞 대리 문자", '"\\ud800"'], ["짝 없는 뒤 대리 문자", '"x\\udc00y"'], ["순서가 뒤집힌 대리 문자 쌍", '["\\udc00\\ud800"]'],
  ["ASCII 가 아닌 항목 이름", '{"제목":1}'], ["빈 항목 이름", '{"":1}'], ["공백이 든 항목 이름", '{"a b":1}'], ["붙임표가 든 항목 이름", '[1,[2,{"k-":3}]]'],
];
for (const [name, text] of reject) {
  let ok = false;
  try { canonicalJson(JSON.parse(text)); } catch { ok = true; }
  if (!ok) throw new Error("거부했어야 함: " + name);
}
const doc = {
  note: "선거 지문의 대조용 사례 (PROTOCOL.md 5.1절). accept: 값 → 표준형 → 지문. reject: 표준형을 만들 수 없는 값(JSON 글). boards: 시험 기록마다 공고할 값.",
  accept: accept.map(([name, value]) => ({ name, value, canonical: canonicalJson(value), fingerprint: fp(value) })),
  reject: reject.map(([name, json]) => ({ name, json })),
  boards: boards.map((b) => ({ id: b.election.id, fingerprint: electionFingerprint(b.election), electionKey: electionPublicKey(b.election),
    issuerKeyFingerprint: issuerKeyFingerprint(b.election), ...boardHead(b) })),
};
writeFileSync(out, JSON.stringify(doc, null, 1) + "\n");
console.log(`받아들이는 값 ${doc.accept.length}, 거부하는 값 ${doc.reject.length}, 시험 기록 ${doc.boards.length}`);
