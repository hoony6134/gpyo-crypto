// 제출 전 감사(PROTOCOL.md 7절)의 대조용 사례를 JSON 으로 내보낸다. gpyo-verify 의 --audit 가 같은 기록에 같은 판정을 내는지 본다.
// 사용: npx tsx test/export-audit.ts test/vectors/audit.json
import { readFileSync, writeFileSync } from "node:fs";
import { auditRecord, castVote, checkAuditRecord, newToken, trusteeKeygen, type AuditRecordJson, type BoardJson, type Choice, type ElectionJson } from "../src/board.ts";

const [out] = process.argv.slice(2);
const board = (name: string): BoardJson => JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), "utf8"));
// 사례용 작은 선거 (전원 방식, 위원 2명): 단일 선택 3개 / 순위 선택 후보 3명 2순위까지 / 순위 선택 후보 3명 1순위만·기권 허용.
// 발급 키는 감사에 쓰이지 않으므로 시험 기록의 것을 빌린다.
const id = "audit-vector";
const all: ElectionJson = {
  id, title: "감사 사례", allowRevote: false, issuerKey: board("board-ranked.json").election.issuerKey, trustees: [0, 1].map((i) => trusteeKeygen(id, i).pub),
  contests: [{ title: "안건", options: ["찬성", "반대", "기권"] }, { title: "회장", options: ["갑", "을", "병"], type: "ranked" },
    { title: "감사", options: ["가람", "나래", "다솜"], type: "ranked", depth: 1, allowBlank: true }],
};
const thr = board("board-threshold.json").election; // 문턱 방식 (문항: 단일 3, 단일 2, 순위 3명×2, 순위 4명 1순위만·기권 허용)
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const make = (e: ElectionJson, choices: Choice[]) => { const v = castVote(e, newToken(), choices); return auditRecord(e, v.ballot, choices, v.opening); };
const edit = (r: AuditRecordJson, f: (r: AuditRecordJson) => void) => { const x = clone(r); f(x); return x; };
const bump = (s: string) => (BigInt("0x" + s) + 1n).toString(16).padStart(64, "0");

const picks: Choice[] = [1, [2, 0], []], honest = make(all, picks);
// why: 독립 검증기의 거부 사유에 들어 있어야 하는 말 (형식이 아니라 암호문에서 걸려야 하는 사례를 가린다)
const cases: { name: string; record: unknown; ok: boolean; why?: string }[] = [
  { name: "정직한 표 (전원 방식): 단일 선택, 1·2순위, 기권", record: honest, ok: true },
  { name: "정직한 표 (문턱 방식): 문항 5개", record: make(thr, [2, 1, [0], [1, 2], [3]]), ok: true },
  { name: "정직한 표: 모든 문항의 첫 선택지, 1순위만", record: make(all, [0, [0], [0]]), ok: true },
  // 조작된 브라우저: 화면(기록의 choices)과 다른 것을 암호화했다. 표의 증명은 그대로 통과하는 표다
  { name: "단일 선택: 0번을 암호화하고 1번이라고 적음", record: { ...make(all, [0, [2, 0], []]), choices: picks }, ok: false, why: "암호화가 아님" },
  { name: "순위 선택: [0, 2] 를 암호화하고 [2, 0] 이라고 적음", record: { ...make(all, [1, [0, 2], []]), choices: picks }, ok: false, why: "암호화가 아님" },
  { name: "순위 선택: 2순위를 뺀 표를 [2, 0] 이라고 적음", record: { ...make(all, [1, [2], []]), choices: picks }, ok: false, why: "암호화가 아님" },
  { name: "기권 허용 문항: 후보 0 을 암호화하고 기권이라고 적음", record: { ...make(all, [1, [2, 0], [0]]), choices: picks }, ok: false, why: "암호화가 아님" },
  { name: "다른 표의 난수 (선택은 같다)", record: { ...honest, opening: make(all, picks).opening }, ok: false, why: "암호화가 아님" },
  { name: "난수 하나가 1 만큼 다름", record: edit(honest, (r) => { r.opening[1][4] = bump(r.opening[1][4]); }), ok: false, why: "암호화가 아님" },
  { name: "두 칸의 난수를 맞바꿈", record: edit(honest, (r) => { [r.opening[0][0], r.opening[0][2]] = [r.opening[0][2], r.opening[0][0]]; }), ok: false, why: "암호화가 아님" },
  { name: "다른 위원 키의 설정 (표는 원래 키로 암호화됨)", record: edit(honest, (r) => { r.election.trustees = [0, 1].map((i) => trusteeKeygen(id, i).pub); }), ok: false, why: "암호화가 아님" },
  // 형식
  { name: "선택이 문항 수보다 적음", record: edit(honest, (r) => { r.choices.pop(); }), ok: false, why: "문항 수" },
  { name: "난수의 줄이 문항 수보다 적음", record: edit(honest, (r) => { r.opening.pop(); }), ok: false, why: "문항 수" },
  { name: "난수가 칸 수보다 적음", record: edit(honest, (r) => { r.opening[0].pop(); }), ok: false, why: "칸 수" },
  { name: "범위를 벗어난 선택지 번호", record: edit(honest, (r) => { r.choices[0] = 3; }), ok: false, why: "범위" },
  { name: "음수 선택지 번호", record: edit(honest, (r) => { r.choices[0] = -1; }), ok: false, why: "범위" },
  { name: "허용되지 않는 순위 조합 (같은 후보 두 번)", record: edit(honest, (r) => { r.choices[1] = [2, 2]; }), ok: false, why: "순위 조합" },
  { name: "순위 수를 넘는 조합", record: edit(honest, (r) => { r.choices[2] = [0, 1]; }), ok: false, why: "순위 조합" },
  { name: "기권을 허용하지 않는 문항의 빈 순위", record: edit(honest, (r) => { r.choices[1] = []; }), ok: false, why: "순위 조합" },
  { name: "단일 선택 문항에 순위로 적은 선택", record: edit(honest, (r) => { r.choices[0] = [1]; }), ok: false, why: "범위" },
  { name: "순위 선택 문항에 번호로 적은 선택", record: edit(honest, (r) => { r.choices[1] = 2; }), ok: false, why: "순위 조합" },
  { name: "문자열로 적은 선택", record: edit(honest, (r) => { r.choices[0] = "1" as never; }), ok: false, why: "범위" },
  { name: "표에 공백 추가 (표준 형태가 아님)", record: edit(honest, (r) => { r.ballot = r.ballot.replace(",", ", "); }), ok: false, why: "표준 형태" },
  { name: "문항 하나가 빠진 표", record: edit(honest, (r) => { const v = JSON.parse(r.ballot); v[1].pop(); r.ballot = JSON.stringify(v); }), ok: false, why: "표 형식" },
  { name: "16진이 아닌 난수", record: edit(honest, (r) => { r.opening[2][0] = "zz" + r.opening[2][0].slice(2); }), ok: false, why: "스칼라" },
  { name: "끝에 줄바꿈이 붙은 난수", record: edit(honest, (r) => { r.opening[2][0] += "\n"; }), ok: false, why: "스칼라" },
  { name: "다른 형식 이름", record: { ...honest, format: "gpyo-audit/v2" }, ok: false, why: "형식" },
  { name: "게시판 기록을 넣음", record: { format: "gpyo-board/v1", election: all, entries: [], tally: null }, ok: false, why: "형식" },
  { name: "모르는 항목 (토큰을 넣은 기록)", record: { ...honest, token: newToken() }, ok: false, why: "항목" },
  { name: "위원 키 증명이 틀린 설정", record: edit(honest, (r) => { r.election.trustees![0].pok.z = bump(r.election.trustees![0].pok.z); }), ok: false, why: "키 증명" },
];
for (const c of cases) if (checkAuditRecord(c.record as AuditRecordJson) !== c.ok) throw new Error("이 구현의 판정이 기대와 다름: " + c.name);
const note = "제출 전 감사의 대조용 사례 (PROTOCOL.md 7절). ok 는 기대하는 판정, why 는 독립 검증기의 거부 사유에 들어 있어야 하는 말.";
writeFileSync(out, `{"note":${JSON.stringify(note)},"cases":[\n` + cases.map((c) => JSON.stringify(c)).join(",\n") + "\n]}\n");
console.log(`사례 ${cases.length}건: 통과 ${cases.filter((c) => c.ok).length}, 거부 ${cases.filter((c) => !c.ok).length}`);
