// 두 검증기의 판정이 갈리던 기록의 대조용 사례를 내보낸다 ("한쪽만 받던 기록"). gpyo-verify 가 같은 파일로 같은 판정을 내는지 본다.
// 기록 하나(base)와, 그 글의 한 곳을 바꾸는 사례들: 글의 at 번째 글자부터 del 을 지우고 ins 를 넣는다.
// JSON 값이 아니라 글을 바꾸는 것은 NaN, 1.0, 짝 없는 대리 문자처럼 값으로는 적을 수 없는 표기를 다루기 위해서다.
// 사용: npx tsx test/export-strict.ts test/vectors/strict.json
import { writeFileSync } from "node:fs";
import { blind, blindSign, finalize, generateIssuerKey } from "../src/token.ts";
import { assembleTally, boardHead, castVote, chainNext, genesisOf, issuerKey, newToken, receiptOf, tokenMessage, trusteeDecrypt, trusteeKeygen, verifyBoard,
  type BoardJson, type ElectionJson } from "../src/board.ts";

const [out] = process.argv.slice(2);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

// ── 바탕이 되는 작은 선거: 위원 2명, 문항 하나(선택지 2개), 유권자 2명. 첫 유권자는 표를 한 번 고친다 (재투표가 있어야 allowRevote 의 자료형이 판정에 쓰인다) ──
const id = "strict-1", sk = await generateIssuerKey(2048), keys = [0, 1].map((i) => trusteeKeygen(id, i));
const election: ElectionJson = { id, title: "엄격성 사례", allowRevote: true, contests: [{ title: "안건", options: ["찬성", "반대"] }],
  issuerKey: { n: sk.n.toString(16), e: sk.e.toString(16) }, trustees: keys.map((k) => k.pub) };
const doc: BoardJson = { format: "gpyo-board/v1", election, entries: [], tally: null };
let prev = genesisOf(election);
const voter = () => { const token = newToken(), msg = tokenMessage(id, token), { blinded, inv } = blind(issuerKey(election), msg); return { token, signature: hex(finalize(issuerKey(election), msg, blindSign(sk, blinded), inv)) }; };
const submit = (v: { token: string; signature: string }, revision: number, choice: number) => {
  const b = castVote(election, v.token, [choice]);
  prev = chainNext(prev, v.token, revision, b.receipt);
  doc.entries.push({ ...v, revision, ballot: b.ballot, receipt: b.receipt, chainHash: prev });
};
const v0 = voter(), v1 = voter();
submit(v0, 0, 1); submit(v0, 1, 0); submit(v1, 0, 1); // 집계: 찬성 1, 반대 1
doc.tally = assembleTally(doc, keys.map((k, i) => trusteeDecrypt(doc, i, k.x, boardHead(doc))));
const base = JSON.stringify(doc);
if (JSON.stringify(doc.tally.counts) !== "[[1,1]]" || /[^\u0000-\uffff]/u.test(base)) throw new Error("바탕 기록이 사례의 전제와 다름");

// ── 사례 ──
type Expect = "accept" | "reject" | { js: "accept" | "reject"; py: "accept" | "reject" };
type Case = { name: string; at: number; del: string; ins: string; expect: Expect; why?: string };
const cases: Case[] = [];
const verdict = (text: string) => { try { verifyBoard(JSON.parse(text)); return "accept"; } catch { return "reject"; } };
/** 바뀐 글과 바탕 글의 차이를 한 곳의 (at, del, ins) 로 적는다. */
function add(name: string, text: string, expect: Expect, why?: string) {
  let a = 0; while (a < base.length && a < text.length && base[a] === text[a]) a++;
  let b = 0; while (b < base.length - a && b < text.length - a && base[base.length - 1 - b] === text[text.length - 1 - b]) b++;
  const c: Case = { name, at: a, del: base.slice(a, base.length - b), ins: text.slice(a, text.length - b), expect, ...(why ? { why } : {}) };
  if (base.slice(0, c.at) + c.ins + base.slice(c.at + c.del.length) !== text) throw new Error("차이를 적지 못함: " + name);
  const want = typeof expect === "string" ? expect : expect.js;
  if (verdict(text) !== want) throw new Error(`이 구현의 판정(${verdict(text)})이 기대(${want})와 다름: ${name}`);
  cases.push(c);
}
/** 값을 바꾸는 사례 */
const obj = (name: string, f: (d: any) => void, expect: Expect, why?: string) => { const d = JSON.parse(base); f(d); add(name, JSON.stringify(d), expect, why); };
/** 글을 바꾸는 사례: find 는 바탕 글에 한 번만 나와야 한다 */
const raw = (name: string, find: string, replace: string, expect: Expect, why?: string) => {
  if (base.split(find).length !== 2) throw new Error("찾는 글이 한 번만 나와야 함: " + name);
  add(name, base.replace(find, () => replace), expect, why);
};
/** 마지막 기록의 표 문자열을 바꾸고 검증 코드와 체인을 다시 맞춘다 (투표함이 기록을 다시 쓴 경우). 암호문과 증명의 값은 그대로다 */
const ballot = (name: string, g: (text: string) => string, expect: Expect, why?: string) => obj(name, (d) => {
  const n = d.entries.length, en = d.entries[n - 1];
  en.ballot = g(en.ballot); en.receipt = receiptOf(en.ballot);
  en.chainHash = chainNext(d.entries[n - 2].chainHash, en.token, en.revision, en.receipt);
}, expect, why);
const sig = doc.entries[2].signature, n = election.issuerKey.n, q = (s: string) => JSON.stringify(s);

add("바탕 기록 그대로", base, "accept");
// 표의 모양 (규약 3절): 값은 같지만 정해진 모양이 아닌 표. 검증 코드가 달라지므로 같은 표가 여러 검증 코드를 갖게 된다
ballot("표: 맨 앞의 1 을 true 로", (t) => t.replace(/^\[1,/, "[true,"), "reject", "표 형식");
ballot("표: 맨 앞의 1 을 1.0 으로", (t) => t.replace(/^\[1,/, "[1.0,"), "reject", "표");
ballot("표: 암호문 쌍 [a, b] 를 객체 {a: 0, b: 0} 로", (t) => t.replace(/\["([0-9a-f]{64})","([0-9a-f]{64})"\]/, '{"$1":0,"$2":0}'), "reject", "표 형식");
ballot("표: 범위 증명의 도전값 쌍을 객체로", (t) => t.replace(/\[\[\["([0-9a-f]{64})","([0-9a-f]{64})"\],/, '[[{"$1":0,"$2":0},'), "reject", "표 형식");
ballot("표: 합계 증명 [c, z] 를 객체로", (t) => t.replace(/\["([0-9a-f]{64})","([0-9a-f]{64})"\]\]\]\]$/, '{"$1":0,"$2":0}]]]'), "reject", "표 형식");
ballot("표: 문항을 배열 대신 객체로", (t) => { const v = JSON.parse(t); return JSON.stringify([1, { 0: v[1][0] }]); }, "reject", "표 형식");
// 투표권 서명의 16진 표기 (규약 9.1절: 정해진 글자 종류, 앞뒤에 아무것도 붙지 않는다)
raw("서명 끝에 줄바꿈", q(sig), q(sig + "\n"), "reject", "투표권 서명의 형식");
raw("서명을 대문자 16진으로", q(sig), q(sig.toUpperCase()), "reject", "투표권 서명의 형식");
raw("서명의 바이트 사이에 공백", q(sig), q(sig.replace(/(..)/g, "$1 ").trim()), "reject", "투표권 서명의 형식");
// 발급 공개키의 표기 (규약 4절)
raw("발급 키 n 앞에 0x", q(n), q("0x" + n), "reject", "발급 공개키");
raw("발급 키 n 가운데 밑줄", q(n), q(n.slice(0, 8) + "_" + n.slice(8)), "reject", "발급 공개키");
raw("발급 키 n 앞에 00", q(n), q("00" + n), "reject", "발급 공개키");
raw("발급 키 n 을 대문자로", q(n), q(n.toUpperCase()), "reject", "발급 공개키");
raw("발급 키 n 을 배열로", q(n), "[" + q(n) + "]", "reject", "발급 공개키");
raw("발급 키 e 를 ' +1_0001 ' 로", '"e":"10001"', '"e":" +1_0001 "', "reject", "발급 공개키");
// 발표된 득표의 표기
raw("득표를 true 로", '"counts":[[1,1]]', '"counts":[[true,true]]', "reject", "발표된 결과의 형식");
raw("득표를 문자열로", '"counts":[[1,1]]', '"counts":[["1","1"]]', "reject", "발표된 결과의 형식");
raw("득표를 객체로", '"counts":[[1,1]]', '"counts":{"0":[1,1]}', "reject", "발표된 결과의 형식");
// 표준 JSON 밖의 상수
raw("NaN 이 든 파일", '"format":"gpyo-board/v1"', '"format":"gpyo-board/v1","note":NaN', "reject", "표준 JSON");
raw("Infinity 가 든 파일", '"format":"gpyo-board/v1"', '"format":"gpyo-board/v1","note":Infinity', "reject", "표준 JSON");
raw("-Infinity 가 든 파일", '"format":"gpyo-board/v1"', '"format":"gpyo-board/v1","note":-Infinity', "reject", "표준 JSON");
// 선거 설정의 자료형
obj("선거 id 가 null", (d) => { d.election.id = null; }, "reject", "선거 id");
obj("선거 id 를 배열로 (['strict-1'] 은 문자열로 바뀌면 같은 글자다)", (d) => { d.election.id = [d.election.id]; }, "reject", "선거 id");
obj("allowRevote 를 [] 로 (자바스크립트에서는 참, 파이썬에서는 거짓)", (d) => { d.election.allowRevote = []; }, "reject", "allowRevote");
obj("allowRevote 를 {} 로", (d) => { d.election.allowRevote = {}; }, "reject", "allowRevote");
obj("allowRevote 를 1 로", (d) => { d.election.allowRevote = 1; }, "reject", "allowRevote");
obj("allowRevote 를 문자열 'true' 로", (d) => { d.election.allowRevote = "true"; }, "reject", "allowRevote");
obj("선거 제목을 수로", (d) => { d.election.title = 5; }, "reject", "선거 제목");
obj("문항 제목을 배열로", (d) => { d.election.contests[0].title = ["안건"]; }, "reject", "문항 0");
obj("선택지 이름을 배열로", (d) => { d.election.contests[0].options[0] = ["찬성"]; }, "reject", "문항 0");
obj("선택지 이름을 수로", (d) => { d.election.contests[0].options[1] = 2; }, "reject", "문항 0");
raw("선거 제목에 짝 없는 대리 문자", '"title":"엄격성 사례"', '"title":"엄격성 사례\\ud800"', "reject", "표준형");
raw("선택지 이름에 짝 없는 대리 문자", '"options":["찬성"', '"options":["찬성\\udc00"', "reject", "표준형");
raw("설정에 정수가 아닌 수가 든 모르는 항목", '"allowRevote":true', '"allowRevote":true,"weight":1.5', "reject", "표준형");
raw("설정에 영숫자·밑줄이 아닌 이름의 항목", '"allowRevote":true', '"allowRevote":true,"메모":"x"', "reject", "표준형");
raw("설정에 모르는 항목 (받아들이지만 선거 지문이 달라진다)", '"allowRevote":true', '"allowRevote":true,"note":"x"', "accept");
// 기록과 개표 기록의 모양
obj("복호화 조각 끝에 남는 줄 (null)", (d) => { d.tally.decryptions.push(null); }, "reject", "문항 수");
obj("문항 안에 남는 칸", (d) => { d.tally.decryptions[0].push(d.tally.decryptions[0][1]); }, "reject", "칸 수");
obj("복호화 조각을 배열 대신 객체로", (d) => { d.tally.decryptions = { 0: d.tally.decryptions[0] }; }, "reject", "문항 수");
obj("한 칸의 조각을 배열 대신 객체로", (d) => { d.tally.decryptions[0][0] = { 0: d.tally.decryptions[0][0][0], 1: d.tally.decryptions[0][0][1] }; }, "reject", "조각 수");
obj("한 칸에 조각이 하나 더", (d) => { d.tally.decryptions[0][1].push(d.tally.decryptions[0][1][0]); }, "reject", "조각 수");
obj("전원 방식의 개표 기록에 위원 목록", (d) => { d.tally.trustees = [0, 1]; }, "reject", "위원 목록");
obj("기록을 배열 대신 객체로", (d) => { d.entries = { ...d.entries }; }, "reject", "기록의 형식");
obj("검증 코드를 배열로", (d) => { d.entries[2].receipt = [d.entries[2].receipt]; }, "reject", "기록 2: 형식");
obj("revision 을 문자열로", (d) => { d.entries[0].revision = "0"; }, "reject", "revision");
obj("기록에 모르는 항목 (받아들인다)", (d) => { d.entries[0].note = "x"; }, "accept");
raw("맨 바깥에 모르는 항목 (받아들인다)", '"format":"gpyo-board/v1"', '"format":"gpyo-board/v1","note":"x"', "accept");
raw("같은 항목이 두 번 (둘 다 뒤의 것을 쓴다)", '"allowRevote":true', '"allowRevote":false,"allowRevote":true', "accept");
add("파일 맨 앞의 BOM", "\ufeff" + base, "reject");
add("파일 끝에 붙은 글자", base + "x", "reject");
// 정수의 표기 (규약 9.1절): 자바스크립트는 JSON 을 읽고 나면 1 과 1.0 을 구별할 수 없다. 문서에 적힌, 남아 있는 차이다
raw("득표를 1.0 으로 (문서화된 차이: 파이썬만 거부)", '"counts":[[1,1]]', '"counts":[[1.0,1.0]]', { js: "accept", py: "reject" }, "발표된 결과의 형식");
raw("revision 을 1.0 으로 (문서화된 차이: 파이썬만 거부)", '"revision":1,', '"revision":1.0,', { js: "accept", py: "reject" }, "revision");
raw("revision 을 1e0 으로 (문서화된 차이: 파이썬만 거부)", '"revision":1,', '"revision":1e0,', { js: "accept", py: "reject" }, "revision");

const note = "두 검증기의 판정이 갈리던 기록의 대조용 사례. base 는 기록의 글, 사례마다 at 번째 글자(UTF-16 단위 = 이 글에서는 코드 포인트)부터 del 을 지우고 ins 를 넣는다. "
  + "expect 는 기대하는 판정(accept/reject, 구현마다 다르면 {js, py}), why 는 파이썬 검증기의 거부 사유에 들어 있어야 하는 말.";
writeFileSync(out, `{"note":${JSON.stringify(note)},\n"base":${JSON.stringify(base)},\n"cases":[\n` + cases.map((c) => JSON.stringify(c)).join(",\n") + "\n]}\n");
const split = cases.filter((c) => typeof c.expect !== "string").length;
console.log(`사례 ${cases.length}건: 둘 다 수락 ${cases.filter((c) => c.expect === "accept").length}, 둘 다 거부 ${cases.filter((c) => c.expect === "reject").length}, 문서화된 차이 ${split}`);
