// 제출 전 감사 (PROTOCOL.md 7절): 감사 기록과, 독립 검증기와의 대조.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { simulate } from "./simulate.ts";
import { auditBallot, auditRecord, castVote, checkAuditRecord, electionFingerprint, electionPublicKey, newToken, receiptOf, type AuditRecordJson } from "../src/board.ts";

const vectors: { cases: { name: string; record: AuditRecordJson; ok: boolean }[] } = JSON.parse(readFileSync(new URL("./vectors/audit.json", import.meta.url), "utf8"));

test("감사 기록: 저장소에 넣어 둔 사례와 같은 판정 (파이썬 검증기도 같은 파일로 확인한다)", () => {
  assert.ok(vectors.cases.filter((c) => c.ok).length >= 3 && vectors.cases.filter((c) => !c.ok).length >= 20);
  for (const c of vectors.cases) assert.equal(checkAuditRecord(c.record), c.ok, c.name);
});

test("감사 기록: 표를 만든 선택으로만 통과하고, 토큰이 들어가지 않으며, 원본을 고쳐도 기록은 그대로다", async () => {
  const { doc } = await simulate({ voters: 1, contests: [3, { k: 3 }], revote: false });
  const e = doc.election, token = newToken(), choices = [2, [1, 0]], v = castVote(e, token, choices);
  const rec = auditRecord(e, v.ballot, choices, v.opening);
  assert.deepEqual(Object.keys(rec).sort(), ["ballot", "choices", "election", "format", "opening"]);
  assert.equal(JSON.stringify(rec).includes(token), false);
  assert.ok(checkAuditRecord(rec));
  assert.equal(receiptOf(rec.ballot), v.receipt);
  (choices[1] as number[])[0] = 2; v.opening[0][0] = "00".repeat(32);
  assert.ok(checkAuditRecord(rec));
  for (const other of [[1, [1, 0]], [2, [0, 1]], [2, [1]], [0, [0]]]) assert.equal(checkAuditRecord({ ...rec, choices: other }), false);
  assert.equal(checkAuditRecord({ ...rec, format: "gpyo-audit/v2" as never }), false);
  assert.equal(checkAuditRecord({ ...rec, token } as never), false);
  assert.equal(checkAuditRecord(null as never), false);
  assert.equal(auditBallot(e, rec.ballot, rec.choices, rec.opening), true);
});

test("독립 구현과의 대조: 파이썬 검증기가 새로 만든 감사 기록을 같은 판정으로 확인하고, 선택을 이름으로 보여 준다", { skip: !python("verify.py") && "gpyo-verify 또는 python3 이 없음" }, async () => {
  const { doc } = await simulate({ voters: 1, contests: [2, { k: 3 }, { k: 3, depth: 1, allowBlank: true }], revote: false, threshold: { t: 2, n: 3 } });
  const e = doc.election, dir = mkdtempSync(join(tmpdir(), "gpyo-")), file = join(dir, "audit.json");
  const run = (rec: unknown, ...args: string[]) => { writeFileSync(file, JSON.stringify(rec, null, 2)); return spawnSync("python3", [python("verify.py")!, "--audit", file, ...args], { encoding: "utf8" }); };
  const choices = [1, [2, 0], []], v = castVote(e, newToken(), choices), rec = auditRecord(e, v.ballot, choices, v.opening);
  const good = run(rec, "--json", "--expect-receipt", v.receipt, "--expect-config", electionFingerprint(e), "--expect-key", electionPublicKey(e));
  assert.equal(good.status, 0, good.stdout + good.stderr);
  const res = JSON.parse(good.stdout);
  assert.deepEqual([res.audit, res.receipt, res.fingerprint, res.electionKey], [true, v.receipt, electionFingerprint(e), electionPublicKey(e)]);
  assert.deepEqual(res.choices.map((c: { choice: unknown; label: string }) => [c.choice, c.label]), [[1, "선택지 2"], [[2, 0], "1순위 후보 3 > 2순위 후보 1"], [[], "(기권)"]]);
  // 화면과 다른 것을 암호화한 브라우저: 표 자체는 흠이 없지만(증명 통과) 감사에서 걸린다
  const lie = castVote(e, newToken(), [0, [2, 0], []]);
  const bad = run(auditRecord(e, lie.ballot, choices, lie.opening));
  assert.equal(bad.status, 1); assert.match(bad.stdout, /감사 실패.*암호화가 아님/);
  assert.equal(checkAuditRecord(auditRecord(e, lie.ballot, choices, lie.opening)), false);
  // 열어 보라는 요청을 받은 뒤에 표를 바꾼 브라우저: 기록은 통과하지만 화면에 먼저 나온 검증 코드와 다르다
  const swapped = run(rec, "--expect-receipt", lie.receipt);
  assert.equal(swapped.status, 1); assert.match(swapped.stdout, /열어 본 표의 검증 코드/);
  assert.equal(run(rec, "--expect-key", "00".repeat(32)).status, 1);
});

test("독립 구현과의 대조: 파이썬 검증기가 같은 사례 파일에 같은 판정을 낸다", { skip: !python("test_audit.py") && "gpyo-verify 또는 python3 이 없음" }, () => {
  const res = spawnSync("python3", [python("test_audit.py")!, new URL("./vectors/audit.json", import.meta.url).pathname], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

function python(script: string): string | null {
  const p = new URL(`../../gpyo-verify/${script}`, import.meta.url).pathname;
  return existsSync(p) && spawnSync("python3", ["--version"]).status === 0 ? p : null;
}
