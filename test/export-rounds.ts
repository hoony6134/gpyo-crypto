// 탈락·이양 계산의 대조용 사례를 JSON 으로 내보낸다. gpyo-verify 가 같은 입력에서 같은 결과를 내는지 본다.
// 사용: npx tsx test/export-rounds.ts rounds.json [사례 수]
import { writeFileSync } from "node:fs";
import { rankedRounds, rankedTuples, type RankedRule } from "../src/board.ts";
const [out, n = "400"] = process.argv.slice(2);
let seed = 20261225; // 고정된 씨앗: 다시 만들어도 같은 파일이 나온다
const pick = (m: number) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >>> 8) % m; };
const cases = Array.from({ length: +n }, (_, it) => {
  const options = 2 + pick(7), depth = 1 + pick(Math.min(options, options > 6 ? 2 : 3)), blank = pick(2) === 0;
  const tuples = rankedTuples(options, depth, blank), counts = tuples.map(() => 0);
  // 표가 적을수록 동률이 잦다. 몇몇 조합에 표를 몰아 탈락·이양이 여러 단계 이어지게 한다.
  for (let v = pick(it % 3 === 0 ? 12 : 300); v > 0; v--) counts[pick(4) ? pick(Math.min(tuples.length, 2 * options)) : pick(tuples.length)]++;
  const rule: RankedRule = { denominator: (["continuing", "valid", "counted"] as const)[pick(3)], tieBreak: (["lookback", "stop"] as const)[pick(2)] };
  if (pick(2)) rule.order = Array.from({ length: options }, (_, i) => i).sort(() => pick(3) - 1);
  return { options, depth, blank, counts, rule, outcome: rankedRounds(options, tuples, counts, rule) };
});
writeFileSync(out, "[\n" + cases.map((c) => JSON.stringify(c)).join(",\n") + "\n]\n");
const by = (s: string) => cases.filter((c) => c.outcome.status === s).length;
console.log(`사례 ${cases.length}: 당선 ${by("elected")}, 과반 없음 ${by("no-majority")}, 동률 미결 ${by("tie")}, 여러 단계 ${cases.filter((c) => c.outcome.rounds.length > 2).length}`);
