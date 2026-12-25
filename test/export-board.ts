// 모의 선거의 게시판 기록을 JSON 으로 내보낸다. gpyo-verify 가 이 파일만 보고 검증한다.
// 사용: npm run export-board -- board.json [유권자 수] [choice|ranked]
//   choice: 단일 선택 문항만 (순위 선택이 생기기 전의 기록과 같은 모양)
//   ranked: 단일 선택 2개 + 순위 선택 3개 (같은 모양의 문항 둘은 증명을 문항끼리 옮겨 붙이는 변조 시험용)
import { writeFileSync } from "node:fs";
import { simulate, type ContestSpec } from "./simulate.ts";
const [out, voters = "24", kind = "ranked"] = process.argv.slice(2);
const contests: ContestSpec[] = kind === "choice" ? [3, 2] : [3, 2, { k: 3 }, { k: 3 }, { k: 4, depth: 1, allowBlank: true }];
const { doc, truth } = await simulate({ voters: +voters, contests, revote: true, id: kind === "choice" ? "vector-1" : "vector-2" });
writeFileSync(out, JSON.stringify(doc, null, 1));
console.log("실제 득표:", JSON.stringify(truth), "기록된 결과:", JSON.stringify(doc.tally!.counts), "기록 수:", doc.entries.length);
