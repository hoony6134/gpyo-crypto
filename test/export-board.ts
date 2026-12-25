// 모의 선거의 게시판 기록을 JSON 으로 내보낸다. gpyo-verify 가 이 파일만 보고 검증한다.
import { writeFileSync } from "node:fs";
import { simulate } from "./simulate.ts";
const [out, voters = "24"] = process.argv.slice(2);
const { doc, truth } = await simulate({ voters: +voters, contests: [3, 2], revote: true, id: "vector-1" });
writeFileSync(out, JSON.stringify(doc, null, 1));
console.log("실제 득표:", JSON.stringify(truth), "기록된 결과:", JSON.stringify(doc.tally!.counts), "기록 수:", doc.entries.length);
