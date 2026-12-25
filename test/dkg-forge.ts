// 시험 전용: 부정직한 개표 위원을 흉내 낸다. 서명은 제대로 하되 내용이 틀린 기록을 만든다.
// src/dkg.ts 의 내부 함수를 쓰지 않고 PROTOCOL.md 9절의 유도식을 여기서 다시 구현한다 (명세와 구현이 같은지도 함께 확인된다).
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { bytesToHex as hex, hexToBytes as unhex } from "@noble/hashes/utils.js";
import { ristretto as G } from "../src/group.ts";
import { scheme } from "../src/scheme.ts";
import type { ComplaintRecord, DealRecord, KeygenJson } from "../src/dkg.ts";

const S = scheme(G), te = new TextEncoder();
const hexS = (x: bigint) => x.toString(16).padStart(64, "0");
const sha = (s: string) => hex(sha256(te.encode(s)));
const u32 = (n: number) => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);
export function derive(label: string, ctx: string, secret: string): bigint {
  const h = sha512.create();
  for (const p of [te.encode("gpyo/v1/ristretto255"), te.encode(label), te.encode(ctx), unhex(secret)]) h.update(u32(p.length)).update(p);
  return BigInt("0x" + hex(h.digest())) % G.q;
}
const sign = (domain: string, ctx: string, secret: string, x: bigint) => {
  const p = S.proveKnow(domain, te.encode(ctx), x, derive("secret/nonce/" + domain, ctx, secret));
  return { c: hexS(p.c), z: hexS(p.z) };
};
export const kctxOf = (id: string, kg: KeygenJson) => `gpyo/dkg|${id}|${kg.t}|${kg.n}|${kg.ceremony}`;
export const r1Of = (id: string, kg: KeygenJson) => sha(`${kctxOf(id, kg)}|keys|${kg.keys.map((k) => `${k!.e}:${k!.sig.c}:${k!.sig.z}`).join("|")}`);
const bodyOf = (d: DealRecord) => sha(`${d.commitments.join(",")}|${d.pok.c}|${d.pok.z}|${d.shares.map((x) => x ?? "").join(",")}`);
export const r2Of = (id: string, kg: KeygenJson) =>
  sha(`${kctxOf(id, kg)}|${r1Of(id, kg)}|deals|${kg.deals.map((d) => `${bodyOf(d!)}:${d!.sig.c}:${d!.sig.z}`).join("|")}`);
export const commKey = (id: string, kg: KeygenJson, secret: string) => derive("secret/dkg-key", kctxOf(id, kg), secret);
export const coefficients = (id: string, kg: KeygenJson, secret: string) =>
  Array.from({ length: kg.t }, (_, k) => derive("secret/dkg-coef", `${kctxOf(id, kg)}|${r1Of(id, kg)}|${k}`, secret));

/** 위원 i 가 분배 기록의 내용을 바꾼 뒤 자기 통신 키로 다시 서명한다. */
export function resignDeal(id: string, kg: KeygenJson, i: number, secret: string, deal: DealRecord): DealRecord {
  const ctx = `${kctxOf(id, kg)}|${r1Of(id, kg)}|deal|${i}|${bodyOf(deal)}`;
  return { ...deal, sig: sign("dkg-deal", ctx, secret, commKey(id, kg, secret)) };
}
/** 위원 from 이 위원 to 에게 줄 몫을 (맞든 틀리든) 암호화한다. */
export function sealShare(id: string, kg: KeygenJson, from: number, to: number, secret: string, share: bigint): string {
  const k = G.exp(G.dec(unhex(kg.keys[to]!.e)), commKey(id, kg, secret));
  const okm = hkdf(sha256, G.enc(k), undefined, te.encode(`${kctxOf(id, kg)}|${r1Of(id, kg)}|share|${from}|${to}`), 64);
  const ct = unhex(hexS(share)).map((b, x) => b ^ okm[x]);
  return hex(ct) + hex(hmac(sha256, okm.subarray(32), ct));
}
/** 위원 i 가 위원 to 에게 틀린 몫(맞는 값 + 1)을 보내고, 나머지는 정직하게 만든 분배 기록. 인증 태그와 서명은 모두 맞다. */
export function dealWithBadShare(id: string, kg: KeygenJson, i: number, to: number, secret: string, honest: DealRecord): DealRecord {
  const good = S.polyEval(coefficients(id, kg, secret), BigInt(to + 1));
  const shares = honest.shares.map((x, j) => (j === to ? sealShare(id, kg, i, to, secret, (good + 1n) % G.q) : x));
  return resignDeal(id, kg, i, secret, { ...honest, shares });
}
/** 위원 by 가 (받은 몫이 맞는데도) 위원 against 를 상대로 내는 불만. 공유 비밀과 그 증명은 진짜다. */
export function complaint(id: string, kg: KeygenJson, by: number, against: number, secret: string): ComplaintRecord {
  const e = commKey(id, kg, secret), Ea = G.dec(unhex(kg.keys[against]!.e)), k = G.exp(Ea, e);
  const ctx = `${kctxOf(id, kg)}|${r2Of(id, kg)}|complaint|${by}|${against}`;
  const p = S.proveEq("dkg-complaint", te.encode(ctx), G.g, Ea, G.exp(G.g, e), k, e, derive("secret/nonce/dkg-complaint", ctx, secret));
  return { by, against, k: hex(G.enc(k)), proof: { c: hexS(p.c), z: hexS(p.z) } };
}
/** 위원 j 의 확인 서명 (R2 가 무엇이든 서명한다: 확인 절차를 건너뛰는 부정직한 위원) */
export const blindConfirm = (id: string, kg: KeygenJson, j: number, secret: string) =>
  ({ sig: sign("dkg-confirm", `${kctxOf(id, kg)}|${r2Of(id, kg)}|confirm|${j}`, secret, commKey(id, kg, secret)) });
