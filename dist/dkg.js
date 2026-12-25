// 문턱(t-of-n) 개표 위원 키의 생성 의식 (PROTOCOL.md 9절).
// 신뢰할 분배자가 없다: 위원마다 차수 t−1 의 다항식을 뽑아 계수의 커밋(Feldman)을 공개하고, 다른 위원에게 줄 몫을
// 그 위원의 통신 키로 암호화해 올린다 (Pedersen 의 분산 키 생성). 선거 개인키는 어디에도 한 번도 만들어지지 않는다.
//
// 세 번의 게시로 끝난다: ① 통신 키 → ② 분배(커밋·상수항 증명·암호화한 몫) → ③ 확인 또는 불만.
// 위원이 지켜야 하는 비밀은 32바이트 하나뿐이고, 나머지는 그 비밀과 공개 기록에서 언제든 다시 계산된다.
// 모든 함수는 순수하다: (내 비밀, 지금까지의 기록) → 올릴 기록. 같은 입력이면 바이트까지 같은 출력이 나온다.
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { ristretto as G } from "./group.js";
import { S, hex, hexP, hexS, parseP, parseProof, proofJson, te, unhex } from "./codec.js";
export const MAX_TRUSTEES = 32;
const CEREMONY = /^[A-Za-z0-9._-]{1,64}$/;
const H64 = /^[0-9a-f]{64}$/, H128 = /^[0-9a-f]{128}$/;
const h64 = (s) => typeof s === "string" && H64.test(s);
const sha256hex = (s) => hex(sha256(te.encode(s)));
const need = (ok, why) => { if (!ok)
    throw new Error(why); };
/** 정해진 항목만 가진 객체인가 (모르는 항목이 섞이면 서명·해시에 묶이지 않으므로 거부한다) */
function exact(o, required, optional = []) {
    if (typeof o !== "object" || o === null || Array.isArray(o))
        return false;
    const keys = Object.keys(o);
    return required.every((k) => keys.includes(k)) && keys.every((k) => required.includes(k) || optional.includes(k));
}
const isProof = (p) => exact(p, ["c", "z"]) && h64(p.c) && h64(p.z);
const isConfirm = (r) => exact(r, ["sig"]) && isProof(r.sig);
const isComplaint = (c) => exact(c, ["by", "against", "k", "proof"]) && h64(c.k) && isProof(c.proof);
function shape(id, kg) {
    need(typeof id === "string" && id.length > 0 && !id.includes("|"), "선거 id 에 | 를 쓸 수 없습니다");
    need(exact(kg, ["mode", "t", "n", "ceremony", "keys", "deals", "confirms"], ["complaints"]) && kg.mode === "threshold", "키 생성 기록의 형식");
    const { t, n } = kg;
    need(Number.isInteger(n) && Number.isInteger(t) && 1 <= t && t <= n && n <= MAX_TRUSTEES, "문턱 설정 (1 ≤ t ≤ n ≤ 32)");
    need(typeof kg.ceremony === "string" && CEREMONY.test(kg.ceremony), "의식 이름");
    for (const part of [kg.keys, kg.deals, kg.confirms])
        need(Array.isArray(part) && part.length === n, "키 생성 기록의 자리 수");
    need(kg.complaints === undefined || Array.isArray(kg.complaints), "불만 기록의 형식");
    return { t, n, kctx: `gpyo/dkg|${id}|${t}|${n}|${kg.ceremony}` };
}
function keyLine(rec, i) {
    need(exact(rec, ["e", "sig"]) && h64(rec.e) && isProof(rec.sig), `위원 ${i}: 통신 키 기록의 형식`);
    return `${rec.e}:${rec.sig.c}:${rec.sig.z}`;
}
/** 분배 기록의 본문 문자열. 서명과 R2 에는 이 문자열의 SHA-256 이 들어간다. */
function dealBody(rec, s, i) {
    need(exact(rec, ["commitments", "pok", "shares", "sig"]) && isProof(rec.pok) && isProof(rec.sig), `위원 ${i}: 분배 기록의 형식`);
    need(Array.isArray(rec.commitments) && rec.commitments.length === s.t && rec.commitments.every(h64), `위원 ${i}: 커밋 수`);
    need(Array.isArray(rec.shares) && rec.shares.length === s.n, `위원 ${i}: 몫의 수`);
    need(rec.shares.every((x, j) => (j === i ? x === null : typeof x === "string" && H128.test(x))), `위원 ${i}: 몫의 형식`);
    return `${rec.commitments.join(",")}|${rec.pok.c}|${rec.pok.z}|${rec.shares.map((x) => x ?? "").join(",")}`;
}
const rosterHash = (s, keys) => sha256hex(`${s.kctx}|keys|${keys.map(keyLine).join("|")}`);
const dealsHash = (s, r1, deals) => sha256hex(`${s.kctx}|${r1}|deals|${deals.map((d, i) => `${sha256hex(dealBody(d, s, i))}:${d.sig.c}:${d.sig.z}`).join("|")}`);
const all = (xs) => xs.every((x) => x !== null && x !== undefined);
/**
 * 끝난 의식의 기록 해시 R2 (형식만 본다). 통신 키와 분배 기록 전부, 그리고 선거 id·t·n·의식 이름이 들어 있다.
 * 표·복호화 증명·체인의 문맥에 이 값이 들어가므로, 다른 선거·다른 방식·다른 (t, n) 의 기록과 섞일 수 없다.
 */
export function transcriptHash(id, kg) {
    const s = shape(id, kg);
    need(all(kg.keys) && all(kg.deals), "키 생성 의식이 끝나지 않았습니다");
    return dealsHash(s, rosterHash(s, kg.keys), kg.deals);
}
// ── 문맥 문자열 ──
const keyCtx = (s, i) => `${s.kctx}|key|${i}`;
const pokCtx = (s, r1, i) => `${s.kctx}|${r1}|pok|${i}`;
const dealCtx = (s, r1, i, bodyHash) => `${s.kctx}|${r1}|deal|${i}|${bodyHash}`;
const shareInfo = (s, r1, from, to) => `${s.kctx}|${r1}|share|${from}|${to}`;
const confirmCtx = (s, r2, j) => `${s.kctx}|${r2}|confirm|${j}`;
const complaintCtx = (s, r2, by, against) => `${s.kctx}|${r2}|complaint|${by}|${against}`;
// ── 몫의 암호화: 두 통신 키의 Diffie–Hellman 값 → HKDF-SHA-256 → (XOR 패드 32바이트, HMAC 키 32바이트) ──
// 키 하나로 메시지 하나(32바이트 스칼라)만 암호화한다: info 에 의식·명단(R1)·보내는 위원·받는 위원이 들어가고,
// 그 조합에서 보낼 몫은 하나로 정해져 있다.
function sealKeys(k, info) {
    const okm = hkdf(sha256, G.enc(k), undefined, te.encode(info), 64);
    return { pad: okm.subarray(0, 32), mac: okm.subarray(32, 64) };
}
function seal(k, info, share) {
    const { pad, mac } = sealKeys(k, info);
    const ct = unhex(hexS(share), 32).map((b, x) => b ^ pad[x]);
    return hex(ct) + hex(hmac(sha256, mac, ct));
}
/** 인증 태그가 틀리거나 스칼라가 아니면 null */
function open(k, info, wire) {
    const { pad, mac } = sealKeys(k, info);
    const ct = unhex(wire.slice(0, 64), 32);
    if (hex(hmac(sha256, mac, ct)) !== wire.slice(64))
        return null;
    const s = BigInt("0x" + hex(ct.map((b, x) => b ^ pad[x])));
    return s < G.q ? s : null;
}
/** 지금까지의 기록을 모두 확인한다. 서명·증명이 하나라도 틀리거나 단계가 뒤섞여 있으면 예외. */
function load(id, kg) {
    const s = shape(id, kg), { t, n } = s;
    const idx = Array.from({ length: n }, (_, i) => i);
    const missing = (xs) => idx.filter((i) => xs[i] === null || xs[i] === undefined);
    const E = kg.keys.map((rec, i) => {
        if (rec === null || rec === undefined)
            return null;
        keyLine(rec, i);
        const e = parseP(rec.e);
        need(S.verifyKnow("dkg-key", te.encode(keyCtx(s, i)), e, parseProof(rec.sig)), `위원 ${i}: 통신 키 서명`);
        return e;
    });
    const present = kg.keys.filter((k) => k !== null && k !== undefined).map((k) => k.e);
    need(new Set(present).size === present.length, "같은 통신 키가 두 자리에 있습니다");
    const out = { ...s, E, stage: "keys", waiting: missing(kg.keys), verdicts: [] };
    const complaints = kg.complaints ?? [];
    if (!all(kg.keys)) {
        need(missing(kg.deals).length === n && missing(kg.confirms).length === n && !complaints.length, "통신 키가 다 모이기 전에 올라온 기록이 있습니다");
        return out;
    }
    const r1 = (out.r1 = rosterHash(s, kg.keys));
    const C = kg.deals.map((rec, i) => {
        if (rec === null || rec === undefined)
            return null;
        const body = dealBody(rec, s, i), commits = rec.commitments.map(parseP);
        need(S.verifyKnow("dkg-deal", te.encode(dealCtx(s, r1, i, sha256hex(body))), E[i], parseProof(rec.sig)), `위원 ${i}: 분배 서명`);
        need(S.verifyKnow("dkg-pok", te.encode(pokCtx(s, r1, i)), commits[0], parseProof(rec.pok)), `위원 ${i}: 상수항 증명`);
        return commits;
    });
    if (!all(kg.deals)) {
        need(missing(kg.confirms).length === n && !complaints.length, "분배가 다 모이기 전에 올라온 기록이 있습니다");
        return { ...out, stage: "deals", waiting: missing(kg.deals) };
    }
    out.C = C;
    const r2 = (out.r2 = dealsHash(s, r1, kg.deals));
    kg.confirms.forEach((rec, j) => {
        if (rec === null || rec === undefined)
            return;
        need(isConfirm(rec), `위원 ${j}: 확인 기록의 형식`);
        need(S.verifyKnow("dkg-confirm", te.encode(confirmCtx(s, r2, j)), E[j], parseProof(rec.sig)), `위원 ${j}: 확인 서명`);
    });
    const seen = new Set();
    const verdicts = complaints.map((c) => {
        need(isComplaint(c), "불만 기록의 형식");
        const { by, against } = c;
        need(idx.includes(by) && idx.includes(against) && by !== against && !seen.has(`${by}>${against}`), "불만 기록의 위원 번호");
        seen.add(`${by}>${against}`);
        // k = (against 의 통신 키)^(by 의 비밀키) 임을 증명: log_g E_by = log_{E_against} k
        const k = parseP(c.k);
        need(!G.eq(k, G.id) && S.verifyEq("dkg-complaint", te.encode(complaintCtx(s, r2, by, against)), G.g, E[against], E[by], k, parseProof(c.proof)), `위원 ${by} 의 불만: 공유 비밀 증명`);
        // 확인과 불만은 한 위원이 둘 중 하나만 낸다. 그래서 n 명이 모두 확인한 의식은 뒤집을 수 없다 (9.7절).
        need(kg.confirms[by] === null || kg.confirms[by] === undefined, `위원 ${by}: 확인한 위원은 불만을 낼 수 없습니다`);
        const share = open(k, shareInfo(s, r1, against, by), kg.deals[against].shares[by]);
        const valid = share !== null && S.verifyDealt(out.C[against], BigInt(by + 1), share);
        return { by, against, atFault: valid ? by : against };
    });
    if (verdicts.length)
        return { ...out, stage: "aborted", waiting: [], verdicts };
    const waiting = missing(kg.confirms);
    return { ...out, stage: waiting.length ? "confirms" : "complete", waiting };
}
/** [투표함·누구나] 의식이 어디까지 왔는가. 기록이 틀리면 예외. 불만이 하나라도 있으면 aborted 이고, 누구 잘못인지 함께 알려 준다. */
export function dkgStatus(id, kg) {
    const { stage, waiting, verdicts } = load(id, kg);
    return { stage, waiting, verdicts };
}
/** 끝난 의식에서 선거 공개키 h = ∏ C_{i,0} 와 위원별 검증 키 h_j = ∏_i ∏_k C_{i,k}^((j+1)^k) 를 계산한다. 끝나지 않았거나 중단된 의식이면 예외. */
export function thresholdKey(id, kg) {
    const st = load(id, kg);
    need(st.stage !== "aborted", "키 생성 의식이 불만 제기로 중단되었습니다");
    need(st.stage === "complete", "키 생성 의식이 끝나지 않았습니다");
    const F = Array.from({ length: st.t }, (_, k) => st.C.reduce((p, c) => G.mul(p, c[k]), G.id)); // 합친 다항식의 커밋
    need(!G.eq(F[0], G.id), "선거 공개키가 항등원입니다");
    return { h: F[0], hs: Array.from({ length: st.n }, (_, j) => S.commitEval(F, BigInt(j + 1))), t: st.t, n: st.n, r2: st.r2 };
}
// ── 위원의 비밀에서 나오는 값 ──
/** 비밀에서 스칼라를 유도한다: H 와 같은 틀(길이 접두 SHA-512 mod q)에 원소 대신 비밀을 넣는다. */
function derive(label, ctx, seed) {
    const h = sha512.create();
    for (const p of [te.encode("gpyo/v1/" + G.name), te.encode(label), te.encode(ctx), seed]) {
        h.update(new Uint8Array([p.length >>> 24, p.length >>> 16, p.length >>> 8, p.length])).update(p);
    }
    return BigInt("0x" + hex(h.digest())) % G.q;
}
/** 증명·서명의 난수. 영역·문맥·비밀로 정해지므로 같은 기록은 언제나 같은 바이트로 나오고, 같은 난수가 다른 도전값과 만나지 않는다. */
const nonce = (domain, ctx, seed) => derive("secret/nonce/" + domain, ctx, seed);
const sign = (domain, ctx, seed, x) => proofJson(S.proveKnow(domain, te.encode(ctx), x, nonce(domain, ctx, seed)));
function commKey(s, seed) {
    const e = derive("secret/dkg-key", s.kctx, seed);
    need(e !== 0n, "비밀을 다시 만드세요");
    return e;
}
/** 다항식의 계수. 명단(R1)이 정해진 뒤에 유도하므로, 명단이 다르면 전혀 다른 다항식이 된다. */
function coefficients(s, r1, seed) {
    const a = Array.from({ length: s.t }, (_, k) => derive("secret/dkg-coef", `${s.kctx}|${r1}|${k}`, seed));
    need(a[0] !== 0n, "비밀을 다시 만드세요");
    return a;
}
// 기록의 비교는 서명·해시에 들어가는 문자열로 한다. JSON 객체의 항목 순서는 저장소(예: PostgreSQL jsonb)를 거치며
// 바뀔 수 있으므로, 직렬화한 글자를 그대로 견주면 같은 기록을 다르다고 하게 된다.
const sameProof = (a, b) => a.c === b.c && a.z === b.z;
const sameKey = (a, b, i) => keyLine(a, i) === keyLine(b, i);
const sameDeal = (s, a, b, i) => dealBody(a, s, i) === dealBody(b, s, i) && sameProof(a.sig, b.sig);
const sameConfirm = (a, b) => isConfirm(a) && isConfirm(b) && sameProof(a.sig, b.sig);
const sameComplaint = (a, b) => isComplaint(a) && isComplaint(b) && a.by === b.by && a.against === b.against && a.k === b.k && sameProof(a.proof, b.proof);
const filled = (x) => x !== null && x !== undefined;
const slot = (s, i) => need(Number.isInteger(i) && i >= 0 && i < s.n, "위원 번호");
/** [개표 위원의 기기] 선거마다 하나씩 간직할 32바이트 비밀. 이것만 있으면 나머지는 공개 기록에서 다시 계산된다. */
export const dkgNewSecret = () => hex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
/** 빈 의식 기록 */
export const dkgNew = (t, n, ceremony) => ({ mode: "threshold", t, n, ceremony, keys: Array(n).fill(null), deals: Array(n).fill(null), confirms: Array(n).fill(null) });
/** [개표 위원의 기기] ① 통신 키를 만든다. */
export function dkgRound1(id, kg, index, secret) {
    const s = shape(id, kg), seed = unhex(secret, 32);
    slot(s, index);
    const e = commKey(s, seed);
    return { e: hexP(G.exp(G.g, e)), sig: sign("dkg-key", keyCtx(s, index), seed, e) };
}
/** [개표 위원의 기기] ② 모든 위원의 통신 키가 모인 뒤: 다항식의 커밋과 다른 위원에게 줄 몫(암호화)을 만든다. */
export function dkgRound2(id, kg, index, secret) {
    const st = load(id, kg), seed = unhex(secret, 32);
    slot(st, index);
    need(st.r1, "통신 키가 아직 다 모이지 않았습니다");
    need(sameKey(kg.keys[index], dkgRound1(id, kg, index, secret), index), "기록의 통신 키가 내 것이 아닙니다");
    const e = commKey(st, seed), a = coefficients(st, st.r1, seed);
    const rec = {
        commitments: S.polyCommit(a).map(hexP),
        pok: sign("dkg-pok", pokCtx(st, st.r1, index), seed, a[0]),
        shares: st.E.map((ej, j) => (j === index ? null : seal(G.exp(ej, e), shareInfo(st, st.r1, index, j), S.polyEval(a, BigInt(j + 1))))),
        sig: { c: "", z: "" },
    };
    rec.sig = sign("dkg-deal", dealCtx(st, st.r1, index, sha256hex(dealBody({ ...rec, sig: rec.pok }, st, index))), seed, e);
    return rec;
}
/** 통신 키가 다 모인 기록에서 내가 올렸어야 할 분배 (지금 기록에 무엇이 올라와 있든 같다). */
const ownDeal = (id, kg, index, secret) => dkgRound2(id, { ...kg, deals: kg.deals.map(() => null), confirms: kg.confirms.map(() => null), complaints: undefined }, index, secret);
/** 다른 위원이 내게 준 몫을 풀어 커밋과 견준다. 틀린 몫은 null. */
function received(st, kg, index, e) {
    return st.E.map((ed, d) => {
        if (d === index)
            return { k: G.id, share: null };
        const k = G.exp(ed, e), share = open(k, shareInfo(st, st.r1, d, index), kg.deals[d].shares[index]);
        return { k, share: share !== null && S.verifyDealt(st.C[d], BigInt(index + 1), share) ? share : null };
    });
}
function mine(id, kg, index, secret) {
    const st = load(id, kg), seed = unhex(secret, 32);
    slot(st, index);
    need(st.r2, "분배가 아직 다 모이지 않았습니다");
    need(sameKey(kg.keys[index], dkgRound1(id, kg, index, secret), index), "기록의 통신 키가 내 것이 아닙니다");
    need(sameDeal(st, kg.deals[index], ownDeal(id, kg, index, secret), index), "기록의 분배가 내가 만든 것과 다릅니다");
    const e = commKey(st, seed);
    return { st, seed, e, got: received(st, kg, index, e) };
}
/**
 * [개표 위원의 기기] ③ 모든 분배가 모인 뒤: 내가 받은 몫이 모두 커밋과 맞으면 확인을, 아니면 틀린 위원마다 불만을 만든다.
 * 불만은 그 위원과 나 사이의 공유 비밀을 공개해 누구나 그 몫을 풀어 볼 수 있게 한다. 불만이 올라오면 의식은 무효다.
 */
export function dkgRound3(id, kg, index, secret) {
    const { st, seed, e, got } = mine(id, kg, index, secret);
    const bad = got.map((g, d) => ({ ...g, d })).filter((g) => g.d !== index && g.share === null);
    if (!bad.length)
        return { confirm: { sig: sign("dkg-confirm", confirmCtx(st, st.r2, index), seed, e) } };
    return {
        complaints: bad.map(({ d, k }) => {
            const ctx = complaintCtx(st, st.r2, index, d);
            return { by: index, against: d, k: hexP(k), proof: proofJson(S.proveEq("dkg-complaint", te.encode(ctx), G.g, st.E[d], st.E[index], k, e, nonce("dkg-complaint", ctx, seed))) };
        }),
    };
}
/**
 * [개표 위원의 기기] 끝난 의식에서 내 복호화 몫 x_j = f_j(j+1) + Σ (받은 몫) 을 다시 계산한다 (16진 스칼라).
 * 기록 전체를 확인하고, 내 기록이 내가 만든 그대로인지, 결과가 공개된 검증 키 h_j 와 맞는지도 본다. 저장하지 않고 쓸 때마다 다시 계산하면 된다.
 */
export function dkgSecretShare(id, kg, index, secret) {
    const key = thresholdKey(id, kg);
    const { st, seed, got } = mine(id, kg, index, secret);
    need(sameConfirm(kg.confirms[index], { sig: sign("dkg-confirm", confirmCtx(st, st.r2, index), seed, commKey(st, seed)) }), "기록의 확인이 내가 만든 것과 다릅니다");
    let x = S.polyEval(coefficients(st, st.r1, seed), BigInt(index + 1));
    got.forEach((g, d) => {
        if (d === index)
            return;
        need(g.share !== null, `위원 ${d} 에게서 받은 몫이 틀렸습니다`);
        x = (x + g.share) % G.q;
    });
    need(G.eq(G.exp(G.g, x), key.hs[index]), "내 몫이 공개된 검증 키와 맞지 않습니다");
    return hexS(x);
}
/** [개표 위원의 기기] 지금 내가 올릴 기록이 있으면 만들어 준다. 앱을 열 때마다 불러도 된다 (같은 기록에서는 같은 결과). */
export function dkgStep(id, kg, index, secret) {
    const st = dkgStatus(id, kg);
    // 내 자리에 내 비밀로 만든 것이 아닌 기록이 있으면 기다려도 소용이 없다: 번호가 틀렸거나, 비밀이 다르거나, 누가 자리를 차지했다.
    const key = kg.keys[index], deal = kg.deals[index];
    need(!filled(key) || sameKey(key, dkgRound1(id, kg, index, secret), index), `위원 ${index} 자리의 통신 키는 이 비밀로 만든 것이 아닙니다: 다른 사람이 이 자리를 채웠거나, 위원 번호 또는 비밀이 다릅니다`);
    need(!filled(deal) || sameDeal(shape(id, kg), deal, ownDeal(id, kg, index, secret), index), `위원 ${index} 자리의 분배는 이 비밀로 만든 것이 아닙니다: 다른 사람이 이 자리를 채웠거나, 위원 번호 또는 비밀이 다릅니다`);
    if (st.stage === "aborted")
        return { action: "aborted", verdicts: st.verdicts };
    if (!kg.keys[index])
        return { action: "key", record: dkgRound1(id, kg, index, secret) };
    if (st.stage !== "keys" && !kg.deals[index])
        return { action: "deal", record: dkgRound2(id, kg, index, secret) };
    if (st.stage === "confirms" && !kg.confirms[index]) {
        const r = dkgRound3(id, kg, index, secret);
        return "confirm" in r ? { action: "confirm", record: r.confirm } : { action: "complaints", records: r.complaints };
    }
    if (st.stage === "complete") {
        dkgSecretShare(id, kg, index, secret);
        return { action: "done" };
    }
    return { action: "wait", stage: st.stage, waiting: st.waiting };
}
/**
 * [투표함] 위원이 올린 기록 하나를 확인하고, 받아들인 새 기록을 돌려준다 (입력은 바꾸지 않는다). 틀리면 예외.
 * 자리는 한 번만 쓸 수 있다: 같은 기록을 다시 올리는 것은 괜찮지만 다른 기록으로 바꿀 수는 없다. 단계를 건너뛴 기록도 거부한다.
 */
export function dkgAccept(id, kg, m) {
    const s = shape(id, kg);
    const next = { ...kg, keys: [...kg.keys], deals: [...kg.deals], confirms: [...kg.confirms], ...(kg.complaints ? { complaints: [...kg.complaints] } : {}) };
    if (m.kind === "complaint") {
        if ((kg.complaints ?? []).some((c) => sameComplaint(c, m.record)))
            return next;
        next.complaints = [...(kg.complaints ?? []), m.record];
    }
    else {
        slot(s, m.trustee);
        const part = (m.kind === "key" ? next.keys : m.kind === "deal" ? next.deals : m.kind === "confirm" ? next.confirms : null);
        need(part, "기록의 종류");
        need(m.record !== null && m.record !== undefined, "빈 기록");
        const old = part[m.trustee], i = m.trustee;
        if (filled(old)) {
            const again = m.kind === "key" ? sameKey(old, m.record, i) : m.kind === "deal" ? sameDeal(s, old, m.record, i) : sameConfirm(old, m.record);
            need(again, "이미 다른 기록이 올라온 자리입니다"); // 같은 기록을 다시 올린 것이면 먼저 받은 것을 그대로 둔다
        }
        else
            part[m.trustee] = m.record;
    }
    load(id, next);
    return next;
}
