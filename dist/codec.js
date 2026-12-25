// 게시판 기록과 키 생성 의식이 함께 쓰는 인코딩. 원소·스칼라는 16진 소문자 64자다 (PROTOCOL.md 1절).
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { ristretto as G } from "./group.js";
import { scheme } from "./scheme.js";
export const S = scheme(G);
export const te = new TextEncoder();
const HEX = /^[0-9a-f]*$/;
export const hex = bytesToHex;
export const unhex = (s, len) => {
    if (typeof s !== "string" || !HEX.test(s) || s.length % 2 || (len !== undefined && s.length !== len * 2))
        throw new Error("hex");
    return hexToBytes(s);
};
export const hexS = (x) => x.toString(16).padStart(64, "0");
export const parseS = (s) => { const x = BigInt("0x" + hex(unhex(s, 32))); if (x >= G.q)
    throw new Error("scalar"); return x; };
export const hexP = (p) => hex(G.enc(p));
export const parseP = (s) => G.dec(unhex(s, 32));
export const proofJson = (p) => ({ c: hexS(p.c), z: hexS(p.z) });
export const parseProof = (p) => ({ c: parseS(p.c), z: parseS(p.z) });
