// 투표권 토큰: RSA 은닉 서명 (RFC 9474, RSABSSA-SHA384-PSS).
// 발급 서비스는 가려진 값에만 서명하므로, 나중에 투표함에 나타난 토큰이 누구 것인지 알 수 없다.
// 완성된 서명은 표준 RSASSA-PSS(SHA-384, 솔트 48바이트) 서명이라 어떤 표준 구현으로도 검증된다.
import { sha384 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils.js";

export type IssuerPublic = { n: bigint; e: bigint };
export type IssuerSecret = IssuerPublic & { d: bigint };

const HLEN = 48, SLEN = 48;
const rand = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const toBig = (b: Uint8Array) => (b.length ? BigInt("0x" + bytesToHex(b)) : 0n);
export const toBytes = (x: bigint, len: number) => {
  const h = x.toString(16).padStart(len * 2, "0");
  if (h.length !== len * 2) throw new Error("integer too large");
  return hexToBytes(h);
};
const bitLen = (x: bigint) => x.toString(2).length;

/** 발급 공개키가 지켜야 하는 조건 (PROTOCOL.md 4절): e = 65537, n 은 2048~8192비트의 홀수. */
export const ISSUER_E = 65537n, ISSUER_MIN_BITS = 2048, ISSUER_MAX_BITS = 8192;
/**
 * 발급 공개키를 확인한다. 틀리면 예외.
 * e = 1 이면 "서명"이 PSS 인코딩 그 자체라 비밀키 없이 누구나 투표권을 만들 수 있고, 짧거나 짝수인 n 은 인수분해된다.
 * n 이 정말 두 소수의 곱인지는 공개키만으로 알 수 없다: 그것은 발급 서비스를 믿는 부분이다.
 */
export function checkIssuerPublic(pk: IssuerPublic): void {
  if (!pk || typeof pk.n !== "bigint" || typeof pk.e !== "bigint") throw new Error("발급 공개키의 형식");
  if (pk.e !== ISSUER_E) throw new Error("발급 공개키: e 는 65537 이어야 합니다");
  if (pk.n <= 0n || (pk.n & 1n) === 0n || bitLen(pk.n) < ISSUER_MIN_BITS || bitLen(pk.n) > ISSUER_MAX_BITS)
    throw new Error(`발급 공개키: n 은 ${ISSUER_MIN_BITS}~${ISSUER_MAX_BITS}비트의 홀수여야 합니다`);
}
const byteLen = (x: bigint) => Math.ceil(bitLen(x) / 8);
const concat = concatBytes;

function modpow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  for (b %= m; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
}
/** 역원. 없으면(서로소가 아니면) null */
function modinv(a: bigint, m: bigint): bigint | null {
  let [r0, r1, s0, s1] = [((a % m) + m) % m, m, 1n, 0n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return r0 === 1n ? ((s0 % m) + m) % m : null;
}
function randBelow(n: bigint): bigint {
  const len = byteLen(n);
  for (;;) { const x = toBig(rand(len + 8)) % n; if (x > 0n) return x; }
}

function mgf1(seed: Uint8Array, len: number): Uint8Array {
  const out: Uint8Array[] = [];
  for (let i = 0; out.length * HLEN < len; i++) out.push(sha384(concat(seed, new Uint8Array([i >>> 24, i >>> 16, i >>> 8, i]))));
  return concat(...out).slice(0, len);
}
/** EMSA-PSS-ENCODE (RFC 8017 9.1.1) */
function pssEncode(msg: Uint8Array, emBits: number, salt: Uint8Array): Uint8Array {
  const emLen = Math.ceil(emBits / 8);
  if (emLen < HLEN + SLEN + 2) throw new Error("key too small");
  const H = sha384(concat(new Uint8Array(8), sha384(msg), salt));
  const db = concat(new Uint8Array(emLen - SLEN - HLEN - 2), new Uint8Array([1]), salt);
  const mask = mgf1(H, emLen - HLEN - 1);
  const masked = db.map((v, i) => v ^ mask[i]);
  masked[0] &= 0xff >>> (8 * emLen - emBits);
  return concat(masked, H, new Uint8Array([0xbc]));
}
/** EMSA-PSS-VERIFY (RFC 8017 9.1.2) */
function pssVerify(msg: Uint8Array, em: Uint8Array, emBits: number): boolean {
  const emLen = Math.ceil(emBits / 8);
  if (em.length !== emLen || emLen < HLEN + SLEN + 2 || em[emLen - 1] !== 0xbc) return false;
  const masked = em.slice(0, emLen - HLEN - 1), H = em.slice(emLen - HLEN - 1, emLen - 1);
  const topMask = 0xff >>> (8 * emLen - emBits);
  if (masked[0] & ~topMask) return false;
  const mask = mgf1(H, emLen - HLEN - 1);
  const db = masked.map((v, i) => v ^ mask[i]);
  db[0] &= topMask;
  const ps = emLen - HLEN - SLEN - 2;
  for (let i = 0; i < ps; i++) if (db[i] !== 0) return false;
  if (db[ps] !== 1) return false;
  const H2 = sha384(concat(new Uint8Array(8), sha384(msg), db.slice(ps + 1)));
  return bytesToHex(H) === bytesToHex(H2);
}

/** 선거 전용 발급 키를 만든다 (WebCrypto). 비밀키 d 는 발급 서비스의 시크릿 저장소에만 둔다. */
export async function generateIssuerKey(bits = 2048): Promise<IssuerSecret> {
  const kp = await globalThis.crypto.subtle.generateKey(
    { name: "RSA-PSS", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-384" }, true, ["sign", "verify"]);
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", kp.privateKey);
  const b = (s?: string) => toBig(Uint8Array.from(atob(s!.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)));
  return { n: b(jwk.n), e: b(jwk.e), d: b(jwk.d) };
}

/** [유권자] 메시지를 가린다. inv 는 브라우저 밖으로 내보내지 않는다. */
export function blind(pk: IssuerPublic, msg: Uint8Array): { blinded: Uint8Array; inv: bigint } {
  checkIssuerPublic(pk); // 조건에 맞지 않는 키로는 투표권을 청하지 않는다
  const m = toBig(pssEncode(msg, bitLen(pk.n) - 1, rand(SLEN)));
  if (modinv(m, pk.n) === null) throw new Error("invalid input");
  for (;;) {
    const r = randBelow(pk.n), inv = modinv(r, pk.n);
    if (inv === null) continue;
    return { blinded: toBytes((m * modpow(r, pk.e, pk.n)) % pk.n, byteLen(pk.n)), inv };
  }
}

/** [발급 서비스] 가려진 값에 서명한다. 무엇에 서명하는지 알 수 없다. */
export function blindSign(sk: IssuerSecret, blinded: Uint8Array): Uint8Array {
  checkIssuerPublic(sk);
  const len = byteLen(sk.n);
  if (blinded.length !== len) throw new Error("unexpected input size");
  const m = toBig(blinded);
  if (m >= sk.n) throw new Error("invalid message length");
  // 밑 가리기: 서명 시간으로 d 가 새지 않게 무작위 k 로 한 번 더 가린다
  let k = randBelow(sk.n), kinv = modinv(k, sk.n);
  while (kinv === null) { k = randBelow(sk.n); kinv = modinv(k, sk.n); }
  const s = (modpow((m * modpow(k, sk.e, sk.n)) % sk.n, sk.d, sk.n) * kinv) % sk.n;
  if (modpow(s, sk.e, sk.n) !== m) throw new Error("signing failure");
  return toBytes(s, len);
}

/** [유권자] 가림을 벗겨 일반 서명을 얻는다. 서명이 유효하지 않으면 예외. */
export function finalize(pk: IssuerPublic, msg: Uint8Array, blindSig: Uint8Array, inv: bigint): Uint8Array {
  const len = byteLen(pk.n);
  if (blindSig.length !== len) throw new Error("unexpected input size");
  const sig = toBytes((toBig(blindSig) * inv) % pk.n, len);
  if (!verifySig(pk, msg, sig)) throw new Error("invalid signature");
  return sig;
}

/** [누구나] RSASSA-PSS 검증 */
export function verifySig(pk: IssuerPublic, msg: Uint8Array, sig: Uint8Array): boolean {
  try { checkIssuerPublic(pk); } catch { return false; } // 조건에 맞지 않는 키의 서명은 어떤 것도 받지 않는다
  const len = byteLen(pk.n);
  if (!(sig instanceof Uint8Array) || sig.length !== len) return false;
  const s = toBig(sig);
  if (s >= pk.n) return false;
  const emBits = bitLen(pk.n) - 1, emLen = Math.ceil(emBits / 8);
  let em: Uint8Array;
  try { em = toBytes(modpow(s, pk.e, pk.n), emLen); } catch { return false; }
  return pssVerify(msg, em, emBits);
}
