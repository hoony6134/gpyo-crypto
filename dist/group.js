// 소수 위수 q 인 군. 프로토콜 코드는 이 인터페이스만 쓴다.
// 같은 코드를 (1) 위수 11 의 장난감 군에서 전수 검사하고 (2) ristretto255 에서 실제로 쓴다.
import { ristretto255 } from "@noble/curves/ed25519.js";
/** Z_p^* 의 위수 q 부분군 (p = 2q + 1). 시험 전용. */
export function toyGroup(q = 11n, p = 23n, g = 4n) {
    const mod = (x, m) => ((x % m) + m) % m;
    const pow = (b, e) => {
        let r = 1n;
        for (b = mod(b, p), e = mod(e, q); e > 0n; e >>= 1n, b = (b * b) % p)
            if (e & 1n)
                r = (r * b) % p;
        return r;
    };
    return {
        name: `toy(q=${q})`, q, g, id: 1n,
        mul: (a, b) => (a * b) % p,
        exp: pow,
        inv: (a) => pow(a, q - 1n),
        eq: (a, b) => a === b,
        enc: (a) => new Uint8Array([Number(a)]),
        dec: (b) => { const a = BigInt(b[0]); if (b.length !== 1 || !toyValid(a, p, q))
            throw new Error("invalid element"); return a; },
        valid: (a) => typeof a === "bigint" && toyValid(a, p, q),
    };
}
function toyValid(a, p, q) {
    if (a <= 0n || a >= p)
        return false;
    let r = 1n; // a^q mod p === 1 ⇔ 부분군의 원소
    for (let i = 0n; i < q; i++)
        r = (r * a) % p;
    return r === 1n;
}
const P = ristretto255.Point;
const Q = P.Fn.ORDER;
export const ristretto = {
    name: "ristretto255", q: Q, g: P.BASE, id: P.ZERO,
    mul: (a, b) => a.add(b),
    exp: (a, k) => { k = ((k % Q) + Q) % Q; return k === 0n || a.is0() ? P.ZERO : a.multiply(k); },
    inv: (a) => a.negate(),
    eq: (a, b) => a.equals(b),
    enc: (a) => a.toBytes(),
    dec: (b) => P.fromBytes(b), // 비표준 인코딩이면 예외
    valid: (a) => a instanceof P,
};
