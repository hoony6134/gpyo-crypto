import { ristretto255 } from "@noble/curves/ed25519.js";
export interface Group<E> {
    readonly name: string;
    readonly q: bigint;
    readonly g: E;
    readonly id: E;
    mul(a: E, b: E): E;
    exp(a: E, k: bigint): E;
    inv(a: E): E;
    eq(a: E, b: E): boolean;
    enc(a: E): Uint8Array;
    dec(b: Uint8Array): E;
    valid(a: unknown): boolean;
}
/** Z_p^* 의 위수 q 부분군 (p = 2q + 1). 시험 전용. */
export declare function toyGroup(q?: bigint, p?: bigint, g?: bigint): Group<bigint>;
export type RistrettoPoint = InstanceType<typeof ristretto255.Point>;
type RP = InstanceType<typeof ristretto255.Point>;
export declare const ristretto: Group<RP>;
export {};
