import type { Group } from "./group.ts";
export type Ct<E> = {
    a: E;
    b: E;
};
export type EqProof = {
    c: bigint;
    z: bigint;
};
export type OrProof = {
    c: bigint[];
    z: bigint[];
};
export type Ballot<E> = {
    cts: Ct<E>[];
    range: OrProof[];
    sum: EqProof;
};
export type Share<E> = {
    d: E;
    proof: EqProof;
};
export declare function scheme<E>(G: Group<E>, rnd?: () => bigint): {
    G: Group<E>;
    H: (domain: string, ctx: Uint8Array, elems: E[]) => bigint;
    recommit: (b1: E, b2: E, y1: E, y2: E, c: bigint, z: bigint) => [E, E];
    proveEq: (domain: string, ctx: Uint8Array, b1: E, b2: E, y1: E, y2: E, x: bigint, w?: bigint) => EqProof;
    verifyEq: (domain: string, ctx: Uint8Array, b1: E, b2: E, y1: E, y2: E, p: EqProof) => boolean;
    keygen: (ctx: Uint8Array) => {
        x: bigint;
        h: E;
        pok: EqProof;
    };
    proveKnow: (domain: string, ctx: Uint8Array, x: bigint, w?: bigint) => EqProof;
    verifyKnow: (domain: string, ctx: Uint8Array, y: E, pok: EqProof) => boolean;
    verifyKey: (ctx: Uint8Array, h: E, pok: EqProof) => boolean;
    combineKeys: (hs: E[]) => E;
    polyEval: (coefs: bigint[], x: bigint) => bigint;
    polyCommit: (coefs: bigint[]) => E[];
    commitEval: (commits: E[], x: bigint) => E;
    verifyDealt: (commits: E[], x: bigint, s: bigint) => boolean;
    lagrangeAtZero: (xs: bigint[]) => bigint[];
    thresholdWeights: (xs: bigint[], t: number) => bigint[];
    encrypt: (h: E, m: bigint, r: bigint) => Ct<E>;
    addCt: (x: Ct<E>, y: Ct<E>) => Ct<E>;
    proveRange: (ctx: Uint8Array, h: E, ct: Ct<E>, m: number, r: bigint, max: number) => OrProof;
    verifyRange: (ctx: Uint8Array, h: E, ct: Ct<E>, p: OrProof, max: number) => boolean;
    ballotCtx: (base: Uint8Array, cts: Ct<E>[], i: number) => Uint8Array;
    castBallot: (base: Uint8Array, h: E, n: number, choice: number) => Ballot<E>;
    castBallotOpen: (base: Uint8Array, h: E, n: number, choice: number) => {
        ballot: Ballot<E>;
        rs: bigint[];
    };
    checkOpening: (h: E, cts: Ct<E>[], choice: number, rs: bigint[]) => boolean;
    verifyBallot: (base: Uint8Array, h: E, n: number, b: Ballot<E>) => boolean;
    aggregate: (ballots: Ballot<E>[], n: number) => Ct<E>[];
    partialDecrypt: (ctx: Uint8Array, x: bigint, ct: Ct<E>) => Share<E>;
    verifyShare: (ctx: Uint8Array, hi: E, ct: Ct<E>, s: Share<E>) => boolean;
    combine: (ct: Ct<E>, shares: E[], maxVotes: number | ((gm: E) => number), weights?: bigint[]) => number;
    dlogTable: (maxVotes: number) => (gm: E) => number;
};
