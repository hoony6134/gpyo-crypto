import { bytesToHex } from "@noble/hashes/utils.js";
import { type RistrettoPoint as Pt } from "./group.ts";
import { scheme, type EqProof } from "./scheme.ts";
export declare const S: ReturnType<typeof scheme<Pt>>;
export declare const te: TextEncoder;
export declare const hex: typeof bytesToHex;
export declare const unhex: (s: string, len?: number) => Uint8Array;
export declare const hexS: (x: bigint) => string;
export declare const parseS: (s: string) => bigint;
export declare const hexP: (p: Pt) => string;
export declare const parseP: (s: string) => Pt;
export type ProofJson = {
    c: string;
    z: string;
};
export declare const proofJson: (p: EqProof) => ProofJson;
export declare const parseProof: (p: ProofJson) => EqProof;
