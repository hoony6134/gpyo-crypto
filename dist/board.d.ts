import { type RistrettoPoint as Pt } from "./group.ts";
import { type Ballot, type Ct } from "./scheme.ts";
import { type IssuerPublic } from "./token.ts";
export type ProofJson = {
    c: string;
    z: string;
};
export type TrusteeJson = {
    h: string;
    pok: ProofJson;
};
export type ElectionJson = {
    id: string;
    title?: string;
    contests: {
        title?: string;
        options: string[];
    }[];
    issuerKey: {
        n: string;
        e: string;
    };
    trustees: TrusteeJson[];
    allowRevote: boolean;
};
export type EntryJson = {
    token: string;
    signature: string;
    revision: number;
    ballot: string;
    receipt: string;
    chainHash: string;
};
export type ShareJson = {
    d: string;
    proof: ProofJson;
};
export type TallyJson = {
    decryptions: ShareJson[][][];
    counts: number[][];
};
export type BoardJson = {
    format: "gpyo-board/v1";
    election: ElectionJson;
    entries: EntryJson[];
    tally: TallyJson | null;
};
export declare const trusteeCtx: (id: string, i: number) => Uint8Array<ArrayBuffer>;
export declare const ballotBase: (id: string, contest: number, token: string) => Uint8Array<ArrayBuffer>;
export declare const decCtx: (id: string, contest: number, option: number, trustee: number) => Uint8Array<ArrayBuffer>;
export declare const tokenMessage: (id: string, token: string) => Uint8Array<ArrayBuffer>;
export declare const genesis: (id: string) => string;
export declare const receiptOf: (ballot: string) => string;
export declare const chainNext: (prev: string, token: string, revision: number, receipt: string) => string;
export declare const issuerKey: (e: ElectionJson) => IssuerPublic;
export declare const newToken: () => string;
/** [개표 위원의 기기] 키 쌍을 만든다. x 는 기기 밖으로 내보내지 않는다. */
export declare function trusteeKeygen(electionId: string, index: number): {
    x: string;
    pub: TrusteeJson;
};
/** 위원 공개키의 증명을 모두 확인하고 선거 공개키를 계산한다. */
export declare function electionKey(e: ElectionJson): {
    h: Pt;
    hs: Pt[];
};
/** 엄격한 해석: 표준 형태와 한 글자라도 다르면 거부한다 (같은 표가 다른 검증 코드를 갖지 못하게). */
export declare function parseBallot(e: ElectionJson, ballot: string): Ballot<Pt>[];
/** [유권자의 브라우저] 문항별 선택으로 표를 만든다. opening 은 제출 전 감사에만 쓰고, 제출하는 표에서는 버린다. */
export declare function castVote(e: ElectionJson, token: string, choices: number[]): {
    ballot: string;
    receipt: string;
    opening: string[][];
};
/** [투표함·누구나] 표의 모든 증명을 확인한다. 틀리면 예외. */
export declare function checkBallot(e: ElectionJson, h: Pt, token: string, ballot: string): Ballot<Pt>[];
/** [유권자·독립 도구] 제출 전 감사: 이 표가 정말 choices 를 담고 있는가. 감사한 표는 제출하지 않고 새로 만든다. */
export declare function auditBallot(e: ElectionJson, ballot: string, choices: number[], opening: string[][]): boolean;
/** [투표함] 투표권 서명 확인 */
export declare function checkToken(e: ElectionJson, token: string, signature: string): boolean;
/** 집계에 들어가는 표를 고른다: 토큰마다 마지막 revision 하나. 체인·서명·증명을 모두 확인한다. */
export declare function countedBallots(doc: BoardJson): Ballot<Pt>[][];
export declare function aggregateBoard(doc: BoardJson): Ct<Pt>[][];
/** [개표 위원의 기기] 합친 암호문에 대한 자기 몫의 부분 복호화. 결과는 [문항][선택지]. */
export declare function trusteeDecrypt(doc: BoardJson, index: number, x: string): ShareJson[][];
/** 위원별 결과 [위원][문항][선택지] 를 게시판 형식 [문항][선택지][위원] 으로 묶고 합계를 낸다. */
export declare function assembleTally(doc: BoardJson, perTrustee: ShareJson[][][]): TallyJson;
/**
 * [투표함] 이미 받을 때 검증해 둔 표들로 합친 암호문을 만든다. 증명·서명·체인은 다시 확인하지 않는다.
 * 게시판 전체를 매번 다시 검증하지 않고 부분 복호화를 확인하려는 투표함 전용이다. 남이 준 기록에는 aggregateBoard 를 쓴다.
 */
export declare function aggregateTrusted(e: ElectionJson, entries: Pick<EntryJson, "token" | "revision" | "ballot">[]): {
    agg: Ct<Pt>[][];
    counted: number;
};
/** 위원 한 명의 부분 복호화 [문항][선택지] 를 합친 암호문에 대해 확인한다. 틀리면 예외. */
export declare function checkTrusteeShares(e: ElectionJson, agg: Ct<Pt>[][], trustee: number, shares: ShareJson[][]): Pt[][];
/** 합친 암호문과 위원 전원의 부분 복호화로 득표를 낸다. decryptions 는 [문항][선택지][위원]. */
export declare function tallyFromAggregate(e: ElectionJson, agg: Ct<Pt>[][], decryptions: ShareJson[][][], counted: number): number[][];
/** [누구나] 게시판 전체 검증. 성공하면 [문항][선택지] 득표를 돌려주고, 하나라도 틀리면 예외. */
export declare function verifyBoard(doc: BoardJson, skipCountCheck?: boolean): number[][];
