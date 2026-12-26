import { type RistrettoPoint as Pt } from "./group.ts";
import { type Ballot, type Ct } from "./scheme.ts";
import { type IssuerPublic } from "./token.ts";
import { type ProofJson } from "./codec.ts";
import { type KeygenJson } from "./dkg.ts";
export type { ProofJson };
export type TrusteeJson = {
    h: string;
    pok: ProofJson;
};
/** 순위 선택의 개표 규칙. 선거 설정이며 암호 검증과는 무관하다 (PROTOCOL.md 8절). */
export type RankedRule = {
    denominator?: "continuing" | "valid" | "counted";
    tieBreak?: "lookback" | "stop";
    order?: number[];
};
/** type 이 없으면 단일 선택(choice). ranked 는 순위 조합 하나를 고르는 문항이다 (PROTOCOL.md 3.1절). */
export type ContestJson = {
    title?: string;
    options: string[];
    type?: "choice" | "ranked";
    depth?: number;
    allowBlank?: boolean;
} & Pick<RankedRule, "denominator" | "tieBreak">;
export type ElectionJson = {
    id: string;
    title?: string;
    contests: ContestJson[];
    issuerKey: {
        n: string;
        e: string;
    };
    trustees?: TrusteeJson[];
    keygen?: KeygenJson;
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
/** decryptions 는 [문항][칸][위원]. 문턱 방식에서는 trustees 에 복호화에 참여한 위원 번호를 오름차순으로 적고, 조각도 그 순서로 놓는다. */
export type TallyJson = {
    trustees?: number[];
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
export declare const ballotBase: (id: string, contest: number, token: string, tag?: string) => Uint8Array<ArrayBuffer>;
export declare const rankedBase: (id: string, contest: number, token: string, options: number, depth: number, blank: boolean, tag?: string) => Uint8Array<ArrayBuffer>;
export declare const decCtx: (id: string, contest: number, option: number, trustee: number, tag?: string) => Uint8Array<ArrayBuffer>;
export declare const tokenMessage: (id: string, token: string) => Uint8Array<ArrayBuffer>;
export declare const genesis: (id: string, tag?: string) => string;
export declare const receiptOf: (ballot: string) => string;
export declare const chainNext: (prev: string, token: string, revision: number, receipt: string) => string;
/**
 * 선거 설정의 발급 공개키. 표기(앞자리 0 없는 16진 소문자)와 값(e = 65537, n 은 2048~8192비트의 홀수)을 확인하고, 틀리면 예외 (PROTOCOL.md 4절).
 * 투표권을 청하는 브라우저, 받는 투표함, 검증하는 누구나 이 함수를 거친다.
 */
export declare function issuerKey(e: ElectionJson): IssuerPublic;
export declare const newToken: () => string;
/**
 * 표준형 C(x): 공백 없는 JSON, 객체의 항목은 이름순. 같은 값이면 어느 구현에서나 같은 문자열이 나온다.
 * 정수가 아닌 수, 짝 없는 대리 문자가 든 문자열, ASCII 영숫자·밑줄이 아닌 항목 이름은 거부한다. 값이 undefined 인 항목은 적지 않는다.
 */
export declare function canonicalJson(v: unknown): string;
/**
 * 선거 지문 F = SHA-256("gpyo/election|" + C(선거 설정)). 설정의 모든 것(id, 제목, 문항과 선택지의 이름·순서, 개표 규칙, 재투표 여부, 발급 키, 위원 키)을 덮는다.
 * v1 에서는 증명·체인에 들어가지 않는다: 공고된 값과 **견줄 때만** 뜻이 있다 (서버가 준 설정에서 계산한 값끼리 견주면 아무것도 견주지 않는 것과 같다).
 */
export declare const electionFingerprint: (e: ElectionJson) => string;
/**
 * 선거 설정의 모양을 확인한다 (PROTOCOL.md 5절). 틀리면 예외.
 * 템플릿 문자열과 참·거짓 판정은 아무 값이나 받아 준다: id 가 ["x"] 여도 "x" 로 읽히고, allowRevote 가 [] 여도 참이다.
 * 독립 검증기는 그런 기록을 거부하므로, 여기서 자료형까지 보아 두 구현의 판정이 갈리지 않게 한다.
 * 표준형으로 적을 수 없는 설정(정수가 아닌 수, 올바른 유니코드가 아닌 문자열, 영숫자·밑줄이 아닌 항목 이름)도 거부한다.
 */
export declare function checkElectionShape(e: ElectionJson): void;
/** 발급 키 지문 = SHA-256("gpyo/issuer|<n>|<e>"). 키가 4절의 조건에 맞지 않으면 예외. */
export declare function issuerKeyFingerprint(e: ElectionJson): string;
/** [개표 위원의 기기] 키 쌍을 만든다. x 는 기기 밖으로 내보내지 않는다. */
export declare function trusteeKeygen(electionId: string, index: number): {
    x: string;
    pub: TrusteeJson;
};
/** 키 방식. 전원 방식이면 t = n. keygen 이 있으면 문턱 방식이고, 그때 trustees 가 함께 있으면 거부한다. */
export declare function keyMode(e: ElectionJson): {
    mode: "all" | "threshold";
    t: number;
    n: number;
};
/** 키 꼬리표: 전원 방식은 "", 문턱 방식은 "|threshold|<t>|<n>|<R2>" (R2 = 키 생성 의식의 기록 해시). 서명·증명은 electionKey 가 확인한다. */
export declare function keyTag(e: ElectionJson): string;
/** 이 선거의 체인 시작값. 투표함은 genesis(id) 대신 이것을 써야 한다 (문턱 방식에서는 값이 다르다). */
export declare const genesisOf: (e: ElectionJson) => string;
/** 개표에 필요한 위원 수: 전원 방식은 n, 문턱 방식은 t */
export declare const decryptionsRequired: (e: ElectionJson) => number;
/**
 * 키 기록의 증명을 모두 확인하고 선거 공개키 h 와 위원별 검증 키 hs 를 계산한다.
 * 전원 방식: hs = 위원 공개키, h = ∏ hs. 문턱 방식: 키 생성 의식을 처음부터 검증하고 커밋에서 h 와 hs 를 유도한다.
 */
export declare function electionKey(e: ElectionJson): {
    h: Pt;
    hs: Pt[];
};
/** 선거 공개키 (16진). 유권자에게 보여 줄 키 지문으로 쓸 수 있다. */
export declare const electionPublicKey: (e: ElectionJson) => string;
/** 위원별 검증 키 (16진). 문턱 방식에서는 누구나 공개된 커밋에서 계산한다. */
export declare const trusteeVerificationKeys: (e: ElectionJson) => string[];
/** 순위 선택 문항 하나의 칸 수 상한. 넘으면 선거를 만들 수 없다 (후보가 많으면 섞음 방식이 필요하다). */
export declare const MAX_RANKED_CELLS = 256;
/**
 * 순위 조합의 표준 순서. 칸 번호 = 이 배열에서의 위치.
 * (기권 허용이면 빈 조합 [] 이 맨 앞) → 길이 1 → 길이 2 → … → 길이 depth, 같은 길이 안에서는 선택지 번호의 사전순.
 * 예) k=3, depth=2: [0] [1] [2] [0,1] [0,2] [1,0] [1,2] [2,0] [2,1]
 */
export declare function rankedTuples(options: number, depth: number, blank?: boolean): number[][];
export type ContestShape = {
    ranked: boolean;
    options: number;
    depth: number;
    blank: boolean;
    cells: number;
    tuples: number[][] | null;
};
/** 문항 설정을 해석한다. 모르는 유형이나 잘못된 값은 거부한다. */
export declare function contestShape(c: ContestJson): ContestShape;
/** 증명의 문맥 바탕. 순위 선택은 영역 이름이 다르고 조합을 정하는 값(선택지 수·순위 수·기권 허용)이 함께 묶인다. */
export declare function contestBase(e: ElectionJson, contest: number, token: string): Uint8Array;
/** 유권자의 선택을 칸 번호로 바꾼다. 단일 선택은 선택지 번호, 순위 선택은 [1순위, 2순위, …] (뒤 순위는 생략 가능). */
export declare function choiceCell(c: ContestJson, choice: number | number[]): number;
/** 문항별 표를 표준 형태의 문자열로 적는다. */
export declare function encodeBallots(bs: Ballot<Pt>[]): string;
/** 엄격한 해석: 표준 형태와 한 글자라도 다르면 거부한다 (같은 표가 다른 검증 코드를 갖지 못하게). */
export declare function parseBallot(e: ElectionJson, ballot: string): Ballot<Pt>[];
/** [유권자의 브라우저] 문항별 선택으로 표를 만든다. opening 은 제출 전 감사에만 쓰고, 제출하는 표에서는 버린다. */
export type Choice = number | number[];
export declare function castVote(e: ElectionJson, token: string, choices: Choice[]): {
    ballot: string;
    receipt: string;
    opening: string[][];
};
/** [투표함·누구나] 표의 모든 증명을 확인한다. 틀리면 예외. */
export declare function checkBallot(e: ElectionJson, h: Pt, token: string, ballot: string): Ballot<Pt>[];
/** [유권자·독립 도구] 제출 전 감사: 이 표가 정말 choices 를 담고 있는가. 감사한 표는 제출하지 않고 새로 만든다. */
export declare function auditBallot(e: ElectionJson, ballot: string, choices: Choice[], opening: string[][]): boolean;
/**
 * 제출 전 감사의 기록 (PROTOCOL.md 7절). "표 열어 보기"를 고른 유권자에게 이 기록을 내려 주고, 유권자는 독립 도구(gpyo-verify 의 --audit)로 확인한다.
 * 토큰은 넣지 않는다 (v1 의 투표권은 가진 사람이면 누구나 쓸 수 있다). 열어 본 표는 제출하지 않는다.
 */
export type AuditRecordJson = {
    format: "gpyo-audit/v1";
    election: ElectionJson;
    ballot: string;
    choices: Choice[];
    opening: string[][];
};
export declare const auditRecord: (e: ElectionJson, ballot: string, choices: Choice[], opening: string[][]) => AuditRecordJson;
/**
 * 감사 기록을 확인한다 (auditBallot 과 같은 계산). 독립 도구와 같은 판정을 내는지 시험하기 위한 것이다.
 * 표를 만든 코드가 스스로 "확인됨"이라고 하는 것은 감사가 아니다: 화면에는 이 결과가 아니라 "독립 도구로 확인하세요"를 보여 줘야 한다.
 */
export declare function checkAuditRecord(r: AuditRecordJson): boolean;
/** [투표함] 투표권 서명 확인 */
export declare function checkToken(e: ElectionJson, token: string, signature: string): boolean;
/** 집계에 들어가는 표를 고른다: 토큰마다 마지막 revision 하나. 체인·서명·증명을 모두 확인한다. */
export declare function countedBallots(doc: BoardJson): Ballot<Pt>[][];
export declare function aggregateBoard(doc: BoardJson): Ct<Pt>[][];
/** 게시판의 머리: 기록 수와 마지막 체인 해시 (기록이 없으면 체인의 시작값). 검증은 하지 않는다. */
export type BoardHead = {
    entries: number;
    head: string;
};
/** 머리 확인을 건너뛰겠다는 명시적인 표시. 위원 프로그램에서는 쓰지 않는다 (PROTOCOL.md 10.2절). */
export type UnsafeNoHeadCheck = {
    unsafeSkipHeadCheck: true;
};
export declare function boardHead(doc: BoardJson): BoardHead;
/**
 * 검증 코드(또는 투표권 토큰)가 게시판에서 어떤 상태인지: 집계됨(counted) / 같은 투표권의 뒤 기록으로 대체됨(superseded) / 없음(missing).
 * index 는 그 기록의 번호, by 는 대체한 기록의 번호. 검증은 하지 않는다 (먼저 verifyBoard 나 countedBallots 로 기록을 확인한 뒤에 쓴다).
 * 내가 다시 투표하지 않았는데 superseded 라면 누군가 내 투표권으로 표를 덮어쓴 것이다.
 */
export type ReceiptStatus = {
    status: "counted";
    index: number;
    revision: number;
} | {
    status: "superseded";
    index: number;
    revision: number;
    by: number;
} | {
    status: "missing";
};
export declare function receiptStatus(entries: Pick<EntryJson, "token" | "revision" | "receipt">[], receiptOrToken: string): ReceiptStatus;
/**
 * [개표 위원의 기기] 합친 암호문에 대한 자기 몫의 부분 복호화. 결과는 [문항][칸]. 게시판 전체를 먼저 검증한다.
 * secret: 전원 방식에서는 trusteeKeygen 의 x, 문턱 방식에서는 키 생성 의식에 쓴 32바이트 비밀 (복호화 몫은 기록에서 다시 계산한다).
 * expected: 공고된 게시판의 머리(기록 수와 마지막 체인 해시). 받은 게시판이 그것과 다르면 복호화하지 않는다.
 * 두 키 방식 모두에서 반드시 넘겨야 한다 (PROTOCOL.md 10.2절): 투표함이 일부만 담은 게시판(예: 표 한 장)을 주고
 * 그 "합계"의 복호화를 받아 가지 못하게 한다. 값은 서버가 준 게시판이 아니라 다른 경로(마감 공고 등)로 받은 것이어야 한다.
 * 확인 없이 복호화해야 하는 곳(시험, 모의 실험, 게시판을 스스로 만든 쪽)은 { unsafeSkipHeadCheck: true } 를 명시해야 한다.
 */
export declare function trusteeDecrypt(doc: BoardJson, index: number, secret: string, expected: BoardHead | UnsafeNoHeadCheck): ShareJson[][];
export declare const partialDecrypt: typeof trusteeDecrypt;
/**
 * 위원별 결과 [위원][문항][칸] 를 게시판 형식 [문항][칸][위원] 으로 묶고 합계를 낸다.
 * 문턱 방식에서는 trustees 에 perTrustee 와 같은 순서로 위원 번호를 적는다 (오름차순, t 명 이상).
 */
export declare function assembleTally(doc: BoardJson, perTrustee: ShareJson[][][], trustees?: number[]): TallyJson;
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
export declare const checkPartial: typeof checkTrusteeShares;
/** 문턱 방식의 개표에 참여한 위원 목록을 확인한다: 범위 안의 번호가 오름차순으로(겹치지 않게) t 개 이상. */
export declare function checkTallyTrustees(e: ElectionJson, trustees: unknown): number[];
/**
 * 합친 암호문과 부분 복호화로 득표를 낸다. decryptions 는 [문항][칸][위원].
 * 전원 방식: 위원 전원의 조각이 위원 번호 순서로 있어야 한다 (trustees 는 비운다).
 * 문턱 방식: trustees 에 적힌 위원(t 명 이상)의 조각이 그 순서로 있어야 하고, 모두 확인한 뒤 Lagrange 계수로 합친다.
 */
export declare function tallyFromAggregate(e: ElectionJson, agg: Ct<Pt>[][], decryptions: ShareJson[][][], counted: number, trustees?: number[]): number[][];
/** [누구나] 게시판 전체 검증. 성공하면 [문항][칸] 득표를 돌려주고 (순위 선택 문항은 조합별 표 수, rankedTuples 순서), 하나라도 틀리면 예외. */
export declare function verifyBoard(doc: BoardJson, skipCountCheck?: boolean): number[][];
export type RankedRound = {
    tallies: (number | null)[];
    exhausted: number;
    denominator: number;
    eliminated: number | null;
    tie?: "lookback" | "order";
};
export type RankedOutcome = {
    status: "elected" | "no-majority" | "tie";
    winner: number | null;
    tied: number[];
    blank: number;
    valid: number;
    rounds: RankedRound[];
};
/**
 * 조합별 표 수만으로 탈락·이양을 계산한다 (PROTOCOL.md 8절). 표를 한 장씩 열지 않고도 결과가 정확히 같다:
 * 표의 내용은 조합이 전부이고, 같은 조합의 표는 모든 단계에서 똑같이 움직이기 때문이다.
 * 입력만으로 결과가 정해지는 순수 함수다.
 */
export declare function rankedRounds(options: number, tuples: number[][], counts: number[], rule?: RankedRule): RankedOutcome;
/** 순위 선택 문항의 조합별 표 수(verifyBoard 결과의 한 줄)로 개표 결과를 낸다. 규칙은 문항 설정을 따르고 rule 로 덮어쓸 수 있다. */
export declare function rankedOutcome(c: ContestJson, counts: number[], rule?: RankedRule): RankedOutcome;
