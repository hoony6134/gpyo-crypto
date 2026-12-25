import { type RistrettoPoint as Pt } from "./group.ts";
import { type ProofJson } from "./codec.ts";
/** ① 통신 키. e = g^(통신 비밀키), sig 는 그 키로 한 자기 서명(= 비밀키를 안다는 증명). */
export type KeyRecord = {
    e: string;
    sig: ProofJson;
};
/** ② 분배. commitments[k] = g^(k차 계수), pok 는 상수항을 안다는 증명, shares[j] 는 위원 j 에게 줄 몫의 암호문(자기 자리는 null). */
export type DealRecord = {
    commitments: string[];
    pok: ProofJson;
    shares: (string | null)[];
    sig: ProofJson;
};
/** ③ 확인. 기록 전체(R2)에 대한 서명: "내가 받은 몫이 모두 커밋과 맞는다". */
export type ConfirmRecord = {
    sig: ProofJson;
};
/** ③′ 불만. 위원 by 가 위원 against 에게서 받은 몫이 틀렸다고 주장하며, 둘 사이의 공유 비밀 k 를 증명과 함께 공개한다. */
export type ComplaintRecord = {
    by: number;
    against: number;
    k: string;
    proof: ProofJson;
};
/** 키 생성 의식의 기록. 진행 중에는 아직 오지 않은 자리가 null 이다. 선거 설정(election.keygen)에는 끝난 기록만 들어간다. */
export type KeygenJson = {
    mode: "threshold";
    t: number;
    n: number;
    ceremony: string;
    keys: (KeyRecord | null)[];
    deals: (DealRecord | null)[];
    confirms: (ConfirmRecord | null)[];
    complaints?: ComplaintRecord[];
};
export type DkgStage = "keys" | "deals" | "confirms" | "complete" | "aborted";
/** 불만의 판정: 분배한 위원이 틀린 몫을 보냈거나(atFault = against), 불만이 거짓이다(atFault = by). */
export type ComplaintVerdict = {
    by: number;
    against: number;
    atFault: number;
};
export type DkgStatus = {
    stage: DkgStage;
    waiting: number[];
    verdicts: ComplaintVerdict[];
};
export declare const MAX_TRUSTEES = 32;
/**
 * 끝난 의식의 기록 해시 R2 (형식만 본다). 통신 키와 분배 기록 전부, 그리고 선거 id·t·n·의식 이름이 들어 있다.
 * 표·복호화 증명·체인의 문맥에 이 값이 들어가므로, 다른 선거·다른 방식·다른 (t, n) 의 기록과 섞일 수 없다.
 */
export declare function transcriptHash(id: string, kg: KeygenJson): string;
/** [투표함·누구나] 의식이 어디까지 왔는가. 기록이 틀리면 예외. 불만이 하나라도 있으면 aborted 이고, 누구 잘못인지 함께 알려 준다. */
export declare function dkgStatus(id: string, kg: KeygenJson): DkgStatus;
/** 끝난 의식에서 선거 공개키 h = ∏ C_{i,0} 와 위원별 검증 키 h_j = ∏_i ∏_k C_{i,k}^((j+1)^k) 를 계산한다. 끝나지 않았거나 중단된 의식이면 예외. */
export declare function thresholdKey(id: string, kg: KeygenJson): {
    h: Pt;
    hs: Pt[];
    t: number;
    n: number;
    r2: string;
};
/** [개표 위원의 기기] 선거마다 하나씩 간직할 32바이트 비밀. 이것만 있으면 나머지는 공개 기록에서 다시 계산된다. */
export declare const dkgNewSecret: () => string;
/** 빈 의식 기록 */
export declare const dkgNew: (t: number, n: number, ceremony: string) => KeygenJson;
/** [개표 위원의 기기] ① 통신 키를 만든다. */
export declare function dkgRound1(id: string, kg: KeygenJson, index: number, secret: string): KeyRecord;
/** [개표 위원의 기기] ② 모든 위원의 통신 키가 모인 뒤: 다항식의 커밋과 다른 위원에게 줄 몫(암호화)을 만든다. */
export declare function dkgRound2(id: string, kg: KeygenJson, index: number, secret: string): DealRecord;
/**
 * [개표 위원의 기기] ③ 모든 분배가 모인 뒤: 내가 받은 몫이 모두 커밋과 맞으면 확인을, 아니면 틀린 위원마다 불만을 만든다.
 * 불만은 그 위원과 나 사이의 공유 비밀을 공개해 누구나 그 몫을 풀어 볼 수 있게 한다. 불만이 올라오면 의식은 무효다.
 */
export declare function dkgRound3(id: string, kg: KeygenJson, index: number, secret: string): {
    confirm: ConfirmRecord;
} | {
    complaints: ComplaintRecord[];
};
/**
 * [개표 위원의 기기] 끝난 의식에서 내 복호화 몫 x_j = f_j(j+1) + Σ (받은 몫) 을 다시 계산한다 (16진 스칼라).
 * 기록 전체를 확인하고, 내 기록이 내가 만든 그대로인지, 결과가 공개된 검증 키 h_j 와 맞는지도 본다. 저장하지 않고 쓸 때마다 다시 계산하면 된다.
 */
export declare function dkgSecretShare(id: string, kg: KeygenJson, index: number, secret: string): string;
export type DkgStep = {
    action: "key";
    record: KeyRecord;
} | {
    action: "deal";
    record: DealRecord;
} | {
    action: "confirm";
    record: ConfirmRecord;
} | {
    action: "complaints";
    records: ComplaintRecord[];
} | {
    action: "wait";
    stage: DkgStage;
    waiting: number[];
} | {
    action: "done";
} | {
    action: "aborted";
    verdicts: ComplaintVerdict[];
};
/** [개표 위원의 기기] 지금 내가 올릴 기록이 있으면 만들어 준다. 앱을 열 때마다 불러도 된다 (같은 기록에서는 같은 결과). */
export declare function dkgStep(id: string, kg: KeygenJson, index: number, secret: string): DkgStep;
export type DkgMessage = {
    kind: "key";
    trustee: number;
    record: KeyRecord;
} | {
    kind: "deal";
    trustee: number;
    record: DealRecord;
} | {
    kind: "confirm";
    trustee: number;
    record: ConfirmRecord;
} | {
    kind: "complaint";
    record: ComplaintRecord;
};
/**
 * [투표함] 위원이 올린 기록 하나를 확인하고, 받아들인 새 기록을 돌려준다 (입력은 바꾸지 않는다). 틀리면 예외.
 * 자리는 한 번만 쓸 수 있다: 같은 기록을 다시 올리는 것은 괜찮지만 다른 기록으로 바꿀 수는 없다. 단계를 건너뛴 기록도 거부한다.
 */
export declare function dkgAccept(id: string, kg: KeygenJson, m: DkgMessage): KeygenJson;
