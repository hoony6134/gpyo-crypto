export type IssuerPublic = {
    n: bigint;
    e: bigint;
};
export type IssuerSecret = IssuerPublic & {
    d: bigint;
};
export declare const toBig: (b: Uint8Array) => bigint;
export declare const toBytes: (x: bigint, len: number) => Uint8Array<ArrayBuffer>;
/** 발급 공개키가 지켜야 하는 조건 (PROTOCOL.md 4절): e = 65537, n 은 2048~8192비트의 홀수. */
export declare const ISSUER_E = 65537n, ISSUER_MIN_BITS = 2048, ISSUER_MAX_BITS = 8192;
/**
 * 발급 공개키를 확인한다. 틀리면 예외.
 * e = 1 이면 "서명"이 PSS 인코딩 그 자체라 비밀키 없이 누구나 투표권을 만들 수 있고, 짧거나 짝수인 n 은 인수분해된다.
 * n 이 정말 두 소수의 곱인지는 공개키만으로 알 수 없다: 그것은 발급 서비스를 믿는 부분이다.
 */
export declare function checkIssuerPublic(pk: IssuerPublic): void;
/** 선거 전용 발급 키를 만든다 (WebCrypto). 비밀키 d 는 발급 서비스의 시크릿 저장소에만 둔다. */
export declare function generateIssuerKey(bits?: number): Promise<IssuerSecret>;
/** [유권자] 메시지를 가린다. inv 는 브라우저 밖으로 내보내지 않는다. */
export declare function blind(pk: IssuerPublic, msg: Uint8Array): {
    blinded: Uint8Array;
    inv: bigint;
};
/** [발급 서비스] 가려진 값에 서명한다. 무엇에 서명하는지 알 수 없다. */
export declare function blindSign(sk: IssuerSecret, blinded: Uint8Array): Uint8Array;
/** [유권자] 가림을 벗겨 일반 서명을 얻는다. 서명이 유효하지 않으면 예외. */
export declare function finalize(pk: IssuerPublic, msg: Uint8Array, blindSig: Uint8Array, inv: bigint): Uint8Array;
/** [누구나] RSASSA-PSS 검증 */
export declare function verifySig(pk: IssuerPublic, msg: Uint8Array, sig: Uint8Array): boolean;
