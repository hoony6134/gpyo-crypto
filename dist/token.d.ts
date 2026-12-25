export type IssuerPublic = {
    n: bigint;
    e: bigint;
};
export type IssuerSecret = IssuerPublic & {
    d: bigint;
};
export declare const toBig: (b: Uint8Array) => bigint;
export declare const toBytes: (x: bigint, len: number) => Uint8Array<ArrayBuffer>;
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
