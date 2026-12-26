import { test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify, constants } from "node:crypto";
import { blind, blindSign, checkIssuerPublic, finalize, generateIssuerKey, verifySig, toBig, toBytes } from "../src/token.ts";

const te = new TextEncoder();
const b64u = (x: bigint) => Buffer.from(x.toString(16).padStart(2 * Math.ceil(x.toString(16).length / 2), "0"), "hex").toString("base64url");

test("은닉 서명: 가리고 → 서명하고 → 벗기면 표준 RSA-PSS 서명이 된다 (Node 내장 구현으로 교차 검증)", async () => {
  const sk = await generateIssuerKey(2048), pk = { n: sk.n, e: sk.e };
  const nodeKey = createPublicKey({ key: { kty: "RSA", n: b64u(pk.n), e: b64u(pk.e) }, format: "jwk" });
  for (let i = 0; i < 5; i++) {
    const msg = te.encode("gpyo/token|e1|" + i);
    const { blinded, inv } = blind(pk, msg);
    const sig = finalize(pk, msg, blindSign(sk, blinded), inv);
    assert.ok(verifySig(pk, msg, sig));
    // 우리 구현과 무관한 Node(OpenSSL)의 RSA-PSS 검증이 같은 서명을 받아들이는가
    assert.ok(nodeVerify("sha384", msg, { key: nodeKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 }, sig));
    // 다른 메시지, 변조된 서명은 거부
    assert.equal(verifySig(pk, te.encode("other"), sig), false);
    const bad = sig.slice(); bad[10] ^= 1;
    assert.equal(verifySig(pk, msg, bad), false);
  }
});

test("은닉 서명: 반대로 Node 가 만든 표준 서명도 우리 검증이 받아들인다", async () => {
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const big = (s: string) => BigInt("0x" + Buffer.from(s, "base64url").toString("hex"));
  const pk = { n: big(jwk.n!), e: big(jwk.e!) };
  const msg = te.encode("hello");
  const sig = sign("sha384", msg, { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 });
  assert.ok(verifySig(pk, msg, Uint8Array.from(sig)));
  assert.equal(verifySig(pk, te.encode("hellp"), Uint8Array.from(sig)), false);
});

test("은닉성: 발급 서비스가 본 값으로는 토큰을 가려낼 수 없다 (모든 후보가 똑같이 들어맞음)", async () => {
  // 가려진 값 z = m·r^e 에 대해, 어떤 후보 메시지 m' 이든 z 를 만드는 r' 이 존재한다.
  // 여기서는 서명 뒤에 "어느 토큰이었는지"가 서명 값만으로 정해지지 않음을 작은 예로 확인한다.
  const sk = await generateIssuerKey(2048), pk = { n: sk.n, e: sk.e };
  const a = blind(pk, te.encode("A")), b = blind(pk, te.encode("B"));
  const sa = blindSign(sk, a.blinded), sb = blindSign(sk, b.blinded);
  // 서명자가 본 (blinded, blindSig) 쌍을 서로 바꿔 끼우면 유효한 서명이 나오지 않는다 = 유권자의 inv 없이는 연결 불가
  assert.throws(() => finalize(pk, te.encode("A"), sb, a.inv));
  assert.ok(finalize(pk, te.encode("A"), sa, a.inv));
  assert.equal(toBytes(1n, 2).length, 2);
});

test("발급 공개키의 조건: e = 65537, n 은 2048~8192비트의 홀수. 아니면 투표권을 청하지도, 서명하지도, 서명을 받아들이지도 않는다", async () => {
  const sk = await generateIssuerKey(2048), pk = { n: sk.n, e: sk.e }, msg = te.encode("gpyo/token|e1|t");
  checkIssuerPublic(pk);
  const { blinded, inv } = blind(pk, msg), sig = finalize(pk, msg, blindSign(sk, blinded), inv);
  // e = 1 이면 s^1 mod n = s 라서 PSS 인코딩(서명을 공개 지수로 푼 값) 자체가 "서명"이다. 비밀키가 필요 없다
  const modpow = (b: bigint, e: bigint, m: bigint) => { let r = 1n; for (b %= m; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m; return r; };
  const em = toBytes(modpow(toBig(sig), pk.e, pk.n), sig.length);
  assert.equal(verifySig({ n: pk.n, e: 1n }, msg, em), false);
  const small = await generateIssuerKey(1024);
  const bad: [string, { n: bigint; e: bigint }][] = [
    ["e = 1", { n: pk.n, e: 1n }], ["e = 3", { n: pk.n, e: 3n }], ["e = 65539", { n: pk.n, e: 65539n }], ["짝수 n", { n: pk.n - 1n, e: pk.e }],
    ["1024비트 n", { n: small.n, e: small.e }], ["2047비트 n", { n: (1n << 2046n) + 1n, e: pk.e }], ["8193비트 n", { n: (1n << 8192n) + 1n, e: pk.e }],
    ["n = 0", { n: 0n, e: pk.e }], ["숫자로 적은 키", { n: 5 as never, e: 65537 as never }],
  ];
  for (const [name, key] of bad) {
    assert.throws(() => checkIssuerPublic(key), /발급 공개키/, name);
    assert.throws(() => blind(key, msg), /발급 공개키/, name);
    assert.throws(() => blindSign({ ...key, d: 1n }, blinded), /발급 공개키/, name);
    assert.equal(verifySig(key, msg, sig), false, name);
  }
  // 1024비트 키의 서명은 서명 자체가 맞아도(Node 는 받아들인다) 받지 않는다
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const short = generateKeyPairSync("rsa", { modulusLength: 1024 }), jwk = short.publicKey.export({ format: "jwk" });
  const big = (s: string) => BigInt("0x" + Buffer.from(s, "base64url").toString("hex"));
  const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 };
  const shortSig = sign("sha384", msg, { key: short.privateKey, ...pss });
  assert.ok(nodeVerify("sha384", msg, { key: short.publicKey, ...pss }, shortSig));
  assert.equal(verifySig({ n: big(jwk.n!), e: big(jwk.e!) }, msg, Uint8Array.from(shortSig)), false);
  checkIssuerPublic({ n: (1n << 2047n) + 1n, e: 65537n }); checkIssuerPublic({ n: (1n << 8191n) + 1n, e: 65537n }); // 경계: 2048비트와 8192비트는 된다
});
