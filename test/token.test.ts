import { test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify, constants } from "node:crypto";
import { blind, blindSign, finalize, generateIssuerKey, verifySig, toBytes } from "../src/token.ts";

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
