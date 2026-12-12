/**
 * Mã hóa / giải mã dữ liệu cần ký của did:cheqd.
 *
 * serializedPayload mà Registrar trả về là base64 của thông điệp protobuf
 *   MsgCreateDidDocPayload | MsgUpdateDidDocPayload | MsgDeactivateDidDocPayload (cheqd.did.v2).
 * Ví không tin bản JSON "payload" do Registrar khai mà GIẢI MÃ chính các byte sẽ ký,
 * rồi mã hóa lại bản JSON theo đúng quy tắc của @cheqd/sdk 5.5.1
 * (DIDModule.validateSpecCompliantPayload + createMsgCreateDidDocPayloadToSign) để so từng byte.
 */
import {
  MsgCreateDidDocPayload,
  MsgUpdateDidDocPayload,
  MsgDeactivateDidDocPayload,
  VerificationMethod,
  Service,
} from '@cheqd/ts-proto/cheqd/did/v2/index.js';

export type Operation = 'create' | 'update' | 'deactivate';

// ------------------------------------------------------------------ base58 / multibase

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
  return out;
}

export function base58Decode(s: string): Uint8Array | null {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) return null; n = n * 58n + BigInt(i); }
  let hex = n === 0n ? '' : n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const lead = s.match(/^1*/)![0].length;
  return new Uint8Array(Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, 'hex')]));
}

/** publicKeyMultibase của Ed25519VerificationKey2020: "z" + base58btc(0xed 0x01 + 32 byte) */
export function ed25519Multibase(raw: Uint8Array): string {
  return 'z' + base58Encode(Uint8Array.from([0xed, 0x01, ...raw]));
}

/**
 * 32 byte khóa công khai Ed25519 của một Verification Method (dạng JSON của DID Document), hoặc null.
 * Cùng hai dạng khóa mà module did:cheqd của ứng dụng chấp nhận (signers.ts).
 */
export function ed25519Raw(vm: any): Uint8Array | null {
  if (vm?.type === 'JsonWebKey2020' && vm.publicKeyJwk?.kty === 'OKP' && vm.publicKeyJwk?.crv === 'Ed25519'
      && typeof vm.publicKeyJwk.x === 'string') {
    const raw = Buffer.from(vm.publicKeyJwk.x, 'base64url');
    return raw.length === 32 ? new Uint8Array(raw) : null;
  }
  if (vm?.type === 'Ed25519VerificationKey2020' && typeof vm.publicKeyMultibase === 'string'
      && vm.publicKeyMultibase.startsWith('z')) {
    const b = base58Decode(vm.publicKeyMultibase.slice(1));
    if (b && b.length === 34 && b[0] === 0xed && b[1] === 0x01) return b.subarray(2);
  }
  return null;
}

export const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');

// ------------------------------------------------------------------ JSON -> protobuf (như @cheqd/sdk)

function protoVerificationMethod(vm: any): VerificationMethod {
  switch (vm?.type) {
    case 'Ed25519VerificationKey2020':
      if (!vm?.publicKeyMultibase) throw new Error(`${vm?.id}: thiếu publicKeyMultibase`);
      return VerificationMethod.fromPartial({ id: vm.id, controller: vm.controller,
        verificationMethodType: 'Ed25519VerificationKey2020', verificationMaterial: vm.publicKeyMultibase });
    case 'JsonWebKey2020':
      if (!vm?.publicKeyJwk) throw new Error(`${vm?.id}: thiếu publicKeyJwk`);
      return VerificationMethod.fromPartial({ id: vm.id, controller: vm.controller,
        verificationMethodType: 'JsonWebKey2020', verificationMaterial: JSON.stringify(vm.publicKeyJwk) });
    case 'Ed25519VerificationKey2018':
      if (!vm?.publicKeyBase58) throw new Error(`${vm?.id}: thiếu publicKeyBase58`);
      return VerificationMethod.fromPartial({ id: vm.id, controller: vm.controller,
        verificationMethodType: 'Ed25519VerificationKey2018', verificationMaterial: vm.publicKeyBase58 });
    default:
      throw new Error(`${vm?.id}: kiểu Verification Method không hỗ trợ: ${vm?.type}`);
  }
}

function protoService(s: any): Service {
  return Service.fromPartial({
    id: s?.id,
    serviceType: s?.type,
    serviceEndpoint: s ? (Array.isArray(s.serviceEndpoint) ? s.serviceEndpoint : [s.serviceEndpoint]) : [],
    ...(s?.recipientKeys && { recipientKeys: s.recipientKeys }),
    ...(s?.routingKeys && { routingKeys: s.routingKeys }),
    ...(s?.accept && { accept: s.accept }),
    ...(s?.priority !== undefined && { priority: s.priority }),
  });
}

/** Byte cần ký cho create/update từ một DID Document JSON và versionId */
export function encodeDocPayload(operation: 'create' | 'update', doc: any, versionId: string): Uint8Array {
  if (!doc?.id) throw new Error('DID Document thiếu id');
  if (!Array.isArray(doc?.verificationMethod)) throw new Error('DID Document thiếu verificationMethod');
  const partial = {
    context: doc['@context'],
    id: doc.id,
    controller: doc.controller,
    verificationMethod: doc.verificationMethod.map(protoVerificationMethod),
    authentication: doc.authentication,
    assertionMethod: doc.assertionMethod,
    capabilityInvocation: doc.capabilityInvocation,
    capabilityDelegation: doc.capabilityDelegation,
    keyAgreement: doc.keyAgreement,
    service: doc.service?.map(protoService),
    alsoKnownAs: doc.alsoKnownAs,
    versionId,
  };
  return operation === 'create'
    ? MsgCreateDidDocPayload.encode(MsgCreateDidDocPayload.fromPartial(partial)).finish()
    : MsgUpdateDidDocPayload.encode(MsgUpdateDidDocPayload.fromPartial(partial)).finish();
}

export function encodeDeactivatePayload(did: string, versionId: string): Uint8Array {
  return MsgDeactivateDidDocPayload.encode(MsgDeactivateDidDocPayload.fromPartial({ id: did, versionId })).finish();
}

// ------------------------------------------------------------------ protobuf -> nội dung sẽ ký

export interface DecodedPayload {
  operation: Operation;
  did: string;
  versionId: string;
  /** DID Document dựng lại từ chính các byte sẽ ký (null với deactivate) */
  didDocument: any | null;
}

/**
 * Giải mã serializedPayload. Ném lỗi nếu byte không phải đúng một thông điệp của thao tác này:
 * giải mã xong mã hóa lại phải ra y nguyên byte ban đầu (không có trường lạ hay dữ liệu thừa bị giấu).
 */
export function decodePayload(operation: Operation, bytes: Uint8Array): DecodedPayload {
  if (operation === 'deactivate') {
    const m = MsgDeactivateDidDocPayload.decode(bytes);
    const again = MsgDeactivateDidDocPayload.encode(m).finish();
    if (!Buffer.from(again).equals(Buffer.from(bytes))) throw new Error('serializedPayload có dữ liệu ngoài MsgDeactivateDidDocPayload');
    return { operation, did: m.id, versionId: m.versionId, didDocument: null };
  }
  const T = operation === 'create' ? MsgCreateDidDocPayload : MsgUpdateDidDocPayload;
  const m = T.decode(bytes);
  const again = T.encode(m).finish();
  if (!Buffer.from(again).equals(Buffer.from(bytes))) throw new Error(`serializedPayload có dữ liệu ngoài ${operation === 'create' ? 'MsgCreateDidDocPayload' : 'MsgUpdateDidDocPayload'}`);

  const nonEmpty = (a: string[]) => (a.length ? a : undefined);
  const doc: any = {
    '@context': m.context,
    id: m.id,
    controller: m.controller,
    verificationMethod: m.verificationMethod.map((vm) => {
      const out: any = { id: vm.id, type: vm.verificationMethodType, controller: vm.controller };
      if (vm.verificationMethodType === 'JsonWebKey2020') {
        try { out.publicKeyJwk = JSON.parse(vm.verificationMaterial); } catch { out.publicKeyJwk = vm.verificationMaterial; }
      } else if (vm.verificationMethodType === 'Ed25519VerificationKey2018') out.publicKeyBase58 = vm.verificationMaterial;
      else out.publicKeyMultibase = vm.verificationMaterial;
      return out;
    }),
    authentication: m.authentication,
    assertionMethod: nonEmpty(m.assertionMethod),
    capabilityInvocation: nonEmpty(m.capabilityInvocation),
    capabilityDelegation: nonEmpty(m.capabilityDelegation),
    keyAgreement: nonEmpty(m.keyAgreement),
    service: m.service.length ? m.service.map((s) => ({ id: s.id, type: s.serviceType, serviceEndpoint: s.serviceEndpoint })) : undefined,
    alsoKnownAs: nonEmpty(m.alsoKnownAs),
  };
  for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
  return { operation, did: m.id, versionId: m.versionId, didDocument: doc };
}
