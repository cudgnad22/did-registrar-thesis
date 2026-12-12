/**
 * Kiểm tra yêu cầu ký TRƯỚC KHI KÝ ("không ký mù").
 *
 * Registrar có thể sai sót hoặc bị chiếm quyền. Ví chỉ ký khi:
 *  1. serializedPayload giải mã được đúng một thông điệp protobuf của thao tác (không có dữ liệu giấu thêm);
 *  2. bản JSON Registrar khai trong payload (và bản DID Document người dùng đã soạn, nếu có)
 *     mã hóa lại ra ĐÚNG từng byte serializedPayload;
 *  3. DID trong byte trùng DID của thao tác; mọi signingRequest dùng alg EdDSA và cùng một dữ liệu;
 *  4. danh sách kid được yêu cầu ký đúng như ví tự tính theo quy tắc của did:cheqd;
 *  5. ví giữ khóa bí mật của mọi kid đó; DID Document mới không chứa khóa lạ (khóa không có trong ví),
 *     trừ khi người dùng cho phép rõ ràng.
 * Phần nội dung hiển thị cho người dùng xác nhận được dựng từ chính các byte sẽ ký.
 */
import type { IKey } from '@veramo/core';
import {
  decodePayload, encodeDocPayload, encodeDeactivatePayload, ed25519Raw, ed25519Multibase, hex,
  type DecodedPayload, type Operation,
} from './codec.js';

export interface SignTask {
  requestId: string;          // signingRequest0, signingRequest1, ...
  kid: string;
  key: IKey;                  // khóa trong ví dùng để ký
}

export interface Review {
  ok: boolean;
  errors: string[];
  warnings: string[];
  decoded: DecodedPayload | null;
  bytes: Uint8Array | null;
  tasks: SignTask[];
  summary: string[];
  /** Năm điều kiện trước khi ký và kết quả từng điều kiện (dòng đã định dạng để in) */
  checks: string[];
}

export interface ReviewInput {
  operation: Operation;
  didState: any;                 // didState của phản hồi Registrar (state = action, action = signPayload)
  walletKeys: IKey[];
  currentDoc: any | null;        // DID Document hiện hành trên mạng (update/deactivate)
  intendedDoc?: any | null;      // DID Document người dùng đã soạn và gửi (khi ví tự khởi tạo thao tác)
  intendedDid?: string;          // DID người dùng muốn thao tác (khi ví tự khởi tạo thao tác)
  allowForeignKeys?: boolean;
  color?: boolean;               // tô màu phần thay đổi khi in ra terminal (xanh: thêm, đỏ: gỡ)
}

const authIds = (doc: any): string[] => (doc?.authentication ?? []).map((a: any) => (typeof a === 'string' ? a : a.id));
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x)) && b.every((x) => a.includes(x));
const short = (s: string) => (s.length > 24 ? `${s.slice(0, 12)}…${s.slice(-8)}` : s);

/** Quy tắc khóa phải ký của did:cheqd (giống signers.ts của module did:cheqd trong ứng dụng) */
export function requiredSigners(operation: Operation, newDoc: any, currentDoc: any): string[] {
  if (operation === 'create') return [...new Set(authIds(newDoc))];
  if (operation === 'deactivate') return [...new Set(authIds(currentDoc))];
  const material = (vm: any) => { const r = ed25519Raw(vm); return r ? hex(r) : JSON.stringify(vm.publicKeyJwk ?? vm.publicKeyMultibase ?? null); };
  const rotated = (newDoc?.verificationMethod ?? []).some((vm: any) =>
    (currentDoc?.verificationMethod ?? []).some((pvm: any) => pvm.id === vm.id && material(pvm) !== material(vm)));
  if (rotated) throw new Error('DID Document đổi vật liệu khóa nhưng giữ nguyên id Verification Method (ứng dụng không hỗ trợ)');
  const current = new Set(authIds(currentDoc));
  const next = new Set(authIds(newDoc));
  const removed = [...current].filter((id) => !next.has(id));
  const added = [...next].filter((id) => !current.has(id));
  if (added.length && removed.length) return [...added, ...removed];
  return [...new Set([...next, ...removed])];
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => Buffer.from(a).equals(Buffer.from(b));

function encodeClaim(operation: Operation, did: string, doc: any, versionId: string): Uint8Array {
  return operation === 'deactivate' ? encodeDeactivatePayload(did, versionId) : encodeDocPayload(operation, doc, versionId);
}

function describeVm(vm: any, walletKeys: IKey[]): string {
  const raw = ed25519Raw(vm);
  const mine = raw ? walletKeys.find((k) => k.publicKeyHex.toLowerCase() === hex(raw)) : undefined;
  const pub = raw ? short(ed25519Multibase(raw)) : 'khóa không đọc được';
  return `${vm.id}  ${vm.type}  ${pub}  ${mine ? `[trong ví: ${mine.meta?.alias ?? short(mine.kid)}]` : '[KHÔNG có trong ví]'}`;
}

const REL_ALL = ['authentication', 'assertionMethod', 'capabilityInvocation', 'capabilityDelegation', 'keyAgreement'];
const fragOf = (id: string) => (id.includes('#') ? '#' + id.split('#').pop() : id);
const absOf = (id: string, did: string) => (id.startsWith('#') ? did + id : id);

/**
 * So sánh bản mới (giải mã từ byte sẽ ký) với bản hiện hành trên mạng: khóa, quan hệ xác minh, service, alsoKnownAs.
 * Dấu "+" là thêm, "-" là gỡ (để vẫn đọc được khi không có màu); có màu thì thêm in xanh, gỡ in đỏ.
 */
export function updateDiff(currentDoc: any, newDoc: any, walletKeys: IKey[], color: boolean): string[] {
  const G = color ? '\x1b[32m' : '', R = color ? '\x1b[31m' : '', B = color ? '\x1b[1m' : '', X = color ? '\x1b[0m' : '';
  const add = (s: string) => `${G}+ ${s}${X}`, del = (s: string) => `${R}- ${s}${X}`, same = (s: string) => `  ${s}`;
  const did = newDoc.id; const out: string[] = [];
  out.push(`${B}Thay đổi so với DID Document hiện hành${X} (${G}+ thêm${X}, ${R}- gỡ${X}):`);

  // khóa
  const curVm = new Map<string, any>((currentDoc.verificationMethod ?? []).map((v: any) => [absOf(v.id, currentDoc.id), v]));
  const newVm = new Map<string, any>((newDoc.verificationMethod ?? []).map((v: any) => [absOf(v.id, did), v]));
  const addedKeys = [...newVm.keys()].filter((id) => !curVm.has(id)); const removedKeys = [...curVm.keys()].filter((id) => !newVm.has(id));
  out.push('Khóa:');
  for (const [id, vm] of newVm) out.push('  ' + (curVm.has(id) ? same(describeVm(vm, walletKeys)) : add(describeVm(vm, walletKeys))));
  for (const id of removedKeys) out.push('  ' + del(describeVm(curVm.get(id), walletKeys)));

  // quan hệ xác minh: từng khóa trong mỗi quan hệ
  const refs = (doc: any, rel: string) => new Set<string>((doc[rel] ?? []).map((x: any) => absOf(typeof x === 'string' ? x : x.id, doc.id)));
  let relChanges = 0;
  out.push('Quan hệ xác minh:');
  for (const rel of REL_ALL) {
    const before = refs(currentDoc, rel), after = refs(newDoc, rel);
    if (!before.size && !after.size) continue;
    const items = [...after].map((id) => (before.has(id) ? fragOf(id) : `${G}+${fragOf(id)}${X}`))
      .concat([...before].filter((id) => !after.has(id)).map((id) => `${R}-${fragOf(id)}${X}`));
    relChanges += [...after].filter((id) => !before.has(id)).length + [...before].filter((id) => !after.has(id)).length;
    out.push(`  ${rel}: ${items.join(', ') || '(trống)'}`);
  }

  // service
  const svcKey = (s: any) => JSON.stringify([s.type, [].concat(s.serviceEndpoint)]);
  const curSvc = new Map<string, any>((currentDoc.service ?? []).map((s: any) => [absOf(s.id, currentDoc.id), s]));
  const newSvc = new Map<string, any>((newDoc.service ?? []).map((s: any) => [absOf(s.id, did), s]));
  const fmtSvc = (id: string, s: any) => `${fragOf(id)}  ${s.type}  ${[].concat(s.serviceEndpoint).join(', ')}`;
  let svcChanges = 0;
  out.push('Service:' + (!curSvc.size && !newSvc.size ? ' (không có)' : ''));
  for (const [id, s] of newSvc) {
    const old = curSvc.get(id);
    if (!old) { out.push('  ' + add(fmtSvc(id, s))); svcChanges++; }
    else if (svcKey(old) !== svcKey(s)) { out.push('  ' + del(fmtSvc(id, old))); out.push('  ' + add(fmtSvc(id, s))); svcChanges++; }
    else out.push('  ' + same(fmtSvc(id, s)));
  }
  for (const [id, s] of curSvc) if (!newSvc.has(id)) { out.push('  ' + del(fmtSvc(id, s))); svcChanges++; }

  // alsoKnownAs
  const curAka: string[] = currentDoc.alsoKnownAs ?? [], newAka: string[] = newDoc.alsoKnownAs ?? [];
  let akaChanges = 0;
  if (curAka.length || newAka.length) {
    out.push('alsoKnownAs:');
    for (const a of newAka) { if (curAka.includes(a)) out.push('  ' + same(a)); else { out.push('  ' + add(a)); akaChanges++; } }
    for (const a of curAka) if (!newAka.includes(a)) { out.push('  ' + del(a)); akaChanges++; }
  }

  const parts = [];
  if (addedKeys.length) parts.push(`${G}thêm ${addedKeys.length} khóa${X}`);
  if (removedKeys.length) parts.push(`${R}gỡ ${removedKeys.length} khóa${X}`);
  if (relChanges) parts.push(`${relChanges} thay đổi quan hệ xác minh`);
  if (svcChanges) parts.push(`${svcChanges} thay đổi service`);
  if (akaChanges) parts.push(`${akaChanges} thay đổi alsoKnownAs`);
  out.push(`Tóm tắt: ${parts.length ? parts.join(', ') : 'không có thay đổi nào'}`);
  return out;
}

export function reviewSigningRequest(input: ReviewInput): Review {
  const { operation, didState, walletKeys, currentDoc } = input;
  const errors: string[] = [];
  const warnings: string[] = [];
  const summary: string[] = [];
  const tasks: SignTask[] = [];
  const fail = (): Review => ({ ok: false, errors, warnings, decoded: null, bytes: null, tasks: [], summary, checks: [] });
  // Gán mỗi lỗi vào một trong năm điều kiện để in kết quả từng điều kiện
  const cat: number[] = [];
  const tag = (n: number) => { while (cat.length < errors.length) cat.push(n); };

  if (didState?.state !== 'action' || didState?.action !== 'signPayload') {
    errors.push(`Phản hồi không phải yêu cầu ký (state=${didState?.state}, action=${didState?.action})`);
    return fail();
  }
  const requests = Object.entries(didState.signingRequest ?? {})
    .filter(([id]) => /^signingRequest\d+$/.test(id))
    .sort(([a], [b]) => Number(a.slice(14)) - Number(b.slice(14))) as [string, any][];
  if (!requests.length) { errors.push('Không có signingRequest nào'); return fail(); }

  // (1)(3) cùng một dữ liệu, alg EdDSA, giải mã được
  const serialized = requests[0][1]?.serializedPayload;
  if (typeof serialized !== 'string' || !serialized) { errors.push('signingRequest0 thiếu serializedPayload'); return fail(); }
  for (const [id, r] of requests) {
    if (r?.serializedPayload !== serialized) errors.push(`${id}: serializedPayload khác signingRequest0`);
    if (r?.alg !== 'EdDSA') errors.push(`${id}: alg phải là EdDSA, nhận được ${r?.alg}`);
    if (typeof r?.kid !== 'string' || !r.kid) errors.push(`${id}: thiếu kid`);
  }
  tag(3);
  const bytes = new Uint8Array(Buffer.from(serialized, 'base64'));
  let decoded: DecodedPayload;
  try { decoded = decodePayload(operation, bytes); } catch (e: any) { errors.push(`Không giải mã được serializedPayload: ${e.message}`); return fail(); }
  if (didState.did && decoded.did !== didState.did) errors.push(`DID trong dữ liệu cần ký (${decoded.did}) khác DID của thao tác (${didState.did})`);
  if (operation !== 'deactivate' && decoded.didDocument?.id !== decoded.did) errors.push('id của DID Document trong dữ liệu cần ký không khớp');
  tag(3);

  // (2) bản JSON Registrar khai và bản người dùng đã soạn phải mã hóa ra đúng các byte này
  for (const [id, r] of requests) {
    const claim = r?.payload;
    if (!claim) { warnings.push(`${id}: Registrar không kèm payload JSON, chỉ dựa vào nội dung giải mã`); continue; }
    if (claim.versionId !== undefined && claim.versionId !== decoded.versionId) errors.push(`${id}: payload.versionId khác versionId trong dữ liệu cần ký`);
    try {
      const claimed = encodeClaim(operation, decoded.did, operation === 'deactivate' ? null : claim.didDocument, decoded.versionId);
      if (operation === 'deactivate' && claim.id !== undefined && claim.id !== decoded.did) errors.push(`${id}: payload.id khác DID trong dữ liệu cần ký`);
      if (!sameBytes(claimed, bytes)) errors.push(`${id}: payload JSON mà Registrar hiển thị KHÔNG phải nội dung của serializedPayload`);
    } catch (e: any) { errors.push(`${id}: không mã hóa lại được payload JSON: ${e.message}`); }
  }
  if (input.intendedDid && decoded.did !== input.intendedDid) {
    errors.push(`Dữ liệu cần ký dành cho ${decoded.did}, không phải DID bạn yêu cầu (${input.intendedDid})`);
  }
  if (operation !== 'deactivate' && input.intendedDoc) {
    try {
      const mine = encodeDocPayload(operation, input.intendedDoc, decoded.versionId);
      if (!sameBytes(mine, bytes)) errors.push('Dữ liệu cần ký KHÔNG khớp DID Document bạn đã soạn (Registrar đã thay đổi nội dung)');
    } catch (e: any) { errors.push(`Không mã hóa được DID Document đã soạn: ${e.message}`); }
  }

  tag(2);
  const claimCount = requests.filter(([, r]) => r?.payload).length;

  // (4) danh sách kid
  const newDoc = decoded.didDocument;
  let expected: string[] = [];
  try { expected = requiredSigners(operation, newDoc, currentDoc); } catch (e: any) { errors.push(e.message); }
  const kids = requests.map(([, r]) => String(r?.kid));
  if (expected.length && !sameSet(kids, expected)) {
    errors.push(`Registrar yêu cầu ký bằng ${JSON.stringify(kids)}, theo quy tắc did:cheqd phải là ${JSON.stringify(expected)}`);
  }
  if ((operation === 'update' || operation === 'deactivate') && !currentDoc) {
    errors.push('Không đọc được DID Document hiện hành để đối chiếu');
  }

  tag(4);

  // (5) khóa trong ví và khóa lạ
  const vms: any[] = [...(newDoc?.verificationMethod ?? []), ...(currentDoc?.verificationMethod ?? [])];
  for (const [id, r] of requests) {
    const vm = vms.find((v) => v.id === r?.kid);
    const raw = ed25519Raw(vm);
    if (!raw) { errors.push(`${id}: không tìm thấy khóa Ed25519 của ${r?.kid} trong DID Document`); continue; }
    const key = walletKeys.find((k) => k.type === 'Ed25519' && k.publicKeyHex.toLowerCase() === hex(raw));
    if (!key) { errors.push(`${id}: ví không giữ khóa bí mật của ${r.kid}`); continue; }
    tasks.push({ requestId: id, kid: r.kid, key });
  }
  if (newDoc) {
    const before = new Set((currentDoc?.verificationMethod ?? []).map((v: any) => v.id));
    for (const vm of newDoc.verificationMethod ?? []) {
      if (before.has(vm.id)) continue;
      const raw = ed25519Raw(vm);
      const mine = raw && walletKeys.some((k) => k.publicKeyHex.toLowerCase() === hex(raw));
      if (!mine) {
        const msg = `DID Document mới có khóa ${vm.id} không thuộc ví này`;
        if (input.allowForeignKeys) warnings.push(msg); else errors.push(msg + ' (dùng --allow-foreign-keys nếu đây là khóa của đồng kiểm soát)');
      }
    }
  }

  tag(5);

  // Kết quả năm điều kiện
  const G = input.color ? '\x1b[32m' : '', R = input.color ? '\x1b[31m' : '', X = input.color ? '\x1b[0m' : '';
  const msgName = operation === 'create' ? 'MsgCreateDidDocPayload' : operation === 'update' ? 'MsgUpdateDidDocPayload' : 'MsgDeactivateDidDocPayload';
  const fragOfId = (id: string) => (id.includes('#') ? '#' + id.split('#').pop() : id);
  const checkDefs: [number, string][] = [
    [1, `serializedPayload giải mã được thành đúng một ${msgName}, mã hóa lại trùng từng byte`],
    [2, (claimCount ? `JSON Registrar gửi kèm (payload)` : 'Registrar không gửi kèm payload JSON, chỉ dựa vào nội dung giải mã')
        + (input.intendedDoc ? ' và DID Document bạn đã soạn' : '') + (claimCount || input.intendedDoc ? ' mã hóa lại trùng từng byte với serializedPayload' : '')],
    [3, `DID trong dữ liệu cần ký là ${decoded.did}; ${requests.length} yêu cầu ký cùng một dữ liệu, alg EdDSA`],
    [4, `Khóa phải ký đúng quy tắc did:cheqd: ${expected.length ? expected.map(fragOfId).join(', ') : '(không xác định được)'}`],
    [5, `Ví giữ khóa bí mật của mọi kid${newDoc ? '; DID Document mới không có khóa ngoài ví' : ''}${input.allowForeignKeys ? ' (cho phép khóa ngoài ví)' : ''}`],
  ];
  const checks = ['Kiểm tra trước khi ký:', ...checkDefs.map(([n, label]) => {
    const ok = !cat.some((c) => c === n);
    return ok ? `  ${G}[✓] ${n}. ${label}${X}` : `  ${R}[✗] ${n}. ${label}${X}`;
  })];

  // Nội dung hiển thị để xác nhận: dựng từ byte sẽ ký
  summary.push(`Thao tác   : ${operation}`);
  summary.push(`DID        : ${decoded.did}`);
  summary.push(`versionId  : ${decoded.versionId}`);
  if (newDoc && operation === 'update' && currentDoc) summary.push(...updateDiff(currentDoc, newDoc, walletKeys, !!input.color));
  else if (newDoc) {
    summary.push('Khóa trong DID Document sẽ ghi lên mạng:');
    for (const vm of newDoc.verificationMethod ?? []) summary.push(`  ${describeVm(vm, walletKeys)}`);
    summary.push(`authentication: ${JSON.stringify(newDoc.authentication ?? [])}`);
    if (newDoc.assertionMethod) summary.push(`assertionMethod: ${JSON.stringify(newDoc.assertionMethod)}`);
    for (const f of ['capabilityInvocation', 'capabilityDelegation', 'keyAgreement']) {
      if (newDoc[f]) summary.push(`${f}: ${JSON.stringify(newDoc[f])}`);
    }
    summary.push(`service    : ${newDoc.service ? JSON.stringify(newDoc.service) : '(không có)'}`);
    if (newDoc.alsoKnownAs) summary.push(`alsoKnownAs: ${JSON.stringify(newDoc.alsoKnownAs)}`);
  }
  if (operation === 'deactivate') summary.push('!!! DID sẽ bị vô hiệu hóa VĨNH VIỄN, không thể cập nhật hay kích hoạt lại');
  summary.push('Yêu cầu ký:');
  for (const [id, r] of requests) {
    const t = tasks.find((x) => x.requestId === id);
    summary.push(`  ${id}  kid=${r?.kid}  alg=${r?.alg}  ${t ? `-> khóa "${t.key.meta?.alias ?? short(t.key.kid)}"` : '-> KHÔNG ký được'}`);
  }

  summary.push(...checks);
  return { ok: errors.length === 0, errors, warnings, decoded, bytes, tasks, summary, checks };
}
