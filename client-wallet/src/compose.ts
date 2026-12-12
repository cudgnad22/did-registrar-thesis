/**
 * Soạn DID Document từ các khóa trong ví (giống bảng khóa của trang /ui):
 *   - nhiều khóa, mỗi khóa một tên (#key-1, #sign ...) và kiểu JsonWebKey2020 hoặc Ed25519VerificationKey2020;
 *   - mỗi khóa chọn quan hệ xác minh: authentication, assertionMethod, capabilityInvocation, capabilityDelegation;
 *   - service (id dạng DID#tên, type, một hay nhiều serviceEndpoint);
 *   - cập nhật: bắt đầu từ DID Document hiện hành, giữ / gỡ khóa, đổi quan hệ, thêm khóa mới, thêm / gỡ service.
 * Quy tắc kiểm tra giống trang /ui (ikErrors) và DidDocumentValidator của Registrar; Registrar vẫn kiểm tra lại.
 * keyAgreement không hỗ trợ: cần khóa X25519, ví chỉ có khóa Ed25519.
 */
import { randomUUID } from 'node:crypto';
import type { IKey } from '@veramo/core';
import { ed25519Raw, ed25519Multibase, hex } from './codec.js';

export const RELATIONSHIPS = ['authentication', 'assertionMethod', 'capabilityInvocation', 'capabilityDelegation'] as const;
export type Relationship = typeof RELATIONSHIPS[number];
export type KeyType = 'JsonWebKey2020' | 'Ed25519VerificationKey2020';

export const DID_CONTEXT = 'https://www.w3.org/ns/did/v1';
export const DID_RE = /^did:cheqd:testnet:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NAME_RE = /^[A-Za-z0-9._~-]{1,64}$/;

const REL_ALIAS: Record<string, Relationship> = {
  auth: 'authentication', authentication: 'authentication',
  assert: 'assertionMethod', assertionmethod: 'assertionMethod',
  invoke: 'capabilityInvocation', capabilityinvocation: 'capabilityInvocation',
  delegate: 'capabilityDelegation', capabilitydelegation: 'capabilityDelegation',
};

/** "auth,assert" | "authentication,assertionMethod" -> danh sách quan hệ; ném lỗi nếu có tên lạ */
export function parseRelationships(s: string): Relationship[] {
  const out: Relationship[] = [];
  for (const part of s.split(',').map((x) => x.trim()).filter(Boolean)) {
    if (part.toLowerCase() === 'keyagreement') throw new Error('keyAgreement chưa hỗ trợ (cần khóa X25519, ví chỉ có khóa Ed25519)');
    const rel = REL_ALIAS[part.toLowerCase()];
    if (!rel) throw new Error(`Quan hệ không hợp lệ: ${part} (dùng auth, assert, invoke, delegate)`);
    if (!out.includes(rel)) out.push(rel);
  }
  return out;
}

/** Khóa mới lấy từ ví */
export interface NewKeySpec { alias: string; name?: string; type: KeyType; rels: Relationship[] }
export interface ServiceSpec { name: string; type: string; endpoints: string[] }

export interface ComposeSpec {
  did?: string;                              // tạo mới: DID tự chọn (bỏ trống thì sinh ngẫu nhiên)
  add: NewKeySpec[];                         // khóa mới từ ví
  remove: string[];                          // cập nhật: tên khóa hiện hành cần gỡ
  setRels: Record<string, Relationship[]>;   // cập nhật: đổi quan hệ của khóa hiện hành
  addServices: ServiceSpec[];
  removeServices: string[];                  // tên service cần gỡ
}

/**
 * "--key k1", "--key k1=auth,assert", "--key k1:sign=assert", "--key k1=auth/multibase"
 * dạng: <tên trong ví>[:<tên khóa trong DID Document>][=<quan hệ>][/jwk|/multibase]
 */
export function parseKeyFlag(v: string): NewKeySpec {
  const m = v.match(/^([^:=/]+)(?::([^=/]+))?(?:=([^/]+))?(?:\/(jwk|multibase))?$/);
  if (!m) throw new Error(`--key không đúng dạng <tên trong ví>[:<tên khóa>][=<quan hệ>][/jwk|/multibase]: ${v}`);
  return {
    alias: m[1].trim(),
    name: m[2]?.trim(),
    rels: m[3] ? parseRelationships(m[3]) : ['authentication', 'assertionMethod'],
    type: m[4] === 'multibase' ? 'Ed25519VerificationKey2020' : 'JsonWebKey2020',
  };
}

/** "--service web,LinkedDomains,https://a.example,https://b.example" */
export function parseServiceFlag(v: string): ServiceSpec {
  const [name, type, ...endpoints] = v.split(',').map((x) => x.trim());
  if (!name || !type || !endpoints.length) throw new Error(`--service phải có dạng <tên>,<type>,<endpoint>[,<endpoint>...]: ${v}`);
  return { name, type, endpoints };
}

/** "--set key-1=auth,invoke" */
export function parseSetFlag(v: string): [string, Relationship[]] {
  const i = v.indexOf('=');
  if (i <= 0) throw new Error(`--set phải có dạng <tên khóa>=<quan hệ>: ${v}`);
  return [v.slice(0, i).trim(), parseRelationships(v.slice(i + 1))];
}

export const frag = (id: string) => (id.includes('#') ? id.slice(id.indexOf('#') + 1) : id);
const abs = (id: string, did: string) => (id.startsWith('#') ? did + id : id);
const refId = (x: any) => (typeof x === 'string' ? x : x?.id);

function vmFor(did: string, name: string, type: KeyType, raw: Uint8Array) {
  const id = `${did}#${name}`;
  return type === 'Ed25519VerificationKey2020'
    ? { id, type, controller: did, publicKeyMultibase: ed25519Multibase(raw) }
    : { id, type, controller: did, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') } };
}

/** Tên kế tiếp dạng key-N, không trùng tên đã dùng */
function nextName(used: Set<string>): string {
  let n = 1;
  for (const u of used) { const m = u.match(/^key-(\d+)$/); if (m) n = Math.max(n, Number(m[1]) + 1); }
  while (used.has(`key-${n}`)) n++;
  return `key-${n}`;
}

export interface ComposeResult { didDocument: any; errors: string[]; summary: string[] }

/**
 * Dựng DID Document. current = null: tạo mới; current = DID Document hiện hành: cập nhật.
 * Trả về lỗi thay vì ném, để giao diện dòng lệnh in hết một lần.
 */
export function compose(spec: ComposeSpec, walletKeys: IKey[], current: any | null): ComposeResult {
  const errors: string[] = [];
  const summary: string[] = [];
  const did: string = current ? current.id : (spec.did ?? `did:cheqd:testnet:${randomUUID()}`);
  if (!DID_RE.test(did)) errors.push(`DID phải có dạng did:cheqd:testnet:<uuid chữ thường>, nhận được ${did}`);

  // 1. khóa hiện hành (cập nhật): giữ, gỡ, đổi quan hệ
  interface Row { name: string; vm: any; raw: Uint8Array | null; rels: Relationship[]; existing: boolean }
  const rows: Row[] = [];
  const currentNames = new Set<string>();
  for (const vm of current?.verificationMethod ?? []) {
    const id = abs(vm.id, did); const name = frag(id); currentNames.add(name);
    const rels = RELATIONSHIPS.filter((r) => (current[r] ?? []).some((x: any) => abs(refId(x), did) === id));
    if (spec.remove.includes(name)) { summary.push(`- gỡ khóa ${name}`); continue; }
    const set = spec.setRels[name];
    if (set) summary.push(`~ ${name}: quan hệ ${JSON.stringify(rels)} -> ${JSON.stringify(set)}`);
    rows.push({ name, vm: { ...vm, id }, raw: ed25519Raw(vm), rels: set ?? rels, existing: true });
  }
  for (const n of spec.remove) if (!currentNames.has(n)) errors.push(`--remove ${n}: DID Document hiện hành không có khóa này`);
  for (const n of Object.keys(spec.setRels)) {
    if (!currentNames.has(n)) errors.push(`--set ${n}: chỉ đổi được quan hệ của khóa hiện hành; khóa mới đặt quan hệ bằng --key`);
    else if (spec.remove.includes(n)) errors.push(`${n}: vừa --set vừa --remove`);
  }
  if (current && (current.keyAgreement ?? []).length) errors.push('DID Document hiện hành có keyAgreement, ứng dụng chưa hỗ trợ');

  // 2. khóa mới từ ví
  const services = current?.service ?? [];
  const used = new Set<string>([...currentNames, ...services.map((s: any) => frag(abs(s.id, did)))]);
  for (const k of spec.add) {
    const key = walletKeys.find((w) => w.meta?.alias === k.alias || w.kid === k.alias);
    if (!key) { errors.push(`Ví không có khóa ${k.alias}`); continue; }
    const raw = new Uint8Array(Buffer.from(key.publicKeyHex, 'hex'));
    const name = k.name ?? nextName(used);
    if (!NAME_RE.test(name)) { errors.push(`Tên khóa "${name}" chỉ gồm chữ, số và . _ ~ -`); continue; }
    if (used.has(name)) {
      errors.push(currentNames.has(name)
        ? `Tên ${name} đã có trong DID Document hiện hành; khóa mới phải dùng tên mới (ứng dụng không hỗ trợ đổi khóa giữ nguyên id)`
        : `Tên ${name} bị trùng`);
      continue;
    }
    used.add(name);
    if (!k.rels.length) errors.push(`${name}: chọn ít nhất một quan hệ xác minh`);
    rows.push({ name, vm: vmFor(did, name, k.type, raw), raw, rels: k.rels, existing: false });
    summary.push(`+ thêm khóa ${name} (${k.type}) từ ví "${k.alias}": ${k.rels.join(', ')}`);
  }

  // 3. kiểm tra bảng khóa (như ikErrors của /ui)
  if (!rows.length) errors.push('DID Document phải có ít nhất một khóa');
  for (const r of rows) if (!r.rels.length) errors.push(`${r.name}: phải có ít nhất một quan hệ xác minh`);
  if (rows.length && !rows.some((r) => r.rels.includes('authentication'))) {
    errors.push('Phải có ít nhất một khóa có authentication (khóa ký các thao tác trên DID)');
  }
  const raws = rows.filter((r) => r.raw).map((r) => hex(r.raw!));
  if (new Set(raws).size !== raws.length) errors.push('Hai khóa dùng cùng một khóa công khai');
  for (const r of rows.filter((x) => !x.existing && x.raw)) {
    const dup = (current?.verificationMethod ?? []).find((v: any) => { const o = ed25519Raw(v); return o && hex(o) === hex(r.raw!); });
    if (dup) errors.push(`${r.name}: khóa này đã có trong DID Document hiện hành (${frag(abs(dup.id, did))})`);
  }

  // 4. service
  let svc: any[] = services.map((s: any) => ({ ...s, id: abs(s.id, did) }));
  for (const n of spec.removeServices) {
    if (!svc.some((s) => frag(s.id) === n)) errors.push(`--remove-service ${n}: không có service này`);
    else summary.push(`- gỡ service ${n}`);
    svc = svc.filter((s) => frag(s.id) !== n);
  }
  for (const s of spec.addServices) {
    if (!NAME_RE.test(s.name)) { errors.push(`Tên service "${s.name}" chỉ gồm chữ, số và . _ ~ -`); continue; }
    if (svc.some((x) => frag(x.id) === s.name) || rows.some((r) => r.name === s.name)) { errors.push(`Tên service ${s.name} bị trùng`); continue; }
    if (s.endpoints.some((e) => !e)) { errors.push(`service ${s.name}: serviceEndpoint không được rỗng`); continue; }
    svc.push({ id: `${did}#${s.name}`, type: s.type, serviceEndpoint: s.endpoints.length === 1 ? s.endpoints[0] : s.endpoints });
    summary.push(`+ thêm service ${s.name} (${s.type}): ${s.endpoints.join(', ')}`);
  }

  // 5. dựng DID Document
  const doc: any = {
    '@context': current?.['@context'] ?? [DID_CONTEXT],
    id: did,
    controller: current?.controller ?? [did],
    verificationMethod: rows.map((r) => r.vm),
  };
  for (const rel of RELATIONSHIPS) {
    const ids = rows.filter((r) => r.rels.includes(rel)).map((r) => `${did}#${r.name}`);
    if (ids.length) doc[rel] = ids;
  }
  if (svc.length) doc.service = svc;
  if (current?.alsoKnownAs?.length) doc.alsoKnownAs = current.alsoKnownAs;

  if (current && !errors.length) {
    const same = JSON.stringify(canon(strip(doc))) === JSON.stringify(canon(strip({ ...current, verificationMethod: (current.verificationMethod ?? []).map((v: any) => ({ ...v, id: abs(v.id, did) })) })));
    if (same) errors.push('Chưa thay đổi gì so với DID Document hiện hành');
  }
  return { didDocument: doc, errors, summary };
}

function strip(d: any) {
  const o: any = { verificationMethod: d.verificationMethod, service: d.service ?? [] };
  for (const rel of RELATIONSHIPS) o[rel] = (d[rel] ?? []).map((x: any) => abs(refId(x), d.id)).sort();
  return o;
}
function canon(v: any): any {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]));
  return v;
}
