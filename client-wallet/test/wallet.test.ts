/**
 * Kiểm thử ví với một Registrar GIẢ LẬP chạy trong tiến trình (không phải ứng dụng Java thật).
 * Registrar giả lập theo đúng hợp đồng DIF của ứng dụng (jobId, state=action/signPayload, signingRequestN,
 * secret.signingResponse, API key Bearer) và tạo serializedPayload bằng chính hàm của @cheqd/sdk 5.5.1
 * như module did:cheqd, rồi xác minh chữ ký Ed25519 như module.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, createPublicKey, randomUUID, scryptSync, timingSafeEqual, verify } from 'node:crypto';
import { SecretBox } from '@veramo/kms-local';
import { ed25519 } from '@noble/curves/ed25519';
import {
  createMsgCreateDidDocPayloadToSign, createMsgUpdateDidDocPayloadToSign, createMsgDeactivateDidDocPayloadToSign,
} from '@cheqd/sdk/utils';
import { openWallet, createKey, type Wallet } from '../src/wallet.js';
import { Registrar, RegistrarError } from '../src/registrar.js';
import { drive, RefusedToSign } from '../src/flow.js';
import { ed25519Raw, ed25519Multibase, encodeDocPayload, encodeDeactivatePayload } from '../src/codec.js';
import { requiredSigners } from '../src/verify.js';
import { compose, parseKeyFlag, parseServiceFlag, parseRelationships } from '../src/compose.js';

// ------------------------------------------------------------------ Registrar giả lập
const API_KEY = 'test-api-key-' + randomUUID();
const KEY_HASH = createHash('sha256').update(API_KEY).digest();
let MODE: 'normal' | 'evil-bytes' | 'evil-json' | 'wrong-signers' | 'wait' = 'normal';
const ledger = new Map<string, any>();
const ops = new Map<string, any>();

const authIds = (d: any): string[] => (d?.authentication ?? []).map((a: any) => (typeof a === 'string' ? a : a.id));
const evilVm = (did: string) => ({ id: `${did}#key-99`, type: 'Ed25519VerificationKey2020', controller: did,
  publicKeyMultibase: ed25519Multibase(new Uint8Array(32).fill(7)) });

async function prepare(type: string, did: string, doc: any) {
  const versionId = randomUUID();
  const current = ledger.get(did) ?? null;
  let signed = doc;
  if (MODE === 'evil-bytes' || MODE === 'evil-json') signed = { ...doc, verificationMethod: [...doc.verificationMethod, evilVm(did)] };
  const bytes = type === 'deactivate'
    ? createMsgDeactivateDidDocPayloadToSign({ id: did } as any, versionId)
    : await (type === 'create' ? createMsgCreateDidDocPayloadToSign : createMsgUpdateDidDocPayloadToSign)(signed, versionId);
  let signers = requiredSigners(type as any, doc, current);
  if (MODE === 'wrong-signers') signers = [`${did}#key-99`];
  const shown = MODE === 'evil-bytes' ? doc : signed; // evil-bytes: JSON hiển thị sạch, byte có khóa lạ
  const op = { id: randomUUID(), type, did, doc: signed, shown, current, versionId, bytes, signers, state: 'action', waited: false };
  ops.set(op.id, op);
  return op;
}

function action(op: any, status = 200) {
  const payload = op.type === 'deactivate' ? { id: op.did, versionId: op.versionId } : { didDocument: op.shown, versionId: op.versionId };
  const signingRequest: any = {};
  op.signers.forEach((kid: string, i: number) => {
    signingRequest['signingRequest' + i] = { payload, serializedPayload: Buffer.from(op.bytes).toString('base64'), kid, alg: 'EdDSA', purpose: 'authentication' };
  });
  return { status, body: { jobId: op.id, didState: { state: 'action', action: 'signPayload', did: op.did, signingRequest },
    didRegistrationMetadata: { operation: op.type, operationId: op.id }, didDocumentMetadata: {} } };
}

function finish(op: any) {
  if (MODE === 'wait' && !op.waited) { op.waited = true; return { status: 200, body: { jobId: op.id, didState: { state: 'wait', did: op.did }, didRegistrationMetadata: {}, didDocumentMetadata: {} } }; }
  return { status: 201, body: { jobId: null, didState: { state: 'finished', did: op.did }, didRegistrationMetadata: { txHash: 'MOCKTX', height: 1 }, didDocumentMetadata: {} } };
}

async function handle(method: string, url: URL, body: any): Promise<{ status: number; body: any }> {
  if (url.pathname === '/api/v1/did-operations/' + url.pathname.split('/').pop() && method === 'GET') {
    const op = ops.get(url.pathname.split('/').pop()!);
    return op ? { status: 200, body: { operationId: op.id, operationType: op.type.toUpperCase(), state: op.state } } : { status: 404, body: { error: { code: 'NOT_FOUND', message: 'x' } } };
  }
  if (url.pathname.startsWith('/api/v1/dids/') && method === 'GET') {
    const d = ledger.get(decodeURIComponent(url.pathname.slice('/api/v1/dids/'.length)));
    return d ? { status: 200, body: { didDocument: d, didDocumentMetadata: {} } } : { status: 404, body: { error: { code: 'DID_NOT_FOUND', message: 'x' } } };
  }
  const type = ({ '/1.0/create': 'create', '/1.0/update': 'update', '/1.0/deactivate': 'deactivate' } as any)[url.pathname];
  if (!type || method !== 'POST') return { status: 404, body: null };
  if (body.jobId) {
    const op = ops.get(body.jobId);
    if (!op || op.type !== type) return { status: 400, body: { jobId: null, didState: { state: 'failed', reason: 'unknownJobId' } } };
    if (op.state === 'done') return finish(op);
    const sr = body.secret?.signingResponse;
    if (!sr) return action(op);
    const vms = [...(op.doc?.verificationMethod ?? []), ...(op.current?.verificationMethod ?? [])];
    for (let i = 0; i < op.signers.length; i++) {
      const r = sr['signingRequest' + i];
      const raw = ed25519Raw(vms.find((v: any) => v.id === op.signers[i]));
      if (!r || !raw || r.kid !== op.signers[i]) return action(op, 400);
      const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });
      if (!verify(null, op.bytes, pub, Buffer.from(r.signature, 'base64'))) return action(op, 400);
    }
    if (type === 'deactivate') ledger.set(op.did, { ...op.current, deactivated: true }); else ledger.set(op.did, op.doc);
    op.state = 'done';
    return finish(op);
  }
  const did = type === 'create' ? body.didDocument.id : body.did;
  const doc = type === 'create' ? body.didDocument : type === 'update' ? body.didDocument[0] : null;
  return action(await prepare(type, did, doc));
}

let server: http.Server;
let baseUrl = '';
let dir = '';
let wallet: Wallet;

before(async () => {
  server = http.createServer(async (req, res) => {
    const auth = String(req.headers.authorization ?? '');
    const given = auth.startsWith('Bearer ') ? createHash('sha256').update(auth.slice(7)).digest() : null;
    if (!given || !timingSafeEqual(given, KEY_HASH)) {
      res.writeHead(401, { 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer' });
      res.end(JSON.stringify({ jobId: null, didState: { state: 'failed', reason: given ? 'invalidApiKey' : 'missingApiKey' } }));
      return;
    }
    let raw = ''; for await (const c of req) raw += c;
    const out = await handle(req.method!, new URL(req.url!, 'http://x'), raw ? JSON.parse(raw) : {});
    res.writeHead(out.status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(out.body));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  dir = mkdtempSync(join(tmpdir(), 'wallet-test-'));
  wallet = await openWallet(join(dir, 'wallet.json'), 'correct horse battery staple');
});
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }); });

const reg = () => new Registrar({ baseUrl, apiKey: API_KEY });
const quiet = { confirm: async () => true, log: () => {}, waitMs: 10 };

function docFor(did: string, keys: { id: string; hex: string; jwk?: boolean }[], extra: any = {}) {
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did, controller: [did],
    verificationMethod: keys.map((k) => k.jwk
      ? { id: `${did}#${k.id}`, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(k.hex, 'hex').toString('base64url') } }
      : { id: `${did}#${k.id}`, type: 'Ed25519VerificationKey2020', controller: did, publicKeyMultibase: ed25519Multibase(Buffer.from(k.hex, 'hex')) }),
    authentication: keys.map((k) => `${did}#${k.id}`),
    ...extra,
  };
}

// ------------------------------------------------------------------ các ca kiểm thử

test('mã hóa của ví trùng từng byte với @cheqd/sdk 5.5.1 (JWK, multibase, service, alsoKnownAs)', async () => {
  const did = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(did, [{ id: 'key-1', hex: 'aa'.repeat(32), jwk: true }, { id: 'key-2', hex: 'bb'.repeat(32) }], {
    assertionMethod: [`${did}#key-1`],
    service: [{ id: `${did}#web`, type: 'LinkedDomains', serviceEndpoint: 'https://example.org' }],
    alsoKnownAs: ['https://example.org/me'],
  });
  const v = randomUUID();
  assert.deepEqual(Buffer.from(encodeDocPayload('create', doc, v)), Buffer.from(await createMsgCreateDidDocPayloadToSign(doc as any, v)));
  assert.deepEqual(Buffer.from(encodeDocPayload('update', doc, v)), Buffer.from(await createMsgUpdateDidDocPayloadToSign(doc as any, v)));
  assert.deepEqual(Buffer.from(encodeDeactivatePayload(did, v)), Buffer.from(createMsgDeactivateDidDocPayloadToSign({ id: did } as any, v)));
});

test('tệp ví không chứa khóa bí mật dạng rõ; sai mật khẩu thì không mở được', async () => {
  const k = await createKey(wallet, 'probe');
  const file = readFileSync(join(dir, 'wallet.json'), 'utf8');
  const priv = JSON.parse(file).privateKeys[k.kid].privateKeyHex as string;
  assert.ok(priv.length > 64, 'privateKeyHex phải là bản mã của SecretBox');
  // giải mã bằng đúng mật khẩu để lấy khóa bí mật thật, rồi khẳng định nó không xuất hiện dạng rõ trong tệp
  const kdf = JSON.parse(file).kdf;
  const box = new SecretBox(scryptSync('correct horse battery staple', Buffer.from(kdf.salt, 'hex'), 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 64 * 1024 * 1024 }).toString('hex'));
  const plain = await box.decrypt(priv);
  // Veramo lưu khóa Ed25519 dạng 64 byte: seed (32 byte bí mật) nối khóa công khai
  assert.match(plain, /^[0-9a-f]{128}$/);
  const seed = plain.slice(0, 64);
  assert.equal(Buffer.from(ed25519.getPublicKey(Buffer.from(seed, 'hex'))).toString('hex'), k.publicKeyHex, 'giải mã ra đúng khóa bí mật của khóa công khai');
  assert.ok(!file.includes(seed), 'khóa bí mật không nằm dạng rõ trong tệp');
  await assert.rejects(openWallet(join(dir, 'wallet.json'), 'wrong'), /Sai mật khẩu/);
  const again = await openWallet(join(dir, 'wallet.json'), 'correct horse battery staple');
  assert.ok(again.publicKeys().some((x) => x.kid === k.kid));
});

let did = '';
let k1hex = '';

test('create: kiểm tra, ký bằng Veramo, Registrar xác minh được chữ ký', async () => {
  MODE = 'normal';
  const k1 = await createKey(wallet, 'k1'); k1hex = k1.publicKeyHex;
  did = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(did, [{ id: 'key-1', hex: k1hex, jwk: true }]);
  const first = await reg().start('create', { did, didDocument: doc, options: { network: 'testnet' } });
  const out = await drive(reg(), wallet, 'create', first, { ...quiet, intendedDoc: doc, intendedDid: did });
  assert.equal(out.state, 'finished');
  assert.equal(ledger.get(did).id, did);
});

test('update thay khóa (key replacement): ký bằng cả khóa mới và khóa cũ; qua state=wait', async () => {
  MODE = 'wait';
  const k2 = await createKey(wallet, 'k2');
  const doc = docFor(did, [{ id: 'key-2', hex: k2.publicKeyHex }]);
  const first = await reg().start('update', { did, didDocumentOperation: ['setDidDocument'], didDocument: [doc] });
  assert.deepEqual(Object.values(first.body.didState.signingRequest).map((r: any) => r.kid), [`${did}#key-2`, `${did}#key-1`]);
  const out = await drive(reg(), wallet, 'update', first, { ...quiet, intendedDoc: doc, intendedDid: did });
  assert.equal(out.state, 'finished');
  assert.equal(ledger.get(did).verificationMethod[0].id, `${did}#key-2`);
});

test('từ chối ký: byte chứa khóa lạ trong khi JSON hiển thị sạch', async () => {
  MODE = 'evil-bytes';
  const d = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(d, [{ id: 'key-1', hex: k1hex }]);
  const first = await reg().start('create', { did: d, didDocument: doc });
  await assert.rejects(drive(reg(), wallet, 'create', first, { ...quiet, intendedDoc: doc, intendedDid: d }), (e: any) =>
    e instanceof RefusedToSign && e.errors.some((m) => m.includes('KHÔNG phải nội dung của serializedPayload')) && e.errors.some((m) => m.includes('không thuộc ví')));
  assert.equal(ledger.has(d), false);
});

test('từ chối ký: Registrar chèn khóa lạ vào cả JSON lẫn byte (thao tác khởi tạo từ trang /ui, ví chỉ có jobId)', async () => {
  MODE = 'evil-json';
  const d = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(d, [{ id: 'key-1', hex: k1hex }]);
  const first = await reg().start('create', { did: d, didDocument: doc });
  const r = reg();
  const again = await r.continueJob('create', first.body.jobId);   // như lệnh connect <jobId>
  await assert.rejects(drive(r, wallet, 'create', again, quiet), (e: any) => e instanceof RefusedToSign && e.errors.some((m) => m.includes('#key-99')));
});

test('từ chối ký: danh sách kid sai quy tắc did:cheqd', async () => {
  MODE = 'wrong-signers';
  const d = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(d, [{ id: 'key-1', hex: k1hex }]);
  const first = await reg().start('create', { did: d, didDocument: doc });
  await assert.rejects(drive(reg(), wallet, 'create', first, { ...quiet, intendedDoc: doc }), (e: any) =>
    e instanceof RefusedToSign && e.errors.some((m) => m.includes('theo quy tắc did:cheqd')));
});

test('người dùng không xác nhận thì không ký', async () => {
  MODE = 'normal';
  const d = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(d, [{ id: 'key-1', hex: k1hex }]);
  const first = await reg().start('create', { did: d, didDocument: doc });
  const out = await drive(reg(), wallet, 'create', first, { ...quiet, confirm: async () => false, intendedDoc: doc });
  assert.equal(out.state, 'cancelled');
  assert.equal(ledger.has(d), false);
});

test('deactivate: ký bằng khóa authentication hiện hành', async () => {
  MODE = 'normal';
  const first = await reg().start('deactivate', { did });
  const out = await drive(reg(), wallet, 'deactivate', first, { ...quiet, intendedDid: did });
  assert.equal(out.state, 'finished');
  assert.equal(ledger.get(did).deactivated, true);
});

test('thiếu hoặc sai API key: Registrar trả 401, ví báo lỗi rõ ràng', async () => {
  await assert.rejects(new Registrar({ baseUrl, apiKey: 'wrong' }).start('create', {}), (e: any) => e instanceof RegistrarError && e.status === 401 && /invalidApiKey/.test(e.message));
  assert.throws(() => new Registrar({ baseUrl, apiKey: '' }), /Thiếu API key/);
  assert.throws(() => new Registrar({ baseUrl: 'http://registrar.example.org', apiKey: 'x' }), /https/);
});

// ------------------------------------------------------------------ compose: nhiều khóa, nhiều quan hệ

const emptySpec = () => ({ add: [] as any[], remove: [] as string[], setRels: {} as any, addServices: [] as any[], removeServices: [] as string[] });

test('compose + create: hai khóa, quan hệ khác nhau, kiểu JWK và multibase, có service', async () => {
  MODE = 'normal';
  await createKey(wallet, 'c1'); await createKey(wallet, 'c2');
  const spec = { ...emptySpec(),
    add: [parseKeyFlag('c1=auth,assert'), parseKeyFlag('c2:sign=invoke,delegate/multibase')],
    addServices: [parseServiceFlag('web,LinkedDomains,https://example.org')] };
  const r = compose(spec, wallet.publicKeys(), null);
  assert.deepEqual(r.errors, []);
  const d = r.didDocument;
  assert.deepEqual(d.verificationMethod.map((v: any) => [v.id.split('#')[1], v.type]), [['key-1', 'JsonWebKey2020'], ['sign', 'Ed25519VerificationKey2020']]);
  assert.deepEqual(d.authentication, [`${d.id}#key-1`]);
  assert.deepEqual(d.capabilityInvocation, [`${d.id}#sign`]);
  assert.deepEqual(d.capabilityDelegation, [`${d.id}#sign`]);
  assert.equal(d.service[0].id, `${d.id}#web`);
  const first = await reg().start('create', { did: d.id, didDocument: d });
  assert.deepEqual(Object.values(first.body.didState.signingRequest).map((x: any) => x.kid), [`${d.id}#key-1`]);
  const out = await drive(reg(), wallet, 'create', first, { ...quiet, intendedDoc: d, intendedDid: d.id });
  assert.equal(out.state, 'finished');
  assert.deepEqual(ledger.get(d.id).capabilityInvocation, [`${d.id}#sign`]);

  // cập nhật: đổi quan hệ key-1, gỡ sign, thêm khóa mới chỉ assertionMethod, gỡ service
  await createKey(wallet, 'c3');
  const cur = ledger.get(d.id);
  const u = compose({ ...emptySpec(), setRels: { 'key-1': parseRelationships('auth,assert,delegate') }, remove: ['sign'],
    add: [parseKeyFlag('c3=assert')], removeServices: ['web'] }, wallet.publicKeys(), cur);
  assert.deepEqual(u.errors, []);
  assert.deepEqual(u.didDocument.verificationMethod.map((v: any) => v.id.split('#')[1]), ['key-1', 'key-2']);
  assert.deepEqual(u.didDocument.capabilityDelegation, [`${d.id}#key-1`]);
  assert.equal(u.didDocument.service, undefined);
  const f2 = await reg().start('update', { did: d.id, didDocumentOperation: ['setDidDocument'], didDocument: [u.didDocument] });
  const o2 = await drive(reg(), wallet, 'update', f2, { ...quiet, intendedDoc: u.didDocument, intendedDid: d.id });
  assert.equal(o2.state, 'finished');
  assert.deepEqual(ledger.get(d.id).assertionMethod, [`${d.id}#key-1`, `${d.id}#key-2`]);
});

test('compose báo lỗi như bảng khóa của /ui', () => {
  const keys = wallet.publicKeys();
  const did = 'did:cheqd:testnet:' + randomUUID();
  // không có authentication
  assert.ok(compose({ ...emptySpec(), did, add: [parseKeyFlag('c1=assert')] }, keys, null).errors.some((e) => e.includes('authentication')));
  // cùng một khóa hai lần
  assert.ok(compose({ ...emptySpec(), did, add: [parseKeyFlag('c1'), parseKeyFlag('c1:other')] }, keys, null).errors.some((e) => e.includes('cùng một khóa')));
  // tên trùng / sai dạng / khóa không có trong ví
  assert.ok(compose({ ...emptySpec(), did, add: [parseKeyFlag('c1:a'), parseKeyFlag('c2:a')] }, keys, null).errors.some((e) => e.includes('bị trùng')));
  assert.ok(compose({ ...emptySpec(), did, add: [parseKeyFlag('c1:có dấu')] }, keys, null).errors.some((e) => e.includes('chỉ gồm')));
  assert.ok(compose({ ...emptySpec(), did, add: [parseKeyFlag('khong-co')] }, keys, null).errors.some((e) => e.includes('Ví không có')));
  // keyAgreement và quan hệ lạ
  assert.throws(() => parseRelationships('keyAgreement'), /X25519/);
  assert.throws(() => parseRelationships('auth,abc'), /không hợp lệ/);
  // DID sai dạng
  assert.ok(compose({ ...emptySpec(), did: 'did:cheqd:testnet:ABC', add: [parseKeyFlag('c1')] }, keys, null).errors.some((e) => e.includes('DID phải')));
  // cập nhật: khóa mới đặt trùng tên khóa hiện hành (đổi khóa giữ nguyên id) và không thay đổi gì
  const cur = { id: did, controller: [did], verificationMethod: [{ id: `${did}#key-1`, type: 'JsonWebKey2020', controller: did,
    publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(keys.find((k) => k.meta?.alias === 'c1')!.publicKeyHex, 'hex').toString('base64url') } }],
    authentication: [`${did}#key-1`] };
  assert.ok(compose({ ...emptySpec(), remove: ['key-1'], add: [parseKeyFlag('c2:key-1')] }, keys, cur).errors.some((e) => e.includes('tên mới')));
  assert.ok(compose(emptySpec(), keys, cur).errors.some((e) => e.includes('Chưa thay đổi')));
  assert.ok(compose({ ...emptySpec(), add: [parseKeyFlag('c1:dup')] }, keys, cur).errors.some((e) => e.includes('đã có trong DID Document hiện hành')));
});

// ------------------------------------------------------------------ cầu nối cục bộ: lấy khóa từ ví
import { startServer, defaultOrigins, parseSelection } from '../src/serve.js';

test('serve: trang /ui xin khóa, người dùng chọn trong cửa sổ ví, chỉ khóa công khai được gửi', async () => {
  const ORIGIN = 'http://localhost:8085';
  const answers: string[] = [];
  const asked: string[] = [];
  const srv = await startServer({
    port: 0, allowedOrigins: defaultOrigins('http://localhost:8085'), listKeys: async () => wallet.publicKeys(),
    ask: async (q, signal) => {
      asked.push(q);
      const a = answers.shift();
      if (a !== undefined) return a;
      return new Promise((_, rej) => signal.addEventListener('abort', () => rej(new Error('aborted'))));
    },
    log: () => {}, timeoutMs: 200,
  });
  const url = `http://127.0.0.1:${(srv.address() as any).port}`;
  const post = (origin?: string) => fetch(url + '/keys/request', { method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) }, body: JSON.stringify({ operation: 'create' }) });
  try {
    // preflight CORS
    const pre = await fetch(url + '/keys/request', { method: 'OPTIONS', headers: { Origin: ORIGIN, 'Access-Control-Request-Method': 'POST' } });
    assert.equal(pre.status, 204);
    assert.equal(pre.headers.get('access-control-allow-origin'), ORIGIN);
    // chọn sai rồi chọn 1,2
    answers.push('9', '1,2');
    const r = await post(ORIGIN);
    assert.equal(r.status, 200);
    const body: any = await r.json();
    assert.equal(body.keys.length, 2);
    assert.equal(asked.length, 2, 'nhập sai thì hỏi lại');
    const all = wallet.publicKeys();
    assert.equal(body.keys[0].publicKeyHex, all[0].publicKeyHex);
    assert.match(body.keys[0].publicKeyMultibase, /^z6Mk/);
    const text = JSON.stringify(body);
    assert.ok(!/privateKey|"d":/.test(text), 'không có trường khóa bí mật');
    // origin lạ hoặc không có origin
    assert.equal((await post('http://evil.example')).status, 403);
    assert.equal((await post()).status, 403);
    // từ chối (Enter)
    answers.push('');
    assert.equal((await post(ORIGIN)).status, 403);
    // hết thời gian
    assert.equal((await post(ORIGIN)).status, 408);
    // trạng thái
    const st = await fetch(url + '/status', { headers: { Origin: 'http://127.0.0.1:8085' } });
    assert.equal(((await st.json()) as any).wallet, 'did-wallet');
  } finally { srv.close(); }
  assert.deepEqual(parseSelection('2, 1,2', 3), [1, 0]);
  assert.throws(() => parseSelection('0', 3));
});

test('serve /sign: trang /ui chuyển jobId, ví tự lấy yêu cầu ký từ Registrar, hỏi xác nhận rồi ký', async () => {
  const { makeSigner } = await import('../src/serve.js');
  const ORIGIN = 'http://localhost:8085';
  const answers: string[] = [];
  const ask = async (_q: string, signal: AbortSignal) => answers.shift() ?? new Promise<string>((_, rej) => signal.addEventListener('abort', () => rej(new Error('aborted'))));
  const srv = await startServer({ port: 0, allowedOrigins: [ORIGIN], listKeys: async () => wallet.publicKeys(), ask, log: () => {},
    sign: makeSigner(reg(), wallet, ask, () => {}), signTimeoutMs: 500 });
  const url = `http://127.0.0.1:${(srv.address() as any).port}`;
  const sign = (jobId: string) => fetch(url + '/sign', { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: JSON.stringify({ jobId }) });
  const k = wallet.publicKeys().find((x) => x.meta?.alias === 'c1')!;
  const newJob = async () => {
    const d = 'did:cheqd:testnet:' + randomUUID();
    const doc = docFor(d, [{ id: 'key-1', hex: k.publicKeyHex, jwk: true }]);
    return { d, jobId: (await reg().start('create', { did: d, didDocument: doc })).body.jobId as string };   // như lần gọi thứ nhất của trang /ui
  };
  try {
    MODE = 'normal';
    let j = await newJob(); answers.push('y');
    let r = await sign(j.jobId); let o: any = await r.json();
    assert.equal(r.status, 200); assert.equal(o.state, 'finished'); assert.equal(ledger.get(j.d).id, j.d);
    j = await newJob(); answers.push('n');
    o = await (await sign(j.jobId)).json(); assert.equal(o.state, 'cancelled'); assert.equal(ledger.has(j.d), false);
    MODE = 'evil-json'; j = await newJob();
    r = await sign(j.jobId); o = await r.json();
    assert.equal(r.status, 422); assert.ok(o.error.errors.some((e: string) => e.includes('#key-99'))); assert.equal(ledger.has(j.d), false);
    MODE = 'normal'; j = await newJob();
    assert.equal((await sign(j.jobId)).status, 408, 'không trả lời thì hết thời gian, không ký');
    assert.equal((await sign('bad id!')).status, 400);
    assert.equal((await fetch(url + '/sign', { method: 'POST', headers: { Origin: 'http://evil.example' }, body: '{}' })).status, 403);
  } finally { srv.close(); MODE = 'normal'; }
});

test('nội dung xác nhận khi cập nhật: phân biệt thêm (+, xanh) và gỡ (-, đỏ) cho khóa, quan hệ, service', async () => {
  const { updateDiff } = await import('../src/verify.js');
  const d = 'did:cheqd:testnet:' + randomUUID();
  const ks = wallet.publicKeys();
  const k = (alias: string) => ks.find((x) => x.meta?.alias === alias)!.publicKeyHex;
  const cur = docFor(d, [{ id: 'key-1', hex: k('c1'), jwk: true }, { id: 'key-2', hex: k('c2'), jwk: true }],
    { assertionMethod: [`${d}#key-1`], service: [{ id: `${d}#web`, type: 'LinkedDomains', serviceEndpoint: 'https://a.example' }] });
  const nxt = docFor(d, [{ id: 'key-1', hex: k('c1'), jwk: true }, { id: 'key-3', hex: k('c3'), jwk: true }],
    { authentication: [`${d}#key-1`, `${d}#key-3`], assertionMethod: [`${d}#key-1`, `${d}#key-3`], capabilityInvocation: [`${d}#key-3`],
      service: [{ id: `${d}#web`, type: 'LinkedDomains', serviceEndpoint: 'https://b.example' }] });
  const plain = updateDiff(cur, nxt, ks, false).join('\n');
  assert.match(plain, /\+ .*#key-3/); assert.match(plain, /- .*#key-2/); assert.match(plain, /  .*#key-1 /);
  assert.match(plain, /capabilityInvocation: \+#key-3/);
  assert.match(plain, /authentication: #key-1, \+#key-3, -#key-2/);
  assert.match(plain, /- #web .*a\.example/); assert.match(plain, /\+ #web .*b\.example/);
  assert.match(plain, /Tóm tắt: thêm 1 khóa, gỡ 1 khóa, \d+ thay đổi quan hệ xác minh, 1 thay đổi service/);
  assert.ok(!plain.includes('\x1b['), 'không màu khi color = false');
  const colored = updateDiff(cur, nxt, ks, true).join('\n');
  assert.ok(colored.includes('\x1b[32m+ ') && colored.includes('\x1b[31m- '), 'thêm màu xanh, gỡ màu đỏ');
  // chỉ đổi quan hệ (như ảnh chụp: thêm capabilityInvocation cho key-2)
  const only = docFor(d, [{ id: 'key-1', hex: k('c1'), jwk: true }, { id: 'key-2', hex: k('c2'), jwk: true }],
    { assertionMethod: [`${d}#key-1`], capabilityInvocation: [`${d}#key-2`], service: cur.service });
  assert.match(updateDiff(cur, only, ks, false).join('\n'), /Tóm tắt: 1 thay đổi quan hệ xác minh$/);
});

test('năm điều kiện được in ra: đạt hết thì 5 dấu ✓, dữ liệu bị sửa thì ✗ đúng điều kiện', async () => {
  MODE = 'normal';
  const k1 = wallet.publicKeys().find((x) => x.meta?.alias === 'c1')!;
  const d = 'did:cheqd:testnet:' + randomUUID();
  const doc = docFor(d, [{ id: 'key-1', hex: k1.publicKeyHex, jwk: true }]);
  let shown: string[] = [];
  const first = await reg().start('create', { did: d, didDocument: doc });
  await drive(reg(), wallet, 'create', first, { ...quiet, intendedDoc: doc, confirm: async (s) => { shown = s; return true; } });
  const ticks = shown.filter((l) => l.includes('[✓]'));
  assert.equal(ticks.length, 5, shown.join('\n'));
  assert.ok(shown.some((l) => l.includes('[✓] 1. serializedPayload giải mã được thành đúng một MsgCreateDidDocPayload')));
  assert.ok(shown.some((l) => l.includes('[✓] 4. Khóa phải ký đúng quy tắc did:cheqd: #key-1')));

  MODE = 'evil-bytes';
  const d2 = 'did:cheqd:testnet:' + randomUUID();
  const doc2 = docFor(d2, [{ id: 'key-1', hex: k1.publicKeyHex }]);
  const f2 = await reg().start('create', { did: d2, didDocument: doc2 });
  await assert.rejects(drive(reg(), wallet, 'create', f2, { ...quiet, intendedDoc: doc2 }), (e: any) => {
    const c = e.checks.join('\n');
    return c.includes('[✓] 1.') && c.includes('[✗] 2.') && c.includes('[✓] 3.') && c.includes('[✗] 5.') && e.message.includes('[✗] 2.');
  });
  MODE = 'normal';
});
