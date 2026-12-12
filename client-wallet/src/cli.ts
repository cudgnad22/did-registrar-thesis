#!/usr/bin/env node
/**
 * did-wallet: ví phía Client cho chế độ Client-managed Secret Mode của DID Registrar.
 *
 *   did-wallet keygen [--alias tên]           sinh khóa Ed25519 trong ví (Veramo), in khóa công khai
 *   did-wallet keys                           liệt kê khóa trong ví
 *   did-wallet template <tên> [--did <DID>] [--out tệp.json]   mẫu DID Document cho khóa (tạo mới hoặc thay khóa)
 *   did-wallet compose [--out tệp.json]       soạn DID Document từ nhiều khóa trong ví, chọn quan hệ xác minh, service
 *                                             (không có cờ nào bên dưới: hỏi từng bước như bảng khóa của trang /ui)
 *       --key <tên ví>[:<tên khóa>][=<quan hệ>][/jwk|/multibase]   thêm khóa (lặp lại được);
 *             quan hệ: auth, assert, invoke, delegate (mặc định auth,assert)
 *       --service <tên>,<type>,<endpoint>[,<endpoint>...]         thêm service (lặp lại được)
 *       --new-did <DID>                       tạo mới với DID tự chọn (mặc định sinh ngẫu nhiên)
 *       --did <DID>                           cập nhật: bắt đầu từ DID Document hiện hành trên mạng
 *       --remove <tên khóa>  --set <tên khóa>=<quan hệ>  --remove-service <tên>   (chỉ dùng khi cập nhật)
 *   did-wallet create <doc.json> [--label x]  tạo DID: gửi yêu cầu, kiểm tra, ký, gửi chữ ký
 *   did-wallet update <doc.json>              cập nhật DID Document
 *   did-wallet deactivate <DID>               vô hiệu hóa DID
 *   did-wallet connect <jobId>                ký cho một thao tác đã khởi tạo ở nơi khác (ví dụ trang /ui)
 *   did-wallet status <jobId>                 trạng thái một thao tác
 *   did-wallet serve [--port 8765]            cầu nối cục bộ cho trang /ui: "Lấy khóa từ ví" hỏi trong cửa sổ này khóa
 *                                             nào được gửi (chỉ khóa công khai); khi /ui gửi thao tác, yêu cầu ký được
 *                                             chuyển sang ví, ví kiểm tra, hỏi xác nhận trong cửa sổ này rồi ký
 *
 * Biến môi trường:
 *   DID_API_URL        địa chỉ Registrar (mặc định http://localhost:8085)
 *   DID_API_KEY        API key do đơn vị vận hành Registrar cấp (bắt buộc với các lệnh gọi Registrar)
 *   DID_WALLET_FILE    tệp ví (mặc định ~/.did-wallet/wallet.json)
 *   DID_WALLET_SECRET  mật khẩu ví (không đặt thì được hỏi khi chạy)
 *   DID_WALLET_PORT    cổng của lệnh serve (mặc định 8765)
 *   DID_UI_ORIGIN      origin của trang /ui được phép gọi ví (mặc định lấy từ DID_API_URL)
 * Cờ chung: --yes (không hỏi xác nhận), --allow-foreign-keys (cho phép khóa không thuộc ví trong DID Document mới)
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { createInterface as createPromiseInterface } from 'node:readline/promises';
import { startServer, defaultOrigins, makeSigner } from './serve.js';
import { openWallet, createKey, listKeys, findKeyByAlias, type Wallet } from './wallet.js';
import { Registrar, RegistrarError, operationFromRecord } from './registrar.js';
import { drive, RefusedToSign, type Outcome } from './flow.js';
import { ed25519Multibase } from './codec.js';
import type { Operation } from './codec.js';
import {
  compose, parseKeyFlag, parseServiceFlag, parseSetFlag, parseRelationships, frag, DID_RE, RELATIONSHIPS,
  type ComposeSpec, type KeyType, type Relationship,
} from './compose.js';

const argv = process.argv.slice(2);
const flags = new Map<string, true | string[]>();
const pos: string[] = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith('--')) {
    const name = a.slice(2);
    if (['yes', 'allow-foreign-keys'].includes(name)) flags.set(name, true);
    else { const v = flags.get(name); flags.set(name, [...(Array.isArray(v) ? v : []), argv[++i] ?? '']); }
  } else pos.push(a);
}
/** Giá trị cuối cùng của một cờ */
const flag = (n: string) => { const v = flags.get(n); return Array.isArray(v) ? v[v.length - 1] : undefined; };
/** Mọi giá trị của một cờ lặp lại được */
const flagAll = (n: string) => { const v = flags.get(n); return Array.isArray(v) ? v : []; };

const WALLET_FILE = process.env.DID_WALLET_FILE || join(homedir(), '.did-wallet', 'wallet.json');
const API_URL = process.env.DID_API_URL || 'http://localhost:8085';

function ask(question: string, hidden = false): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  if (hidden) {
    (rl as any)._writeToOutput = (s: string) => { if (s.includes(question)) process.stdout.write(question); };
  }
  return new Promise((resolve) => rl.question(question, (ans) => { rl.close(); if (hidden) process.stdout.write('\n'); resolve(ans.trim()); }));
}

async function wallet(): Promise<Wallet> {
  const pass = process.env.DID_WALLET_SECRET || (process.stdin.isTTY ? await ask('Mật khẩu ví: ', true) : '');
  return openWallet(WALLET_FILE, pass);
}

async function registrar(): Promise<Registrar> {
  const key = process.env.DID_API_KEY || (process.stdin.isTTY ? await ask('API key của Registrar: ', true) : '');
  return new Registrar({ baseUrl: API_URL, apiKey: key });
}

async function confirm(summary: string[], warnings: string[]): Promise<boolean> {
  console.log('\n----- Nội dung sẽ ký (giải mã từ serializedPayload) -----');
  for (const l of summary) console.log(l);
  for (const w of warnings) console.log(`Cảnh báo: ${w}`);
  console.log('---------------------------------------------------------');
  if (flags.get('yes')) return true;
  if (!process.stdin.isTTY) { console.log('Không có terminal để xác nhận; chạy lại với --yes nếu chắc chắn'); return false; }
  return (await ask('Ký các yêu cầu trên? [y/N] ')).toLowerCase() === 'y';
}

function printOutcome(o: Outcome) {
  if (o.state === 'finished') {
    console.log(`\nHoàn tất. DID: ${o.did}`);
    if (o.metadata?.txHash) console.log(`txHash: ${o.metadata.txHash}  height: ${o.metadata.height ?? ''}`);
  } else if (o.state === 'cancelled') {
    console.log(`\nĐã hủy, chưa ký gì. jobId ${o.jobId} vẫn chờ chữ ký; chạy "connect ${o.jobId}" để tiếp tục.`);
  } else {
    console.log(`\nThất bại (${o.reason}): ${o.description ?? ''}`);
    if (o.jobId) console.log(`jobId: ${o.jobId}`);
    process.exitCode = 1;
  }
}

/** Đọc JSON; chấp nhận cả tệp UTF-16 / có BOM do lệnh ">" của Windows PowerShell 5.1 tạo ra */
function readJson(file: string) {
  const buf = readFileSync(file);
  const text = buf[0] === 0xff && buf[1] === 0xfe ? buf.subarray(2).toString('utf16le') : buf.toString('utf8');
  return JSON.parse(text.replace(/^\uFEFF/, ''));
}
const driveOpts = (extra: object) => ({ confirm, log: (l: string) => console.log(l), allowForeignKeys: !!flags.get('allow-foreign-keys'),
  color: !!process.stdout.isTTY && !process.env.NO_COLOR, ...extra });

const REL_SHORT: Record<Relationship, string> = {
  authentication: 'auth', assertionMethod: 'assert', capabilityInvocation: 'invoke', capabilityDelegation: 'delegate',
};
const REL_MENU = RELATIONSHIPS.map((r, i) => `${i + 1}=${r}`).join('  ');

/** Đọc "1,2" (số trong menu) hoặc "auth,invoke" thành danh sách quan hệ */
function relsFromAnswer(ans: string): Relationship[] {
  const parts = ans.split(',').map((x) => x.trim()).filter(Boolean);
  if (parts.every((p) => /^[1-4]$/.test(p))) return [...new Set(parts.map((p) => RELATIONSHIPS[Number(p) - 1]))];
  return parseRelationships(ans);
}

async function askUntil<T>(question: string, parse: (ans: string) => T): Promise<T> {
  for (;;) {
    try { return parse(await ask(question)); } catch (e: any) { console.log(`  ${e.message}`); }
  }
}

/** Soạn từng bước, giống bảng khóa của trang /ui */
async function composeWizard(w: Wallet, current: any | null): Promise<ComposeSpec> {
  const spec: ComposeSpec = { add: [], remove: [], setRels: {}, addServices: [], removeServices: [] };
  const keys = await listKeys(w);
  console.log(`Quan hệ xác minh: ${REL_MENU}  (nhập số hoặc tên viết tắt auth,assert,invoke,delegate)`);

  if (!current) {
    const d = await askUntil('DID (Enter để sinh ngẫu nhiên): ', (a) => { if (a && !DID_RE.test(a)) throw new Error('DID phải có dạng did:cheqd:testnet:<uuid chữ thường>'); return a; });
    if (d) spec.did = d;
  } else {
    console.log(`\nKhóa hiện hành của ${current.id}:`);
    for (const vm of current.verificationMethod ?? []) {
      const name = frag(vm.id);
      const rels = RELATIONSHIPS.filter((r) => (current[r] ?? []).some((x: any) => frag(typeof x === 'string' ? x : x.id) === name));
      const mine = keys.find((k) => vm.publicKeyJwk?.x === Buffer.from(k.publicKeyHex, 'hex').toString('base64url')
        || vm.publicKeyMultibase === ed25519Multibase(Buffer.from(k.publicKeyHex, 'hex')));
      console.log(`  ${name}  ${vm.type}  [${rels.map((r) => REL_SHORT[r]).join(',')}]  ${mine ? `(trong ví: ${mine.meta?.alias})` : '(không có trong ví)'}`);
      const act = (await ask(`  ${name}: giữ (Enter), gỡ (g), hay đổi quan hệ (nhập số / tên)? `)).toLowerCase();
      if (act === 'g') spec.remove.push(name);
      else if (act) spec.setRels[name] = relsFromAnswer(act);
    }
  }

  console.log('\nKhóa trong ví:');
  keys.forEach((k, i) => console.log(`  ${i + 1}. ${k.meta?.alias ?? k.kid}  ${ed25519Multibase(Buffer.from(k.publicKeyHex, 'hex')).slice(0, 16)}…`));
  const picks = await askUntil(current ? 'Thêm khóa mới (số, cách nhau dấu phẩy; Enter để bỏ qua): ' : 'Chọn khóa (số, cách nhau dấu phẩy): ', (a) => {
    const idx = a.split(',').map((x) => x.trim()).filter(Boolean).map(Number);
    if (idx.some((n) => !Number.isInteger(n) || n < 1 || n > keys.length)) throw new Error(`Chọn số từ 1 đến ${keys.length}`);
    if (!current && !idx.length) throw new Error('Chọn ít nhất một khóa');
    return [...new Set(idx)];
  });
  for (const n of picks) {
    const k = keys[n - 1]; const alias = k.meta?.alias ?? k.kid;
    console.log(`\nKhóa "${alias}":`);
    const name = await ask('  Tên trong DID Document (Enter để tự đặt key-N): ');
    const type: KeyType = (await ask('  Kiểu: 1=JsonWebKey2020 (mặc định), 2=Ed25519VerificationKey2020: ')) === '2' ? 'Ed25519VerificationKey2020' : 'JsonWebKey2020';
    const rels = await askUntil('  Quan hệ [mặc định 1,2]: ', (a) => (a ? relsFromAnswer(a) : ['authentication', 'assertionMethod'] as Relationship[]));
    spec.add.push({ alias, name: name || undefined, type, rels });
  }

  if (current?.service?.length) {
    console.log('\nService hiện hành:');
    for (const s of current.service) {
      const name = frag(s.id);
      if ((await ask(`  ${name} (${s.type}): giữ (Enter) hay gỡ (g)? `)).toLowerCase() === 'g') spec.removeServices.push(name);
    }
  }
  for (;;) {
    const name = await ask('\nThêm service: tên (Enter để bỏ qua): ');
    if (!name) break;
    const type = (await ask('  type [LinkedDomains]: ')) || 'LinkedDomains';
    const eps = (await ask('  serviceEndpoint (nhiều địa chỉ cách nhau dấu phẩy): ')).split(',').map((x) => x.trim()).filter(Boolean);
    spec.addServices.push({ name, type, endpoints: eps });
  }
  return spec;
}

async function main() {
  const [cmd, arg] = pos;
  switch (cmd) {
    case 'keygen': {
      const w = await wallet();
      const alias = flag('alias') ?? `key-${(await listKeys(w)).length + 1}`;
      const k = await createKey(w, alias);
      const raw = Buffer.from(k.publicKeyHex, 'hex');
      console.log(JSON.stringify({ alias, publicKeyHex: k.publicKeyHex,
        publicKeyMultibase: ed25519Multibase(raw),
        publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') } }, null, 2));
      console.log(`Khóa bí mật đã được mã hóa và lưu trong ${WALLET_FILE}`);
      return;
    }
    case 'keys': {
      const w = await wallet();
      for (const k of await listKeys(w)) {
        console.log(`${k.meta?.alias ?? '-'}\t${k.type}\t${ed25519Multibase(Buffer.from(k.publicKeyHex, 'hex'))}\t${k.meta?.createdAt ?? ''}`);
      }
      return;
    }
    case 'template': {
      if (!arg) throw new Error('Cần tên khóa: template <tên> [--did <DID>]');
      const w = await wallet();
      const k = await findKeyByAlias(w, arg);
      if (!k) throw new Error(`Không có khóa ${arg} trong ví`);
      const t = await (await registrar()).template(k.publicKeyHex, flag('did'));
      const json = JSON.stringify(t.didDocument, null, 2);
      if (flag('out')) { writeFileSync(flag('out')!, json + '\n', 'utf8'); console.log(`Đã ghi ${flag('out')} (DID ${t.did})`); }
      else console.log(json);
      if (t.replacedKeys) console.error(`Lưu ý: các khóa hiện hành ${JSON.stringify(t.replacedKeys)} sẽ bị gỡ và cũng phải ký`);
      return;
    }
    case 'compose': {
      const w = await wallet();
      const target = flag('did');
      if (target && !DID_RE.test(target)) throw new Error(`DID không đúng dạng: ${target}`);
      const current = target ? await (await registrar()).currentDocument(target) : null;
      if (target && !current) throw new Error(`Không đọc được ${target} trên mạng`);
      const interactive = !['key', 'service', 'remove', 'set', 'remove-service'].some((n) => flags.has(n));
      let spec: ComposeSpec;
      if (interactive) {
        if (!process.stdin.isTTY) throw new Error('Không có terminal để hỏi; dùng các cờ --key, --service ...');
        spec = await composeWizard(w, current);
      } else {
        spec = {
          did: flag('new-did'),
          add: flagAll('key').map(parseKeyFlag),
          remove: flagAll('remove'),
          setRels: Object.fromEntries(flagAll('set').map(parseSetFlag)),
          addServices: flagAll('service').map(parseServiceFlag),
          removeServices: flagAll('remove-service'),
        };
      }
      const r = compose(spec, await listKeys(w), current);
      for (const l of r.summary) console.log(l);
      if (r.errors.length) throw new Error('DID Document chưa hợp lệ:\n  - ' + r.errors.join('\n  - '));
      const json = JSON.stringify(r.didDocument, null, 2);
      const out = flag('out') ?? (interactive ? (await ask('Ghi vào tệp [doc.json]: ')) || 'doc.json' : undefined);
      if (!out) { console.log(json); return; }
      writeFileSync(out, json + '\n', 'utf8');
      console.log(json);
      console.log(`\nĐã ghi ${out}. Bước tiếp theo: did-wallet ${current ? 'update' : 'create'} ${out}`);
      return;
    }
    case 'create':
    case 'update': {
      if (!arg) throw new Error(`Cần tệp DID Document: ${cmd} <doc.json>`);
      const doc = readJson(arg);
      const [w, reg] = [await wallet(), await registrar()];
      const body: Record<string, unknown> = cmd === 'create'
        ? { did: doc.id, didDocument: doc, options: { network: 'testnet', ...(flag('label') ? { label: flag('label') } : {}) } }
        : { did: doc.id, didDocumentOperation: ['setDidDocument'], didDocument: [doc], options: {} };
      const first = await reg.start(cmd, body);
      printOutcome(await drive(reg, w, cmd, first, driveOpts({ intendedDoc: doc, intendedDid: doc.id })));
      return;
    }
    case 'deactivate': {
      if (!arg) throw new Error('Cần DID: deactivate <DID>');
      const [w, reg] = [await wallet(), await registrar()];
      const first = await reg.start('deactivate', { did: arg, options: {} });
      printOutcome(await drive(reg, w, 'deactivate', first, driveOpts({ intendedDid: arg })));
      return;
    }
    case 'connect': {
      if (!arg) throw new Error('Cần jobId: connect <jobId>');
      const [w, reg] = [await wallet(), await registrar()];
      const operation: Operation = operationFromRecord(await reg.operationOf(arg));
      const first = await reg.continueJob(operation, arg);
      printOutcome(await drive(reg, w, operation, first, driveOpts({})));
      return;
    }
    case 'serve': {
      const w = await wallet();
      const port = Number(flag('port') ?? process.env.DID_WALLET_PORT ?? 8765);
      const origins = (process.env.DID_UI_ORIGIN ?? '').split(',').map((x) => x.trim()).filter(Boolean);
      const allowed = origins.length ? origins : defaultOrigins(API_URL);
      const rl = createPromiseInterface({ input: process.stdin, output: process.stdout, terminal: true });
      // Ctrl+C: đang hỏi thì coi như từ chối; đang chờ thì dừng ví
      let pending: AbortController | null = null;
      rl.on('SIGINT', () => { if (pending) pending.abort(); else { console.log('\nĐã dừng ví.'); process.exit(0); } });
      const askServe = async (q: string, signal: AbortSignal) => {
        const ctl = new AbortController(); pending = ctl;
        const onTimeout = () => ctl.abort(); signal.addEventListener('abort', onTimeout);
        try { return await rl.question(q, { signal: ctl.signal }); }
        catch (e) { if (!signal.aborted) { console.log('\n(Ctrl+C) Coi như từ chối.'); return ''; } throw e; }
        finally { pending = null; signal.removeEventListener('abort', onTimeout); }
      };
      const log = (l: string) => console.log(l);
      // Ký cần gọi Registrar: dùng cùng API key với trang /ui (Registrar gắn jobId với Client đã tạo)
      const key = process.env.DID_API_KEY || (process.stdin.isTTY ? await ask('API key của Registrar (Enter để chỉ dùng chức năng lấy khóa): ', true) : '');
      const sign = key ? makeSigner(new Registrar({ baseUrl: API_URL, apiKey: key }), w, askServe, log, !!flags.get('allow-foreign-keys')) : undefined;
      await startServer({ port, allowedOrigins: allowed, listKeys: () => listKeys(w), ask: askServe, log, sign });
      console.log(`Ví đang chờ trang /ui ở http://127.0.0.1:${port} (chỉ nhận từ ${allowed.join(', ')}). Nhấn Ctrl+C để dừng.`);
      if (!sign) console.log('Chưa có API key: chỉ dùng được "Lấy khóa từ ví"; ký vẫn bằng lệnh connect <jobId>.');
      await new Promise(() => {});   // chạy cho tới khi người dùng dừng
      return;
    }
    case 'status': {
      if (!arg) throw new Error('Cần jobId: status <jobId>');
      console.log(JSON.stringify(await (await registrar()).operationOf(arg), null, 2));
      return;
    }
    default:
      console.log(readFileSync(new URL(import.meta.url)).toString().split('*/')[0].replace(/^#!.*\n\/\*\*\n/, '').replace(/^ \* ?/gm, ''));
  }
}

main().catch((e) => {
  if (e instanceof RefusedToSign) console.error(e.message);
  else if (e instanceof RegistrarError) console.error(`${e.message}${e.body ? ' ' + JSON.stringify(e.body) : ''}`);
  else console.error(`Lỗi: ${e?.message ?? e}`);
  process.exitCode = 1;
});
