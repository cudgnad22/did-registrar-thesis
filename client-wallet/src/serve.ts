/**
 * Cầu nối cục bộ giữa trang /ui và ví (lệnh did-wallet serve).
 *
 * Ví lắng nghe ở 127.0.0.1 (không nhận kết nối từ máy khác) và chỉ trả lời trình duyệt đang mở đúng
 * origin của Registrar (kiểm tra header Origin + CORS). Mọi yêu cầu đều phải được người dùng chấp nhận
 * ngay trong cửa sổ dòng lệnh của ví; trang /ui không bao giờ nhận được khóa bí mật.
 *
 *   GET  /status        ví có đang chạy không (để trang /ui hiện nút)
 *   POST /keys/request  trang /ui xin khóa công khai; người dùng chọn khóa nào được gửi trong cửa sổ ví
 *   POST /sign          trang /ui chuyển jobId của thao tác đang chờ ký; ví TỰ lấy yêu cầu ký từ Registrar (không tin
 *                       nội dung do trang gửi), kiểm tra, hỏi xác nhận trong cửa sổ ví, ký và gửi signingResponse
 */
import http from 'node:http';
import type { IKey } from '@veramo/core';
import { ed25519Multibase } from './codec.js';
import type { Registrar } from './registrar.js';
import { RegistrarError, operationFromRecord } from './registrar.js';
import { drive, RefusedToSign, type Outcome } from './flow.js';
import type { Wallet } from './wallet.js';

export interface PublicKeyInfo {
  alias: string;
  publicKeyHex: string;
  publicKeyMultibase: string;
  publicKeyJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
}

export interface ServeOptions {
  port: number;
  allowedOrigins: string[];
  listKeys: () => Promise<IKey[]>;
  /** Hỏi người dùng trong cửa sổ ví; signal hủy câu hỏi khi hết thời gian */
  ask: (question: string, signal: AbortSignal) => Promise<string>;
  log: (line: string) => void;
  timeoutMs?: number;
  /** Ký cho một jobId (lệnh serve tạo từ Registrar + ví); không có thì /sign trả lỗi */
  sign?: (jobId: string, signal: AbortSignal) => Promise<Outcome>;
  signTimeoutMs?: number;
}

/** Ký cho jobId: cùng luồng với lệnh "connect <jobId>", nhưng hỏi xác nhận trong cửa sổ của lệnh serve */
export function makeSigner(reg: Registrar, wallet: Wallet, ask: ServeOptions['ask'], log: (l: string) => void, allowForeignKeys = false) {
  return async (jobId: string, signal: AbortSignal): Promise<Outcome> => {
    const operation = operationFromRecord(await reg.operationOf(jobId));
    const first = await reg.continueJob(operation, jobId);
    return drive(reg, wallet, operation, first, {
      allowForeignKeys, log, color: !!process.stdout.isTTY && !process.env.NO_COLOR,
      confirm: async (summary, warnings) => {
        log('');
        log(`----- Yêu cầu ký từ trang /ui (jobId ${jobId}); nội dung giải mã từ serializedPayload -----`);
        for (const l of summary) log(l);
        for (const w of warnings) log(`Cảnh báo: ${w}`);
        log('------------------------------------------------------------------------------------');
        return (await ask('Ký các yêu cầu trên? [y/N] ', signal)).trim().toLowerCase() === 'y';
      },
    });
  };
}

export const toPublicInfo = (k: IKey): PublicKeyInfo => {
  const raw = Buffer.from(k.publicKeyHex, 'hex');
  return {
    alias: String(k.meta?.alias ?? k.kid),
    publicKeyHex: k.publicKeyHex,
    publicKeyMultibase: ed25519Multibase(raw),
    publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') },
  };
};

/** Origin mặc định từ địa chỉ Registrar; localhost và 127.0.0.1 coi là một */
export function defaultOrigins(apiUrl: string): string[] {
  const u = new URL(apiUrl);
  const out = new Set([u.origin]);
  const port = u.port ? `:${u.port}` : '';
  if (u.hostname === 'localhost') out.add(`${u.protocol}//127.0.0.1${port}`);
  if (u.hostname === '127.0.0.1') out.add(`${u.protocol}//localhost${port}`);
  return [...out];
}

/** "1,3" -> chỉ số 0-based; ném lỗi nếu sai */
export function parseSelection(ans: string, count: number): number[] {
  const parts = ans.split(',').map((x) => x.trim()).filter(Boolean);
  const idx = parts.map(Number);
  if (idx.some((n) => !Number.isInteger(n) || n < 1 || n > count)) throw new Error(`Chọn số từ 1 đến ${count}, cách nhau dấu phẩy`);
  return [...new Set(idx)].map((n) => n - 1);
}

export function startServer(opt: ServeOptions): Promise<http.Server> {
  let busy = false;
  const timeoutMs = opt.timeoutMs ?? 120_000;

  const cors = (req: http.IncomingMessage, res: http.ServerResponse): boolean => {
    const origin = req.headers.origin;
    if (!origin || !opt.allowedOrigins.includes(origin)) return false;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    return true;
  };
  const json = (res: http.ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  const fail = (res: http.ServerResponse, status: number, code: string, message: string) => json(res, status, { error: { code, message } });

  const server = http.createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    const allowed = cors(req, res);
    if (!allowed) {
      opt.log(`Từ chối yêu cầu ${req.method} ${path} từ origin ${req.headers.origin ?? '(không có)'}`);
      return fail(res, 403, 'originNotAllowed', 'Ví chỉ trả lời trang /ui của Registrar đã cấu hình');
    }
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('Access-Control-Max-Age', '600');
      if (req.headers['access-control-request-private-network']) res.setHeader('Access-Control-Allow-Private-Network', 'true');
      res.writeHead(204); return res.end();
    }
    if (req.method === 'GET' && path === '/status') return json(res, 200, { wallet: 'did-wallet', busy, canSign: !!opt.sign });

    if (req.method === 'POST' && path === '/keys/request') {
      let raw = '';
      for await (const chunk of req) { raw += chunk; if (raw.length > 16_384) return fail(res, 413, 'tooLarge', 'Yêu cầu quá lớn'); }
      let body: any = {};
      try { body = raw ? JSON.parse(raw) : {}; } catch { return fail(res, 400, 'invalidJson', 'Thân yêu cầu không phải JSON'); }
      if (busy) return fail(res, 409, 'busy', 'Ví đang chờ bạn trả lời một yêu cầu khác');
      const keys = await opt.listKeys();
      if (!keys.length) return fail(res, 404, 'noKeys', 'Ví chưa có khóa nào; chạy did-wallet keygen trước');

      busy = true;
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), timeoutMs);
      req.on('close', () => { if (!res.writableEnded) ctl.abort(); });   // trang /ui đóng hoặc hủy
      try {
        const op = typeof body.operation === 'string' ? body.operation.slice(0, 20) : '';
        const did = typeof body.did === 'string' ? body.did.slice(0, 120) : '';
        opt.log('');
        opt.log(`Trang ${req.headers.origin} xin khóa công khai${op ? ` cho thao tác ${op}` : ''}${did ? ` (${did})` : ''}.`);
        opt.log('Chỉ khóa CÔNG KHAI được gửi; khóa bí mật không rời ví.');
        keys.forEach((k, i) => opt.log(`  ${i + 1}. ${toPublicInfo(k).alias}  ${toPublicInfo(k).publicKeyMultibase.slice(0, 20)}…  ${k.meta?.createdAt ?? ''}`));
        let picked: number[] | null = null;
        while (picked === null) {
          const ans = await opt.ask('Chọn khóa gửi sang (số, cách nhau dấu phẩy; Enter để từ chối): ', ctl.signal);
          if (!ans.trim()) { picked = []; break; }
          try { picked = parseSelection(ans, keys.length); } catch (e: any) { opt.log(`  ${e.message}`); }
        }
        if (!picked.length) { opt.log('Đã từ chối, không gửi khóa nào.'); return fail(res, 403, 'rejected', 'Người dùng từ chối trong ví'); }
        const out = picked.map((i) => toPublicInfo(keys[i]));
        opt.log(`Đã gửi ${out.length} khóa công khai: ${out.map((k) => k.alias).join(', ')}`);
        return json(res, 200, { keys: out });
      } catch (e: any) {
        if (ctl.signal.aborted) {
          opt.log('Hết thời gian chờ hoặc trang /ui đã hủy, không gửi khóa nào.');
          return res.writableEnded ? undefined : fail(res, 408, 'timeout', 'Hết thời gian chờ người dùng chọn khóa trong ví');
        }
        throw e;
      } finally { clearTimeout(timer); busy = false; }
    }
    if (req.method === 'POST' && path === '/sign') {
      let raw = '';
      for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return fail(res, 413, 'tooLarge', 'Yêu cầu quá lớn'); }
      let body: any = {};
      try { body = raw ? JSON.parse(raw) : {}; } catch { return fail(res, 400, 'invalidJson', 'Thân yêu cầu không phải JSON'); }
      const jobId = typeof body.jobId === 'string' ? body.jobId.trim() : '';
      if (!/^[A-Za-z0-9-]{1,100}$/.test(jobId)) return fail(res, 400, 'invalidJobId', 'jobId không hợp lệ');
      if (!opt.sign) return fail(res, 503, 'noRegistrar', 'Ví chưa cấu hình DID_API_KEY nên không gọi được Registrar');
      if (busy) return fail(res, 409, 'busy', 'Ví đang chờ bạn trả lời một yêu cầu khác');
      busy = true;
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), opt.signTimeoutMs ?? 300_000);
      try {
        opt.log('');
        opt.log(`Trang ${req.headers.origin} chuyển thao tác ${jobId} sang ví để ký. Ví tự lấy yêu cầu ký từ Registrar và kiểm tra.`);
        const o = await opt.sign(jobId, ctl.signal);
        opt.log(o.state === 'finished' ? `Hoàn tất: ${o.did}` : o.state === 'cancelled' ? 'Bạn không ký, thao tác vẫn chờ chữ ký.' : `Thất bại (${o.reason}): ${o.description ?? ''}`);
        return json(res, 200, o);
      } catch (e: any) {
        if (e instanceof RefusedToSign) { opt.log(e.message); return json(res, 422, { error: { code: 'refusedToSign', message: 'Ví từ chối ký vì dữ liệu cần ký không khớp', errors: e.errors } }); }
        if (ctl.signal.aborted) { opt.log('Hết thời gian chờ xác nhận, không ký.'); return fail(res, 408, 'timeout', 'Hết thời gian chờ xác nhận trong ví'); }
        if (e instanceof RegistrarError) { opt.log(e.message); return fail(res, 502, 'registrarError', e.message); }
        opt.log(`Lỗi: ${e?.message ?? e}`); return fail(res, 500, 'walletError', String(e?.message ?? e));
      } finally { clearTimeout(timer); busy = false; }
    }
    return fail(res, 404, 'notFound', 'Không có điểm cuối này');
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(opt.port, '127.0.0.1', () => resolve(server));
  });
}
