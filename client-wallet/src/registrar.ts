/**
 * Gọi DID Registrar qua HTTPS binding của đặc tả DIF DID Registration.
 * Mọi yêu cầu tới điểm cuối được bảo vệ mang header Authorization: Bearer <API key> do đơn vị vận hành
 * Registrar cấp. API key chỉ xác định Client nào đang dùng Registrar; quyền với DID vẫn do chữ ký quyết định.
 */
import type { Operation } from './codec.js';

export interface RegistrarConfig {
  baseUrl: string;   // ví dụ http://localhost:8085 (môi trường thật: https://...)
  apiKey: string;
}

export const ENDPOINT: Record<Operation, string> = {
  create: '/1.0/create?method=cheqd',
  update: '/1.0/update',
  deactivate: '/1.0/deactivate',
};

export class RegistrarError extends Error {
  constructor(public status: number, message: string, public body: any) { super(message); }
}

export class Registrar {
  constructor(private cfg: RegistrarConfig) {
    if (!cfg.apiKey) throw new Error('Thiếu API key: đặt biến môi trường DID_API_KEY (khóa do đơn vị vận hành Registrar cấp)');
    const u = new URL(cfg.baseUrl);
    const local = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(u.hostname);
    // Đặc tả yêu cầu HTTPS (TLS) cho binding từ xa; http chỉ chấp nhận khi chạy trên cùng máy
    if (u.protocol !== 'https:' && !local) throw new Error(`Registrar ở xa phải dùng https://, nhận được ${cfg.baseUrl}`);
  }

  private async call(method: string, path: string, body?: unknown): Promise<{ status: number; body: any }> {
    const res = await fetch(new URL(path, this.cfg.baseUrl), {
      method,
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${this.cfg.apiKey}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let parsed: any = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; }
    if (res.status === 401) {
      const reason = parsed?.didState?.reason ?? parsed?.error?.code ?? 'unauthorized';
      throw new RegistrarError(401, `Registrar từ chối API key (${reason})`, parsed);
    }
    return { status: res.status, body: parsed };
  }

  /** Lần gọi thứ nhất của một thao tác (create/update/deactivate) ở chế độ Client-managed */
  start(operation: Operation, body: Record<string, unknown>) {
    return this.call('POST', ENDPOINT[operation], { ...body, options: { ...(body.options as object ?? {}), clientSecretMode: true } });
  }

  /** Tiếp tục một thao tác: chỉ jobId (lấy lại yêu cầu ký / trạng thái) hoặc jobId kèm signingResponse */
  continueJob(operation: Operation, jobId: string, signingResponse?: Record<string, unknown>) {
    return this.call('POST', ENDPOINT[operation], signingResponse ? { jobId, secret: { signingResponse } } : { jobId });
  }

  /** Thao tác thuộc loại nào (để biết gọi điểm cuối nào khi chỉ có jobId) */
  async operationOf(jobId: string): Promise<any> {
    const r = await this.call('GET', `/api/v1/did-operations/${encodeURIComponent(jobId)}`);
    if (r.status !== 200) throw new RegistrarError(r.status, r.body?.error?.message ?? `Không đọc được thao tác ${jobId}`, r.body);
    return r.body;
  }

  /** DID Document hiện hành trên mạng (để so sánh khi cập nhật / vô hiệu hóa); null nếu chưa có */
  async currentDocument(did: string): Promise<any | null> {
    const r = await this.call('GET', `/api/v1/dids/${encodeURIComponent(did)}`);
    if (r.status === 404) return null;
    if (r.status !== 200) throw new RegistrarError(r.status, r.body?.error?.message ?? `Không đọc được ${did}`, r.body);
    return r.body?.didDocument ?? r.body;
  }

  /** Mẫu DID Document từ điểm cuối hỗ trợ (công khai, chỉ nhận khóa công khai) */
  async template(publicKeyHex: string, did?: string): Promise<any> {
    const q = new URLSearchParams({ publicKeyHex, ...(did ? { did } : {}) });
    const r = await this.call('GET', `/1.0/did-document?${q}`);
    if (r.status !== 200) throw new RegistrarError(r.status, r.body?.error?.message ?? 'Không tạo được mẫu DID Document', r.body);
    return r.body;
  }
}

export const operationFromRecord = (op: any): Operation => {
  const t = String(op?.operationType ?? '').toLowerCase();
  if (t === 'create' || t === 'update' || t === 'deactivate') return t;
  throw new Error(`Loại thao tác không rõ: ${op?.operationType}`);
};
