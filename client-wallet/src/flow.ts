/**
 * Vòng xử lý một thao tác ở chế độ Client-managed theo đặc tả DID Registration:
 *   phản hồi state=action/signPayload -> kiểm tra -> người dùng xác nhận -> ví ký -> gửi jobId + secret.signingResponse
 *   state=wait -> gọi lại với jobId;  state=finished|failed -> kết thúc.
 */
import { createPublicKey, verify } from 'node:crypto';
import type { Operation } from './codec.js';
import type { Registrar } from './registrar.js';
import { signBytes, type Wallet } from './wallet.js';
import { reviewSigningRequest } from './verify.js';

export interface DriveOptions {
  intendedDoc?: any;
  intendedDid?: string;
  allowForeignKeys?: boolean;
  color?: boolean;
  confirm: (summary: string[], warnings: string[]) => Promise<boolean>;
  log: (line: string) => void;
  waitMs?: number;
}

export interface Outcome {
  state: 'finished' | 'failed' | 'cancelled';
  jobId: string | null;
  did?: string;
  reason?: string;
  description?: string;
  metadata?: any;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class RefusedToSign extends Error {
  constructor(public errors: string[], public checks: string[] = []) {
    super((checks.length ? checks.join('\n') + '\n' : '') + 'Ví từ chối ký:\n  - ' + errors.join('\n  - '));
  }
}

export async function drive(reg: Registrar, wallet: Wallet, operation: Operation,
                            first: { status: number; body: any }, opt: DriveOptions): Promise<Outcome> {
  let resp = first;
  let signedOnce = false;
  for (let round = 0; round < 60; round++) {
    const body = resp.body;
    const st = body?.didState;
    if (!st) throw new Error(`Phản hồi không đúng định dạng DID Registration (HTTP ${resp.status}): ${JSON.stringify(body)}`);
    const jobId: string | null = body.jobId ?? null;

    if (st.state === 'finished') return { state: 'finished', jobId, did: st.did, metadata: body.didRegistrationMetadata };
    if (st.state === 'failed') return { state: 'failed', jobId, did: st.did, reason: st.reason, description: st.description, metadata: body.didRegistrationMetadata };
    if (!jobId) throw new Error(`Phản hồi state=${st.state} nhưng không có jobId`);
    if (st.state === 'wait') {
      opt.log(`Registrar đang chờ mạng xác nhận giao dịch (jobId ${jobId})...`);
      await sleep(opt.waitMs ?? 2000);
      resp = await reg.continueJob(operation, jobId);
      continue;
    }
    if (st.state !== 'action') throw new Error(`state không hỗ trợ: ${st.state}`);

    if (signedOnce) {
      // Registrar trả lại yêu cầu ký sau khi đã nhận chữ ký: chữ ký bị từ chối, không ký lại tự động
      return { state: 'failed', jobId, did: st.did, reason: st.reason ?? 'signatureRejected',
        description: st.description ?? 'Registrar không chấp nhận chữ ký', metadata: body.didRegistrationMetadata };
    }

    const did: string = st.did ?? opt.intendedDid;
    const currentDoc = operation === 'create' ? null : await reg.currentDocument(did);
    const review = reviewSigningRequest({
      operation, didState: st, walletKeys: wallet.publicKeys(), currentDoc,
      intendedDoc: opt.intendedDoc, intendedDid: opt.intendedDid, allowForeignKeys: opt.allowForeignKeys, color: opt.color,
    });
    if (!review.ok) throw new RefusedToSign(review.errors, review.checks);
    if (!(await opt.confirm(review.summary, review.warnings))) return { state: 'cancelled', jobId, did };

    const signingResponse: Record<string, unknown> = {};
    for (const t of review.tasks) {
      const signature = await signBytes(wallet, t.key, review.bytes!);
      // tự kiểm tra chữ ký trước khi gửi
      const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(t.key.publicKeyHex, 'hex').toString('base64url') }, format: 'jwk' });
      if (!verify(null, review.bytes!, pub, Buffer.from(signature, 'base64'))) throw new Error(`Chữ ký của ${t.kid} không tự kiểm tra được`);
      signingResponse[t.requestId] = { kid: t.kid, alg: 'EdDSA', signature };
      opt.log(`Đã ký ${t.requestId} bằng khóa "${t.key.meta?.alias ?? t.key.kid}"`);
    }
    signedOnce = true;
    resp = await reg.continueJob(operation, jobId, signingResponse);
  }
  throw new Error('Quá số lần chờ, kiểm tra lại bằng lệnh status <jobId>');
}
