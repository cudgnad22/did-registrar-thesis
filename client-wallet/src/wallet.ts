/**
 * Kho khóa của ví, dựng bằng Veramo:
 *   @veramo/key-manager  KeyManager            quản lý khóa (tạo, liệt kê, ký)
 *   @veramo/kms-local    KeyManagementSystem   ký Ed25519 (EdDSA) bằng khóa bí mật cục bộ
 *   @veramo/kms-local    SecretBox             mã hóa khóa bí mật trước khi ghi (xsalsa20-poly1305)
 *   @veramo/data-store-json KeyStoreJson / PrivateKeyStoreJson  lưu thông tin khóa vào một tệp JSON
 *
 * Khóa bí mật chỉ nằm trên máy người dùng, trong tệp ví đã mã hóa; Registrar không bao giờ nhận được.
 * Khóa của SecretBox được dẫn xuất từ mật khẩu ví (DID_WALLET_SECRET) bằng scrypt với salt lưu trong tệp.
 */
import { createAgent, type IKeyManager, type IKey, type TAgent } from '@veramo/core';
import { KeyManager } from '@veramo/key-manager';
import { KeyManagementSystem, SecretBox } from '@veramo/kms-local';
import { KeyStoreJson, PrivateKeyStoreJson, type VeramoJsonCache, type VeramoJsonStore } from '@veramo/data-store-json';
import { scryptSync, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';

const FORMAT = 'did-client-wallet/1';
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

interface WalletFile {
  format: string;
  kdf: { name: 'scrypt'; salt: string; N: number; r: number; p: number };
  check: string;                 // chuỗi mã hóa bằng SecretBox để phát hiện sai mật khẩu
  keys: Record<string, any>;
  privateKeys: Record<string, any>;
}

/** Tệp ví là một VeramoJsonStore: mỗi khi Veramo thay đổi dữ liệu thì ghi lại tệp (ghi tệp tạm rồi đổi tên) */
class FileJsonStore implements VeramoJsonStore {
  keys: Record<string, any>;
  privateKeys: Record<string, any>;
  notifyUpdate: (oldState: VeramoJsonCache, newState: VeramoJsonCache) => Promise<void>;

  constructor(private path: string, private file: WalletFile) {
    this.keys = file.keys;
    this.privateKeys = file.privateKeys;
    this.notifyUpdate = async (_old, next) => this.save(next);
  }

  private save(next: VeramoJsonCache) {
    const privateKeys: Record<string, any> = (next as any).privateKeys ?? {};
    // Chặn ghi khóa bí mật dạng rõ. Khóa Ed25519 dạng rõ của Veramo là 64 byte (seed + khóa công khai) = 128 ký tự hex;
    // bản mã của SecretBox dài hơn (nonce 24 byte + bản mã + MAC 16 byte)
    for (const [alias, k] of Object.entries(privateKeys)) {
      if (typeof k?.privateKeyHex !== 'string' || /^([0-9a-f]{64}){1,2}$/i.test(k.privateKeyHex)) {
        throw new Error(`Từ chối ghi tệp ví: khóa ${alias} chưa được mã hóa`);
      }
    }
    const out: WalletFile = { ...this.file, keys: (next as any).keys ?? {}, privateKeys };
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = this.path + '.tmp';
    writeFileSync(tmp, JSON.stringify(out, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
    try { chmodSync(this.path, 0o600); } catch { /* Windows */ }
  }
}

export type WalletAgent = TAgent<IKeyManager>;

export interface Wallet {
  agent: WalletAgent;
  path: string;
  /** Phần công khai của các khóa (KeyStoreJson); không chứa khóa bí mật */
  publicKeys: () => IKey[];
}

function secretBoxKey(passphrase: string, kdf: WalletFile['kdf']): string {
  return scryptSync(passphrase, Buffer.from(kdf.salt, 'hex'), 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: SCRYPT.maxmem }).toString('hex');
}

/** Mở ví (tạo mới nếu chưa có). Sai mật khẩu thì dừng ngay, không ghi gì. */
export async function openWallet(path: string, passphrase: string): Promise<Wallet> {
  if (!passphrase) throw new Error('Thiếu mật khẩu ví (biến môi trường DID_WALLET_SECRET hoặc nhập khi được hỏi)');
  let file: WalletFile;
  let fresh = false;
  if (existsSync(path)) {
    file = JSON.parse(readFileSync(path, 'utf8'));
    if (file.format !== FORMAT) throw new Error(`${path} không phải tệp ví ${FORMAT}`);
  } else {
    fresh = true;
    file = { format: FORMAT, kdf: { name: 'scrypt', salt: randomBytes(16).toString('hex'), N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p },
      check: '', keys: {}, privateKeys: {} };
  }
  const box = new SecretBox(secretBoxKey(passphrase, file.kdf));
  if (fresh) {
    file.check = await box.encrypt('did-client-wallet');
  } else {
    let ok = false;
    try { ok = (await box.decrypt(file.check)) === 'did-client-wallet'; } catch { ok = false; }
    if (!ok) throw new Error('Sai mật khẩu ví');
  }
  const store = new FileJsonStore(path, file);
  const agent = createAgent<IKeyManager>({
    plugins: [
      new KeyManager({
        store: new KeyStoreJson(store),
        kms: { local: new KeyManagementSystem(new PrivateKeyStoreJson(store, box)) },
      }),
    ],
  });
  return { agent, path, publicKeys: () => Object.values(store.keys).map((k) => ({ ...k })) as IKey[] };
}

/** Sinh khóa Ed25519 mới trong ví. kid của Veramo là khóa công khai dạng hex. */
export async function createKey(w: Wallet, alias: string): Promise<IKey> {
  const existing = await listKeys(w);
  if (existing.some((k) => k.meta?.alias === alias)) throw new Error(`Đã có khóa tên ${alias}`);
  return w.agent.keyManagerCreate({ type: 'Ed25519', kms: 'local', meta: { alias, createdAt: new Date().toISOString() } });
}

/**
 * Liệt kê khóa (chỉ phần công khai, đọc từ KeyStoreJson).
 * Không gọi listKeys của PrivateKeyStoreJson: ở Veramo 7.0.2 hàm này giải mã khóa ngay trên đối tượng
 * đang lưu trong bộ nhớ, lần ghi tệp tiếp theo có thể ghi khóa dạng rõ.
 */
export async function listKeys(w: Wallet): Promise<IKey[]> {
  return w.publicKeys();
}

/** Tìm khóa trong ví theo 32 byte khóa công khai */
export async function findKeyByPublicHex(w: Wallet, publicKeyHex: string): Promise<IKey | undefined> {
  return (await listKeys(w)).find((k) => k.type === 'Ed25519' && k.publicKeyHex.toLowerCase() === publicKeyHex.toLowerCase());
}

export async function findKeyByAlias(w: Wallet, ref: string): Promise<IKey | undefined> {
  return (await listKeys(w)).find((k) => k.meta?.alias === ref || k.kid === ref);
}

/**
 * Ký dữ liệu bằng khóa trong ví qua keyManagerSign (thuật toán EdDSA).
 * Veramo trả chữ ký dạng base64url; Registrar nhận base64 chuẩn nên đổi lại.
 */
export async function signBytes(w: Wallet, key: IKey, data: Uint8Array): Promise<string> {
  const sigB64url = await w.agent.keyManagerSign({
    keyRef: key.kid,
    algorithm: 'EdDSA',
    data: Buffer.from(data).toString('base64'),
    encoding: 'base64',
  });
  return Buffer.from(sigB64url, 'base64url').toString('base64');
}
