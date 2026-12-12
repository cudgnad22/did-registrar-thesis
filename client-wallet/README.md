# did-wallet: ví phía Client cho chế độ Client-managed

Ví dòng lệnh dựng trên thư viện Veramo 7.0.2 (`@veramo/key-manager`, `@veramo/kms-local`, `@veramo/data-store-json`).
Ví nhận yêu cầu ký (`didState.action = signPayload`) từ DID Registrar, kiểm tra nội dung, hỏi người dùng xác nhận,
ký Ed25519 trên máy người dùng rồi gửi lại `jobId` kèm `secret.signingResponse`. Khóa bí mật không rời khỏi máy.

## Cài đặt

```bash
cd client-wallet
npm install
npm test          # biên dịch và chạy kiểm thử với Registrar GIẢ LẬP trong tiến trình
```

Cần Node.js 22 trở lên.

## Cấu hình

| Biến | Ý nghĩa |
|---|---|
| `DID_API_URL` | Địa chỉ Registrar, mặc định `http://localhost:8085`. Registrar ở máy khác bắt buộc `https://` |
| `DID_API_KEY` | API key do đơn vị vận hành Registrar cấp. Không đặt thì ví hỏi khi chạy |
| `DID_WALLET_FILE` | Tệp ví, mặc định `~/.did-wallet/wallet.json` |
| `DID_WALLET_SECRET` | Mật khẩu ví. Không đặt thì ví hỏi khi chạy |

Không đưa tệp ví, mật khẩu ví hay API key vào git hoặc vào ảnh chụp màn hình.

## Lệnh

```bash
node dist/src/cli.js keygen --alias k1                 # sinh khóa Ed25519
node dist/src/cli.js keys                              # liệt kê khóa
node dist/src/cli.js template k1 --out doc.json       # mẫu DID Document cho DID mới
node dist/src/cli.js create doc.json                   # tạo DID
node dist/src/cli.js template k2 --did <DID> --out new.json
node dist/src/cli.js update new.json                   # thay khóa k1 -> k2 (ký bằng cả hai khóa)
node dist/src/cli.js deactivate <DID>                  # vô hiệu hóa
node dist/src/cli.js connect <jobId>                   # ký cho thao tác khởi tạo từ trang /ui
node dist/src/cli.js status <jobId>
```

## Soạn DID Document nhiều khóa (`compose`)

Giống bảng khóa của trang /ui: chọn nhiều khóa trong ví, mỗi khóa một tên, kiểu (`JsonWebKey2020` hoặc
`Ed25519VerificationKey2020`) và các quan hệ xác minh `authentication`, `assertionMethod`, `capabilityInvocation`,
`capabilityDelegation`; thêm hoặc gỡ service. `keyAgreement` chưa hỗ trợ (cần khóa X25519).

```bash
node dist/src/cli.js compose                                   # hỏi từng bước
node dist/src/cli.js compose --key k1=auth,assert --key k2:sign=invoke,delegate/multibase \
     --service web,LinkedDomains,https://example.org --out doc.json
node dist/src/cli.js create doc.json

# cập nhật: bắt đầu từ DID Document hiện hành
node dist/src/cli.js compose --did <DID>                       # hỏi: giữ / gỡ / đổi quan hệ từng khóa, thêm khóa, service
node dist/src/cli.js compose --did <DID> --set key-1=auth,assert,delegate --remove sign --key k3=assert --out new.json
node dist/src/cli.js update new.json
```

Quy tắc kiểm tra giống trang /ui: có ít nhất một khóa `authentication`, mỗi khóa ít nhất một quan hệ, tên khóa chỉ gồm
chữ, số và `. _ ~ -`, không trùng tên, không dùng một khóa công khai hai lần; khi cập nhật, khóa mới phải dùng tên mới
(không hỗ trợ đổi khóa giữ nguyên id) và phải có thay đổi so với bản hiện hành.

## Lấy khóa từ ví trên trang /ui (`serve`)

```bash
node dist/src/cli.js serve              # lắng nghe ở 127.0.0.1:8765, giữ cửa sổ này mở
```

Trên trang /ui (chế độ Client-managed), bấm **Lấy khóa từ ví** ở bảng khóa. Cửa sổ ví liệt kê các khóa và hỏi khóa nào
được gửi (nhập số, cách nhau dấu phẩy; Enter để từ chối). Trang chỉ nhận khóa CÔNG KHAI và tự điền vào bảng khóa.
Ví chỉ trả lời trình duyệt đang mở đúng origin của Registrar (mặc định lấy từ `DID_API_URL`, đổi bằng `DID_UI_ORIGIN`);
cổng đổi bằng `--port` hoặc `DID_WALLET_PORT`.

Khi khởi động, `serve` hỏi API key (hoặc đọc `DID_API_KEY`), phải trùng với API key đã nhập trên trang /ui. Khi đó, sau lần gọi
thứ nhất của một thao tác Client-managed, trang /ui tự chuyển `jobId` sang ví (hoặc bấm **Gửi sang ví**). Ví tự lấy yêu cầu
ký từ Registrar, kiểm tra như lệnh `connect`, hiện nội dung sẽ ký và hỏi `[y/N]` trong cửa sổ `serve`, ký rồi gửi
`signingResponse`; trang /ui tự gọi lại Registrar và hiện kết quả.

`connect` chỉ dùng được khi trang /ui và ví dùng cùng một API key, vì Registrar gắn mỗi `jobId` với Client đã tạo ra nó.

## Ví kiểm tra gì trước khi ký

1. `serializedPayload` giải mã được thành đúng một thông điệp protobuf `MsgCreateDidDocPayload` / `MsgUpdateDidDocPayload` /
   `MsgDeactivateDidDocPayload` của cheqd; mã hóa lại phải ra y nguyên các byte (không có dữ liệu giấu thêm).
2. Bản JSON `payload` mà Registrar gửi kèm, và DID Document người dùng đã soạn (với `create`/`update`), khi mã hóa lại
   theo quy tắc của `@cheqd/sdk` 5.5.1 phải trùng từng byte với `serializedPayload`.
3. DID trong dữ liệu cần ký trùng DID của thao tác; mọi `signingRequest` dùng `alg = EdDSA` và cùng một dữ liệu.
4. Danh sách `kid` được yêu cầu ký đúng như ví tự tính theo quy tắc của did:cheqd.
5. Ví giữ khóa bí mật của mọi `kid`; DID Document mới không có khóa lạ (trừ khi chạy với `--allow-foreign-keys`).

Nội dung hiển thị để người dùng xác nhận được dựng từ chính các byte sẽ ký, không lấy từ bản JSON Registrar khai.

## Lưu khóa

Khóa bí mật được `SecretBox` của `@veramo/kms-local` mã hóa trước khi ghi vào tệp ví. Khóa của `SecretBox` được dẫn
xuất từ mật khẩu ví bằng scrypt với salt ngẫu nhiên lưu trong tệp. Sai mật khẩu thì ví dừng ngay, không ghi gì.
Ví không gọi `PrivateKeyStoreJson.listKeys` của Veramo 7.0.2 vì hàm này giải mã khóa ngay trên đối tượng đang lưu
trong bộ nhớ; trước mỗi lần ghi, ví kiểm tra lại để không bao giờ ghi khóa dạng rõ.
