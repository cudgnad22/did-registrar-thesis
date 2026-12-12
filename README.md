# DID Registrar cho did:cheqd

Mã nguồn đồ án tốt nghiệp **"Xây dựng ứng dụng đăng ký định danh phi tập trung (DID Registration) cho hạ tầng khóa công khai phi tập trung"**, Học viện Kỹ thuật Mật mã.

Ứng dụng hiện thực đặc tả DIF DID Registration cho phương thức did:cheqd: tạo, cập nhật và vô hiệu hóa DID ở hai chế độ quản lý khóa:
- **Client-managed Secret**: người dùng giữ khóa trong ví did-wallet; ví kiểm tra dữ liệu cần ký rồi mới ký.
- **Internal Secret**: Registrar sinh và giữ khóa, mã hóa bằng AES-256-GCM, chỉ dùng khi yêu cầu kèm đúng mã quản lý.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `did-registration/` | Phần điều phối (Java, Spring Boot), trang giao diện `/ui` |
| `cheqd-module/` | Module did:cheqd (TypeScript, cheqd SDK 5.5.1) |
| `client-wallet/` | Ví did-wallet (TypeScript, Veramo) |
| `infra-localnet/` | Cấu hình mạng cheqd cục bộ (4 validator, 1 seed, 1 observer) |
| `did-cli/`, `tools/` | Công cụ dòng lệnh và tiện ích thử nghiệm |

Mỗi thư mục có README riêng với hướng dẫn chi tiết.

## Thứ tự chạy

1. **Mạng cheqd cục bộ**: xem `infra-localnet/README.md`.
2. **PostgreSQL**: `cd did-registration && docker compose up -d`
3. **Module did:cheqd**: `cd cheqd-module && cp .env.example .env` (điền mnemonic tài khoản trả phí), rồi `npm install && npm run dev`
4. **Phần điều phối**: đặt biến môi trường, rồi `cd did-registration && ./mvnw spring-boot:run`. Giao diện tại `http://localhost:8085/ui`.
5. **Ví did-wallet** (chế độ Client-managed): `cd client-wallet && npm install && npm run build && node dist/src/cli.js serve`

## Biến môi trường

| Biến | Dùng cho |
|---|---|
| `DB_PASSWORD` | Mật khẩu PostgreSQL |
| `REGISTRAR_API_KEYS` | Danh sách Client: `tên:sha256hex(api-key)` |
| `REGISTRAR_MASTER_KEY` | Khóa chủ của chế độ Internal Secret (Base64 của 32 byte) |
| `DID_API_KEY` | API key phía ví did-wallet |
| `FEE_PAYER_MNEMONIC` | Tài khoản trả phí của module did:cheqd (trong `cheqd-module/.env`) |

> Không đưa giá trị thật của các biến trên lên repo.
