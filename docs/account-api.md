# API tài khoản và tự phục vụ mật khẩu TTCP — mock v0.2.0

Mô phỏng hợp đồng trong `huongdantichhop_APItaikhoan_ttcp.docx`. Dùng domain mock của bạn thay cho domain UAT trong tài liệu khi kiểm thử. Luồng OIDC/Web/Mobile và APIGW hiện có được giữ nguyên.

## Bật chức năng trên server Docker Compose

1. Giữ nguyên `config.example.yaml` hiện đang dùng, gồm users, OAuth clients, issuer và redirect URIs.
2. Tạo một secret riêng, ví dụ chạy `openssl rand -hex 32`. Đặt giá trị vào **file `.env` riêng trên server**, không commit:

   ```dotenv
   SSO_MOCK_PROVISIONER_CLIENT_SECRET=<giá trị vừa tạo>
   ```

3. Kéo code rồi build lại binary trong image:

   ```bash
   git pull --ff-only origin main
   docker compose up -d --build ttcp-sso-mock
   curl -fsS http://127.0.0.1:8090/healthz
   ```

Healthcheck trả `version: "0.2.0"` và `account_api_enabled: true`. Nếu secret trống, chức năng mới bị tắt và các luồng cũ vẫn chạy. Chỉ `docker compose restart` không build lại image.

Compose lưu dữ liệu mới ở `/var/lib/ttcp-sso-mock/account-api.json` trong volume `sso_mock_data`, tách biệt với `registered-users.json`. Tài khoản và mật khẩu mới tồn tại qua recreate container. Token, CAPTCHA và OTP đang dùng nằm trong RAM, hết hiệu lực sau restart; bắt đầu lại giao dịch đang làm.

Khi chạy binary/systemd, đặt `SSO_MOCK_PROVISIONER_CLIENT_SECRET` và `SSO_MOCK_ACCOUNT_DATA_PATH` vào môi trường của service. Nếu không đặt đường dẫn riêng nhưng đã cấu hình registered-users path, mock dùng file cùng thư mục với hậu tố `.accounts.json`. Nếu không có cả hai đường dẫn, dữ liệu mới chỉ nằm trong RAM.

## Lấy token dịch vụ

Client riêng: `ttcp-admin-provisioner`, confidential, chỉ có grant `client_credentials` và scope `admin.provision`. Không cần PKCE cho client dịch vụ. Secret này độc lập với client đăng nhập Web/Mobile và cặp header IBM APIGW.

```bash
BASE_URL=https://sso-mock.tpvtech.vn
curl -sS -X POST "$BASE_URL/oauth2/sps/oauth/oauth20/token" \
  -u "ttcp-admin-provisioner:$SSO_MOCK_PROVISIONER_CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&scope=admin.provision'
```

Response gồm `access_token`, `token_type: bearer`, `scope: admin.provision`, `expires_in: 900`. Token opaque, không có ID token hay refresh token. Client gọi nên cache token và xin mới khi còn dưới 60 giây. Introspect/revoke hỗ trợ token này với credential của đúng provisioner client.

## Tạo tài khoản

| Mục | Admin | Người dùng thường |
| --- | --- | --- |
| POST endpoint | `/admin-api/v1/accounts` | `/admin-api/v1/users` |
| Username | `admin.` + samAccount đã chuẩn hóa | samAccount đã chuẩn hóa |
| Tiền tố `admin.` có sẵn | Giữ nguyên một lần | Từ chối |
| Độ dài tên chưa tính tiền tố | 58 | 64 |
| Nhóm trả về | `ttcp-admins` | Mảng rỗng |
| Hạn mật khẩu sau khi đặt | 365 ngày, riêng tài khoản | Không đặt hạn riêng trong mock |

Gửi `Authorization: Bearer <token>` và JSON chỉ gồm ba trường:

```json
{
  "samAccount": "nguyenvana",
  "email": "nguyenvana@example.test",
  "displayName": "Nguyễn Văn A"
}
```

`samAccount` và `email` bắt buộc. Tên chỉ chứa chữ/số ASCII, `.`, `_`, `-`, bắt đầu bằng chữ hoặc số, không kết thúc bằng dấu chấm. Chữ hoa chuyển thành chữ thường. Email tối đa 254 byte, displayName tùy chọn, tối đa 100 ký tự. Bỏ trống displayName thì dùng username. `password` và mọi trường lạ đều bị từ chối.

Thành công trả HTTP 201 với `username`, `email`, `groups`, `passwordSetup: "email_link"`. Không trả mật khẩu. Tài khoản ở trạng thái chờ đặt mật khẩu; các claim `citizen_pid`, `personal_id` và `roles` không được tự sinh. `sub` bằng username.

| HTTP | error | Ý nghĩa |
| --- | --- | --- |
| 400 | `invalid_request` | JSON/trường/tên/email không hợp lệ |
| 401 | `invalid_token` | Thiếu, sai hoặc hết hạn token |
| 403 | `forbidden` | Token người dùng hợp lệ nhưng không thuộc provisioner |
| 409 | `account_exists` | Trùng user YAML, tự đăng ký, synthetic hoặc user đã provision |
| 502 | `mail_failed` | Không gửi được thư thử; không tạo tài khoản |
| 503 | `service_unavailable` | Lỗi dịch vụ giả lập, có request ID |
| 500 | `internal_error` | Lỗi ghi dữ liệu/dịch vụ; có request ID |

Lưu account và thư mời trong cùng một lần ghi snapshot nguyên tử. Khi ghi thất bại, cả hai thay đổi đều không được công bố; có thể sửa lỗi lưu trữ rồi gọi lại. Chỉ hỗ trợ POST trên hai endpoint tạo tài khoản.

## Hộp thư thử

Email không được gửi ra Internet. Mock đưa thư mời và OTP vào hộp thư nội bộ, tương ứng cách UAT dùng mail server thử:

```http
GET /admin-api/v1/mailbox
Authorization: Bearer <provisioner-access-token>
```

Response có `messages`, mỗi thư có người nhận, username, subject, body và `setup_url` hoặc `otp` tùy loại. Endpoint này là **tiện ích riêng của mock**, không phải API SSO production trong tài liệu. Hộp thư giới hạn 1.000 thư gần nhất, được bảo vệ bằng token provisioner; không có đường đọc OTP công khai và không ghi OTP/token/mật khẩu ra log.

## Đặt/quên mật khẩu

1. Mở `setup_url` trong thư mời, hoặc `/mga/sps/authsvc/policy/ttcpPwReset`.
2. Nhập **username**, không phải email, và CAPTCHA thử nghiệm.
3. Đọc OTP sáu số trong hộp thư thử.
4. Nhập OTP, mật khẩu mới, xác nhận và CAPTCHA mới.
5. Quay lại ứng dụng và bắt đầu đăng nhập SSO mới.

OTP hết hạn sau 10 phút, chỉ dùng một lần, tối đa 5 lần nhập sai; yêu cầu mã mới có thời gian chờ 60 giây. Mã mới thay thế mã cũ. CAPTCHA là phép cộng để kiểm thử form, không phải CAPTCHA chống bot cấp production. Biểu mẫu có cookie HttpOnly/SameSite và mã giao dịch dùng một lần.

## Đổi mật khẩu

Mở `/mga/sps/authsvc/policy/ttcpPwChange`, nhập username, mật khẩu hiện tại, mật khẩu mới, xác nhận và CAPTCHA. Mật khẩu mới phải khác mật khẩu hiện tại. Thông báo sai username/mật khẩu hiện tại được gộp chung. Lỗi CAPTCHA và xác nhận mật khẩu hiển thị trên trang.

Chính sách của **mock** cho mật khẩu mới là 12–128 ký tự, không có ký tự điều khiển. Tài liệu không nêu chi tiết chính sách mật khẩu production. Password mới được lưu bằng Argon2; user YAML/registered-users cũ không bị viết lại. Password override mới vẫn được dùng khi tắt API provision sau này.

Đổi/đặt lại mật khẩu vô hiệu hóa code, access/refresh token và cookie phiên SSO của user đó trong mock. Mật khẩu cũ không đăng nhập được nữa. Các user cũ chưa đổi mật khẩu tiếp tục dùng cấu hình như trước.

## Đăng nhập admin và tương thích

Admin đã đặt mật khẩu đăng nhập bằng Authorization Code + PKCE qua client Web/Mobile hiện có. Khi bật account API mode, grant `password` bị từ chối với tên `admin.*`, và public registration không được dùng tiền tố này. User provision mới không dùng được quick-login; user thường vẫn dùng được các luồng OIDC/mobile cũ sau khi đặt mật khẩu.

Client `ttcp-admin-provisioner` không dùng để đăng nhập người dùng. Không tự chuyển nhóm `ttcp-admins` thành quyền nghiệp vụ HP4. Tài liệu không có API khóa/xóa SSO nên mock không bổ sung thao tác đó.

## Giả lập lỗi để kiểm thử client

Có thể thêm block sau vào YAML hiện có; đây là **fragment**, không thay thế toàn bộ config:

```yaml
account_api:
  simulate_mail_failure: false # true -> 502, không tạo user hay thư mời
  simulate_error_status: null # 500 hoặc 503 -> error có request_id
```

Secret vẫn lấy từ môi trường như hướng dẫn trên. Không đưa secret vào YAML được commit. Postman collection mới nằm tại `postman/ttcp-account-api.postman_collection.json`; nhập `baseUrl` và `provisionerSecret` riêng trên máy chạy Postman.

## Kiểm thử và dependency

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Giữ các kiểm thử OIDC, PKCE, mobile password grant, refresh, introspection, revoke, logout, synthetic users, registration và APIGW. Thêm các ca API, lỗi và vòng đời mật khẩu mới. Native `cargo audit` còn báo advisory có sẵn `RUSTSEC-2023-0071` của `rsa 0.9.10`; thay đổi này không sửa hay bỏ qua advisory đó.
