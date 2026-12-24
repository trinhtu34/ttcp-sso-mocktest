# ttcp-sso-mock

Mock SSO viết bằng **Rust (`axum` + `tokio` + `moka`)** mô phỏng đúng đặc tả **SSO Thanh tra Chính phủ (v1.1 UAT)** và lớp **IBM API Gateway** phục vụ tích hợp cục bộ và kiểm thử hiệu năng (**k6**) mà không cần dựng Keycloak hay IBM ISVA.

## Tính năng chính

- **API tài khoản và tự phục vụ mật khẩu (v0.2.0):** client `ttcp-admin-provisioner`, token `client_credentials`, tạo admin/user, email mời và OTP trong hộp thư thử được bảo vệ, đặt/đổi mật khẩu và lưu bền vững. Xem [hướng dẫn tích hợp và bật chức năng](docs/account-api.md). Chức năng mới chỉ bật khi cấu hình secret riêng; các luồng đăng nhập cũ tiếp tục hoạt động.

- **OIDC / OAuth2 chuẩn TTCP:**
  - Discovery (`/oauth2/sps/oauth/oauth20/metadata/ttcp-oidc-provider` & `.well-known/openid-configuration`): cố tình chỉ công bố `scopes_supported: ["openid"]` như thực tế và không công bố `end_session_endpoint`.
  - JWKS (`.../jwks/ttcp-oidc-provider` và alias `.../jwks/sso-gov` cho cấu hình hiện tại của `ttcp-hp3`), ký `id_token` bằng **RSA-2048 RS256** thật.
  - Authorization Code + **PKCE `S256`**, bắt buộc `state` (`FBTOAU202E`), chặn `prompt=login` (`FBTAUT022E`), so khớp tuyệt đối `redirect_uri` (Web & Mobile custom scheme), `code` sống 300s dùng 1 lần.
  - `access_token` chuỗi đục (opaque), kiểm bằng `POST /introspect` (trả `active: false` nếu dùng credential của client khác).
  - `GET /userinfo` mặc định chỉ trả `{"sub": "..."}` và không bật CORS (hỗ trợ chế độ `extended` trong config để test claim bổ sung).
  - `id_token` trả từ `grant_type=refresh_token` tự động lược bỏ claim hồ sơ (`citizen_pid`, `personal_id`, `name`, `birthdate`, ...) theo đúng mục 6 đặc tả TTCP.
  - WebSEAL `GET /pkmslogout` hủy cookie phiên SSO và chỉ redirect về URL nằm trong `logout_allowed_redirect_uris`.
  - Giả lập IBM API Gateway trên prefix `/ttcp/oauth2/...` với kiểm tra `X-IBM-Client-Id` / `X-IBM-Client-Secret` và tùy chọn `simulate_error_status` (`502`/`503`/`504`) để test fallback.
  - Trang tự phục vụ mật khẩu giả lập: `/mga/sps/authsvc/policy/ttcpPwChange` và `/ttcpPwReset`.
- **Đăng ký tài khoản mới (`/register` & `POST /api/register`):**
  - Nhập `username`, `name`, `birthday` (`YYYY-MM-DD`, chấp nhận alias `birthdate`), `email`, tùy chọn `password` (để trống dùng `Password@123`).
  - Tự động gán giống nhau `username = sub = citizen_pid = personal_id = preferred_username`, `auth_method = "internal"`, `acting_as = "ca_nhan"`.
  - Xem danh sách tài khoản đã đăng ký (không trả `password`) qua `GET /api/users`; lưu bền vững qua `SSO_MOCK_REGISTERED_USERS_PATH` (ví dụ `/var/lib/ttcp-sso-mock/registered-users.json`).
- **Luồng Mobile SSO (Resource Owner Password Credentials + `/userinfo` mở rộng):**
  - Client `ttcp-demo-android` (`allow_password_grant: true`, `userinfo_mode: "extended"`):
    1. Gọi `POST /oauth2/sps/oauth/oauth20/token` với `grant_type=password`, `client_id=ttcp-demo-android`, `username`, `password`, `scope=openid profile email`.
    2. Lấy `access_token` gán vào `providerAccessCode` và `username` vào `providerKey` khi gọi `POST /mobile/v1/auth/sso-login` (`authProvider: "SSO_VNEID"`); backend `ttcp-hp3` gọi `GET /oauth2/sps/oauth/oauth20/userinfo` sẽ nhận được `sub`, `preferred_username`, `name`, `email`, `citizen_pid`, `personal_id`.
  - Tài khoản mẫu sẵn cho Mobile: `admobile` / `Password@123` (`username = sub = preferred_username = citizen_pid = personal_id = "admobile"`), hoặc tự tạo qua `/register`.
- **Sẵn sàng cho performance test (k6):**
  - Toàn bộ code/token/session lưu trong `moka` cache giới hạn dung lượng & tự hết hạn theo TTL.
  - Tự động sinh người dùng giả lập cho tài khoản khớp prefix `perf_<số>` (ví dụ `perf_1`..`perf_10000`, mật khẩu mặc định `PerfTest@123`) ánh xạ ổn định sang số CCCD 12 chữ số (`001090000001`...).

## Chạy ở máy local

```bash
cp config.example.yaml config.yaml
SSO_MOCK_CONFIG=./config.yaml cargo run --release
```

Mở kiểm tra nhanh:
- Discovery: `http://localhost:8090/oauth2/sps/oauth/oauth20/metadata/ttcp-oidc-provider`
- Healthcheck: `http://localhost:8090/healthz`
- Metrics JSON: `http://localhost:8090/metrics`

## Triển khai Linux (Container hoặc Systemd) sau HTTPS Domain

1. **File cấu hình:** Docker Compose mount trực tiếp [config.example.yaml](config.example.yaml) vào `/etc/ttcp-sso-mock/config.yaml` trong container. Khi chạy systemd, copy file mẫu sang `/etc/ttcp-sso-mock/config.yaml`. Cập nhật `clients[].redirect_uris` và `logout_allowed_redirect_uris` theo domain thật; với systemd, đặt thêm `public_base_url`, `issuer` (KHÔNG có `/` cuối) và `cookie_secure: true` trong file cấu hình hoặc biến môi trường.
2. **Docker Compose:**
   ```bash
   docker compose up -d --build
   ```
3. **Systemd binary:**
   - Build `--release` trên Linux (`cargo build --release`), copy `target/release/ttcp-sso-mock` vào `/usr/local/bin/ttcp-sso-mock`.
   - Copy [deploy/ttcp-sso-mock.service](deploy/ttcp-sso-mock.service) vào `/etc/systemd/system/`, tạo user `ttcp-sso`, chạy `systemctl enable --now ttcp-sso-mock`.
4. **Nginx HTTPS Reverse Proxy:** tham khảo [deploy/nginx-sso-mock.conf](deploy/nginx-sso-mock.conf).
5. **Kết nối `ttcp-hp3`:** tham khảo biến môi trường trong [.env.ttcp-hp3.example](.env.ttcp-hp3.example).

### Docker Compose sau Traefik

[docker-compose.yml](docker-compose.yml) đặt `SSO_MOCK_PUBLIC_BASE_URL=https://sso-mock.tpvtech.vn`, `SSO_MOCK_ISSUER=https://sso-mock.tpvtech.vn/oauth2` và `SSO_MOCK_COOKIE_SECURE=true`. Các biến này ghi đè giá trị local trong file YAML. Traefik chuyển tiếp HTTP tới cổng 8090; issuer trong token vẫn là URL HTTPS public.

Khóa ký được lưu tại `/var/lib/ttcp-sso-mock/signing-key.pem` và tài khoản tự đăng ký được lưu tại `/var/lib/ttcp-sso-mock/registered-users.json` (`SSO_MOCK_REGISTERED_USERS_PATH`) trong volume `sso_mock_data` để tái sử dụng khi tạo lại container. Cấu hình tài khoản tĩnh và OAuth client tiếp tục lấy từ `config.example.yaml`; file `config.yaml` ở thư mục host không phải nguồn mount của Compose này.

Trên máy chạy mock, cập nhật và nạp lại Compose:

```bash
git pull --ff-only origin main
docker compose up -d --force-recreate ttcp-sso-mock
curl -fsS http://127.0.0.1:8090/healthz
```

Kết quả healthcheck phải có `issuer` bằng `https://sso-mock.tpvtech.vn/oauth2`. Sau khi tạo lại container, bắt đầu một lượt đăng nhập SSO mới vì authorization code và session của mock được lưu trong RAM.
