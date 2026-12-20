# ttcp-sso-mock

Mock SSO viết bằng **Rust (`axum` + `tokio` + `moka`)** mô phỏng đúng đặc tả **SSO Thanh tra Chính phủ (v1.1 UAT)** và lớp **IBM API Gateway** phục vụ tích hợp cục bộ và kiểm thử hiệu năng (**k6**) mà không cần dựng Keycloak hay IBM ISVA.

## Tính năng chính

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

1. Copy [config.example.yaml](config.example.yaml) sang `/etc/ttcp-sso-mock/config.yaml`, cập nhật `public_base_url`, `issuer` (KHÔNG có `/` cuối), `cookie_secure: true`, `clients[].redirect_uris`, và `logout_allowed_redirect_uris` theo domain thật.
2. **Docker Compose:**
   ```bash
   docker compose up -d --build
   ```
3. **Systemd binary:**
   - Build `--release` trên Linux (`cargo build --release`), copy `target/release/ttcp-sso-mock` vào `/usr/local/bin/ttcp-sso-mock`.
   - Copy [deploy/ttcp-sso-mock.service](deploy/ttcp-sso-mock.service) vào `/etc/systemd/system/`, tạo user `ttcp-sso`, chạy `systemctl enable --now ttcp-sso-mock`.
4. **Nginx HTTPS Reverse Proxy:** tham khảo [deploy/nginx-sso-mock.conf](deploy/nginx-sso-mock.conf).
5. **Kết nối `ttcp-hp3`:** tham khảo biến môi trường trong [.env.ttcp-hp3.example](.env.ttcp-hp3.example).
