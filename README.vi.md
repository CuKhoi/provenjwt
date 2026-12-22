<div align="center">

# provenjwt

**Bộ kiểm tra JWT có các quy tắc bảo mật là định lý, không chỉ là test.**

HS256 · JWS dạng compact · viết bằng [Rattle](https://github.com/anthropics/rattle), chứng minh được AnTT kiểm tra

[English](README.md)

</div>

> [!WARNING]
> **Bản thử nghiệm nghiên cứu, chưa dùng cho production.** Chứng minh đã được máy kiểm tra, nhưng chưa có ai ngoài dự án đọc lại đặc tả và code. Bản thân Rattle cũng là bản research preview và có [lỗ hổng đã biết](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

## Vì sao làm dự án này

Năm 2026 có hàng loạt CVE JWT cùng một nguyên nhân. Thư viện tin vào trường `alg` trong header để chọn cách kiểm tra chữ ký, mà header là phần **do kẻ tấn công viết**.

| CVE | Thư viện | Lỗi |
|---|---|---|
| CVE-2026-22817 | Hono | Nhầm thuật toán do mặc định không an toàn |
| CVE-2026-44699 | libjwt | JWK RSA không có `alg` → HMAC chạy với khóa 0 byte → giả được token |
| CVE-2026-48526 | PyJWT | Dùng JWK công khai làm khóa bí mật HMAC |
| CVE-2026-25537 | jsonwebtoken (Rust) | `exp`/`nbf` sai kiểu JSON → bước kiểm tra bị bỏ qua |
| CVE-2026-5430 | WSO2 | Chấp nhận thuật toán nằm ngoài danh sách cấu hình |

Ngoài ra còn các biến thể `"alg": "nOnE"`, `"NONE"`, lọt qua những bộ lọc so sánh phân biệt hoa thường.

Mỗi lỗi trên được vá bằng một bản sửa kèm một test. provenjwt làm khác: quy tắc được viết một lần thành đặc tả ngắn, rồi trình biên dịch **chứng minh** code tuân theo đặc tả với **mọi** chuỗi đầu vào.

## Đã chứng minh những gì

`verify` được chứng minh bằng đúng đặc tả [`verify_spec`](crates/spec/specs/Lib.antt) với mọi token, mọi cấu hình, mọi thời điểm. Các định lý dưới đây suy ra từ đó; phát biểu chính xác nằm ở [`Statements.antt`](crates/theorems/specs/Statements.antt).

1. **Máy chủ quyết định thuật toán.** Nếu trả `Ok`, `alg` trong header phải nằm trong `config.allowed_algs` (so từng byte). Header không bao giờ đổi được thuật toán thật sự dùng.
2. **Không bao giờ nhận `none`**, dù viết hoa thường kiểu gì. Token có chữ ký rỗng luôn bị từ chối.
3. **Khóa dài ít nhất 32 byte** (RFC 7518 §3.2), và khóa dùng để kiểm tra đúng là `config.key`.
4. **Chữ ký đúng**: bằng HMAC-SHA256 của đúng các byte `header.payload` trong token.
5. **Claims không bao giờ bị "bỏ qua"**: `exp`/`nbf` có mặt mà không phải số nguyên JSON thì từ chối. Nếu bật `require_exp`, token không có `exp` cũng bị từ chối. Nếu trả `Ok` thì `now < exp + leeway` và `nbf ≤ now + leeway`.
6. **Đúng bằng đặc tả**: `Ok` khi và chỉ khi mọi điều kiện trên đều đúng.
7. **Luôn kết thúc, không panic** với mọi chuỗi đầu vào, trừ khi máy hết bộ nhớ hoặc stack.

Đặc tả quy định thêm: token dài hơn 64 KiB, JSON lồng quá 32 tầng, hoặc có khóa trùng đều bị từ chối (khóa trùng ở mọi tầng đã có định lý). Header có `cty: "JWT"` (JWT lồng nhau) cũng bị từ chối.

## Người dùng phải tự làm gì

- **Đặt `require_exp: true`**, trừ khi bạn muốn có token không bao giờ hết hạn. RFC 7519 cho phép thiếu `exp`.
- **Khai báo issuer.** Nếu `expected_iss` là `None`, `iss` nào cũng được nhận và trả về nguyên như vậy.
- **Tự kiểm tra claim riêng.** `claims.payload` là một object JSON hợp lệ, nhưng kiểu của `sub`, `iat`… chưa được kiểm tra.
- **Mỗi loại token một khóa.** `typ` không được đọc và không được trả về.
- **Khóa phải ngẫu nhiên và bí mật.** Thư viện chỉ kiểm tra độ dài.
- **Truyền đúng giờ, và `leeway` nhỏ.** Cả hai tính bằng giây và không có giới hạn trên.

## Những gì KHÔNG được chứng minh (phần phải tin)

- AnTT (bộ kiểm tra chứng minh) và phần frontend của Rattle (dịch mã nguồn sang MIR).
- Mô hình x86-64 và Linux. Mô hình này khớp với máy thật nhờ kiểm thử, không phải nhờ chứng minh.
- File `rattle` và quá trình bootstrap của nó, cùng Bazel.
- Hai crate `sha256` và `hmac` của bên thứ ba, từ [rattle-seeds](https://github.com/apenugon/rattle-seeds) (ghim commit `93962b78`). Đặc tả của chúng đã được [đối chiếu](docs/seeds-audit.md) với `hashlib` và RFC 4231 (318/318 đạt), và chứng minh của chúng đã build lại được trên máy mình: không báo axiom nào, đạt 7 test case của RFC 4231, và sửa 1 byte trong HMAC thì chứng minh thất bại.
- Bản thân HMAC-SHA256: việc không ai tạo được chữ ký khi không có khóa là giả định mật mã.
- So sánh thời gian hằng (constant time): Rattle không chứng minh được tính chất về thời gian. [Bài đo](tests/timing/run.py) theo cách của dudect không thấy rò rỉ trên một máy (Xeon Gold 6148), dù byte sai nằm ở đâu và khóa có nội dung gì, và có bắt được rò rỉ của hàm so sánh dừng sớm. Đó là bằng chứng, không phải chứng minh.

Không dùng axiom nào, không module nào build bằng `--unproved`.

Hợp đồng của `verify` là phát biểu trên MIR của Rattle. Chương trình dùng nó có kết luận riêng cho mã máy, và kết luận đó chỉ hứa những gì hàm `main` hứa. Loại lỗi trả về không nằm trong đặc tả: chỉ việc chấp nhận hay từ chối, và claims trả về, là được chứng minh.

## Tiến độ

| Giai đoạn | Nội dung | Trạng thái |
|---|---|---|
| 0 | Môi trường, build Rattle từ mã nguồn | 🟢 Đã build (stage 4 và 5 giống nhau từng byte) |
| 1 | Đặc tả bằng AnTT | 🟢 Đã duyệt, AnTT kiểm kiểu đạt |
| 2 | Cài đặt và chứng minh | 🟢 `verify` ≡ `verify_spec`, không axiom, luôn kết thúc; đúng 158/158 token |
| 3 | Bộ token tấn công | 🟢 158 case, [kết quả bench](bench/results/RESULTS.md) |
| 4 | Tài liệu | 🟢 Trang này |

## Bộ token tấn công

[`attacks/`](attacks/) chứa các token dạng JSON Lines, không phụ thuộc ngôn ngữ, để ai cũng dùng được với thư viện JWT của mình. Mỗi dòng gồm:
- token;
- cấu hình bộ kiểm tra;
- kết quả mong đợi (`accept` hoặc `reject`);
- CVE hoặc quy tắc RFC liên quan.

```sh
python3 -I attacks/generate.py --check
```

## Bảo mật và đóng góp

Lỗi bảo mật xin đừng mở issue công khai; hãy báo riêng qua chức năng private vulnerability reporting của GitHub.

Nếu bộ token phát hiện lỗi **mới** trong thư viện JWT của người khác, đừng công bố. Hãy báo riêng cho người bảo trì thư viện đó trước.

## Giấy phép

[Apache-2.0](LICENSE). Đây là dự án cộng đồng độc lập, **không** liên kết, không được Anthropic bảo trợ hay tài trợ.
