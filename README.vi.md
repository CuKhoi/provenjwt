<div align="center">

<img src="docs/hero.svg" alt="provenjwt: verify được chứng minh bằng đúng verify_spec với mọi token, cấu hình và thời điểm" width="900">

**Bộ kiểm tra JWT có các quy tắc bảo mật là định lý, không chỉ là test.**

[Chạy thử](#chạy-thử) · [Thử thư viện của bạn](#thử-thư-viện-jwt-của-bạn) · [Đã chứng minh gì](#đã-chứng-minh-những-gì) · [English](README.md)

</div>

Test chỉ cho thấy bộ kiểm tra từ chối những token giả mà ai đó đã nghĩ ra. provenjwt có kèm chứng minh, do máy kiểm tra, rằng nó nhận một token **khi và chỉ khi** một đặc tả ngắn, đọc được, nói là nhận. Điều đó đúng với mọi token, kể cả loại chưa ai nghĩ tới.

- **Đã chứng minh, không dùng axiom** (axiom là điều phải tin mà không chứng minh). Phạm vi: token HS256 và các claim `exp`, `nbf`, `iss`, `aud`, viết bằng [Rattle](https://github.com/anthropics/rattle), ngôn ngữ nghiên cứu của Anthropic.
- **Chứng minh có tác dụng thật.** Chúng tôi cố tình cài 21 lỗi vào code và định lý, và trình build từ chối cả 21.
- **Có ích cả khi không dùng Rattle.** [165 token tấn công](#thử-thư-viện-jwt-của-bạn) là file JSON Lines thường, dùng được với thư viện JWT của mọi ngôn ngữ.

> [!WARNING]
> **Bản thử nghiệm nghiên cứu, chưa dùng cho production.** Chứng minh đã được máy kiểm tra, nhưng chưa có ai ngoài dự án đọc lại đặc tả và code. Bản thân Rattle cũng là bản research preview và có [lỗ hổng đã biết](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

## Chạy thử

[`examples/check`](examples/check/src/main.rt) kiểm tra một token tại thời điểm hiện tại:

```rust
let config = Config {
    allowed_algs: vec![b"HS256".to_vec()],
    key: key.into_bytes(),
    expected_iss: Some(b"https://issuer.example".to_vec()),
    expected_aud: None,
    require_exp: true,
    leeway: 30,
};
match verify(token.as_bytes(), &config, now) {
    Ok(claims) => ...
    Err(error) => ...
}
```

[Bài test](examples/check/test.py) đưa vào một token đúng và bảy token xấu, kết quả in ra:

```text
a good token               accepted: {"iss": "https://issuer.example", "sub": "alice", "exp": 4102444800}
alg nOnE, no signature     refused: BadSignature
alg none, right signature  refused: BadHeader
signed with another key    refused: BadSignature
exp is a string            refused: BadPayload
no exp                     refused: ClaimsRejected
expired                    refused: ClaimsRejected
another issuer             refused: ClaimsRejected
```

Muốn tự chạy, hãy [build bộ công cụ Rattle](tools/rattle-build/) trước, rồi:

```sh
bazel build //examples/check && python3 -I examples/check/test.py bazel-bin/examples/check/check
```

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

## Thử thư viện JWT của bạn

Không cần Rattle, không cần build. Tải repo về và điền một hàm:

```python
import json

def accepts(token, key, config):
    """Call your library here. Return True if it accepts the token."""
    raise NotImplementedError

for line in open("attacks/tokens.jsonl"):
    case = json.loads(line)
    config = case["config"]
    if "token" not in case:  # the two large ones, see attacks/README.md
        continue
    key = config["public_key_jwk"] or config["public_key_pem"] or bytes.fromhex(config["key_hex"])
    verdict = "accept" if accepts(case["token"], key, config) else "reject"
    if verdict != case["expected"]:
        print(case["profile"], case["id"], case["reason"])
```

Đặt đồng hồ của thư viện về `config["now"]`, vì token có ngày giờ cố định. Từ đầu tiên của mỗi dòng in ra cho biết:

- `rfc`: tiêu chuẩn hoặc bản vá bảo mật đã công bố quyết định đáp án, nên khác đáp án là điều cần xem kỹ.
- `strict`: ở đây provenjwt khắt khe hơn tiêu chuẩn, thư viện của bạn khác đi có thể vẫn đúng.

Nếu phát hiện lỗi **mới** trong thư viện của người khác, hãy báo riêng cho người bảo trì trước.

Định dạng nằm ở [`attacks/SCHEMA.md`](attacks/SCHEMA.md), từng ca ở [`attacks/README.md`](attacks/README.md). Kết quả chạy trên provenjwt và 11 phiên bản của 6 thư viện phổ biến: [bảng kết quả](bench/results/RESULTS.md).

## Người dùng phải tự làm gì

- **Đặt `require_exp: true`**, trừ khi bạn muốn có token không bao giờ hết hạn. RFC 7519 cho phép thiếu `exp`.
- **Khai báo issuer.** Nếu `expected_iss` là `None`, `iss` nào cũng được nhận và trả về nguyên như vậy.
- **Tự kiểm tra claim riêng.** `claims.payload` là một object JSON hợp lệ, nhưng kiểu của `sub`, `iat`… chưa được kiểm tra.
- **Mỗi loại token một khóa.** `typ` không được đọc và không được trả về.
- **Khóa phải ngẫu nhiên và bí mật.** Thư viện chỉ kiểm tra độ dài, nên nếu cấu hình nhầm khóa công khai làm khóa bí mật thì nó sẽ nhận token giả (ca 050 và 052 trong [bảng kết quả](bench/results/RESULTS.md)).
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

## Sắp tới

- Chữ ký EdDSA.
- Gọi được `verify` từ Python, Node hoặc Go.
- Có người ngoài dự án đọc lại đặc tả. **Nếu bạn rành JWT hoặc chứng minh hình thức, đây là việc có ích nhất**: bắt đầu từ [`Policy.antt`](crates/spec/specs/Policy.antt).

## Bảo mật và đóng góp

Lỗi bảo mật xin đừng mở issue công khai; hãy báo riêng qua chức năng private vulnerability reporting của GitHub.

## Giấy phép

[Apache-2.0](LICENSE). Đây là dự án cộng đồng độc lập, **không** liên kết, không được Anthropic bảo trợ hay tài trợ.
