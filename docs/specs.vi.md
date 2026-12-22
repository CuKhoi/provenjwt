# Đặc tả provenjwt, giai đoạn 1 (tiếng Việt)

> **ĐÃ CHỨNG MINH, 2026-12-22.** Code `verify` được chứng minh bằng đúng `verify_spec` (Rattle 3237c149). Đặc tả nằm ở `crates/spec/specs/`, nội dung giữ nguyên như bản đã duyệt. Tài liệu này viết trước khi có code, nên vài chỗ còn nói về "bản nháp".

## 0. Đọc nhanh

**Đặc tả (spec)** là một định nghĩa toán học nói chương trình *phải* trả về gì. Code chưa viết. Sau này code Rattle sẽ được **chứng minh** (máy kiểm tra từng bước suy luận, không phải chạy thử) là luôn trả đúng như spec.

**AnTT** là ngôn ngữ viết spec và chứng minh của Rattle, giống Agda. Trong AnTT, chuỗi byte là `List ℕ`: một danh sách số tự nhiên, mỗi số là một byte 0–255. Ví dụ `[ 72, 83, 50, 53, 54 ]` là chữ `HS256`.

**`Option`** là "có hoặc không": `Some x` là có giá trị `x`, `None` là không có. Spec dùng `None` cho mọi trường hợp **từ chối** token.

Hàm chính là `verify_spec token config now : Option Claims`:

- `Some claims`: token hợp lệ tại thời điểm `now`, và `claims` là các claim đọc được.
- `None`: token bị từ chối.

Hợp đồng (contract) của hàm Rust sau này:

```rattle
pub fn verify(token: &[u8], config: &Config, now: u64) -> Result<Claims, Error>
    ensures { specs.ok_of result ≡ specs.verify_spec token.now config.now now }
```

Đây là **đẳng thức**, không chỉ là "nếu… thì…". Nghĩa là code trả `Ok` *khi và chỉ khi* spec trả `Some`, và claims phải giống hệt. Hàm không có `requires` (điều kiện bắt người gọi chứng minh trước), nên spec phải trả lời cho **mọi** chuỗi byte: rỗng, rác, hay dài vài MB.

Luồng kiểm tra của một token, từng bước:

1. Token dài quá `MAX_TOKEN_LEN` = 65536 byte (64 KiB) → từ chối ngay, trước mọi bước giải mã (`Policy.antt`, `Lib.antt`).
2. Cắt token ở dấu `.` → phải ra đúng 3 phần (`Jws.antt`).
3. Key của server dài ít nhất `MIN_KEY_LEN` = 32 byte (`Policy.antt`).
4. Giải mã phần chữ ký bằng base64url → đúng 32 byte, và bằng HMAC-SHA256 của `header_b64 ++ "." ++ payload_b64` (`Jws.antt`).
5. Giải mã header → một object JSON hợp lệ, không có `crit`, `alg` đúng là `"HS256"` và nằm trong danh sách server cho phép (`Json.antt`, `Policy.antt`).
6. Giải mã payload → một object JSON hợp lệ. Đọc `exp`, `nbf`, `iss`, `aud`, sai kiểu thì từ chối (`Payload.antt`).
7. Kiểm tra thời gian, issuer, audience (`Policy.antt`).

Thứ tự trong spec **không** bắt code phải làm theo thứ tự đó. Spec chỉ nói "tất cả đều qua thì `Some`". Code được phép kiểm chữ ký trước khi đọc JSON, và nên làm vậy.

### Token mẫu dùng trong cả tài liệu

Key: `secret-key-for-tests-only-32byte` (32 byte, đủ `MIN_KEY_LEN`). Các giá trị dưới đây tính bằng Python stdlib (`base64`, `hmac`, `hashlib`), không viết tay.

- Header: `{"alg":"HS256","typ":"JWT"}` → `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`
- Payload: `{"iss":"auth.example","aud":"api","exp":1767225600,"nbf":1767222000}` → `eyJpc3MiOiJhdXRoLmV4YW1wbGUiLCJhdWQiOiJhcGkiLCJleHAiOjE3NjcyMjU2MDAsIm5iZiI6MTc2NzIyMjAwMH0`
- Chữ ký: `wQLTdL08DJgWoVgv6g5RxgeGGzqLgbAIT4sXclWx2PU` (43 ký tự, giải mã ra 32 byte)

`exp = 1767225600` là 07:00 ngày 01/01/2026 giờ Việt Nam (00:00 UTC). `nbf = 1767222000` là 06:00 cùng ngày giờ Việt Nam. DB và spec dùng giây UTC; giờ Việt Nam chỉ để đọc cho dễ.

Tôi cũng viết một bản sao Python của spec, dòng theo dòng (chỉ để tự kiểm tra, không nằm trong repo). Mọi ví dụ "chấp nhận / từ chối" dưới đây đã chạy qua bản sao đó. Đây chỉ là kiểm tra logic của tôi, **không** thay cho việc AnTT kiểm tra file thật.

### Các file

| File | Nội dung |
|---|---|
| `crates/spec/specs/Lib.antt` | `verify_spec`, `ok_of`, và các bước có tên để định lý trỏ vào |
| `crates/spec/specs/Bytes.antt` | Hàm nhỏ dùng chung: `bind`, `same`, `contains`… |
| `crates/spec/specs/Base64url.antt` | Giải mã base64url nghiêm ngặt |
| `crates/spec/specs/Json.antt` | Đọc một object JSON (RFC 8259) |
| `crates/spec/specs/Hmac.antt` | Lấy `hmac_sha256_spec` từ crate `hmac` của rattle-seeds |
| `crates/spec/specs/Jws.antt` | Cắt token, chuỗi được ký, kiểm chữ ký |
| `crates/spec/specs/Payload.antt` | Bản ghi `Claims` và cách đọc claim |
| `crates/spec/specs/Policy.antt` | Bản ghi `Config` và các phép kiểm của server |

---

## 1. `Bytes.antt`: hàm dùng chung

### `bind`, `and_then`, `or_else`, `check`

- `bind x k`: nếu `x` là `None` thì dừng, trả `None`. Nếu là `Some a` thì làm tiếp `k a`. Đây là cách viết "mọi bước đều phải qua" cho gọn. Ví dụ `bind (b64_decode t.signature) λ mac. …`: giải mã được thì gọi kết quả là `mac` rồi làm tiếp, không được thì từ chối.
- `and_then`: như `bind`, nhưng cho bộ đọc (parser) trả về *giá trị và phần input còn lại*. Chép từ `and_then` trong `rattle/examples/zlib/format/specs/Parser.antt`.
- `or_else a b`: lấy `a` nếu có, không thì lấy `b`. Dùng để thử `true`, rồi `false`, rồi `null`.
- `check ok`: `Some tt` nếu `ok` đúng, `None` nếu sai. `tt` là giá trị duy nhất của kiểu `⊤` (kiểu "không mang thông tin").

Phục vụ: định lý 6 (kết quả là phép "và" của mọi điều kiện).

### `same`, `contains`

- `same a b`: hai chuỗi byte bằng nhau **từng byte**, cùng độ dài. Không đổi hoa/thường, không chuẩn hóa. Ví dụ `same "HS256" "hs256"` là `false`.
- `contains list x`: có phần tử nào trong `list` bằng `x` theo `same`.

Phục vụ: định lý 1 (so `alg` từng byte), định lý 5 (so `iss`, `aud`).

### `in_range`, `is_digit`, `is_empty`, `prepend`

Hàm phụ: `in_range lo hi c` là `lo ≤ c ≤ hi`. `is_digit c` là `'0'`–`'9'` (48–57). `prepend` gắn byte vào đầu kết quả của một bộ quét chuỗi.

---

## 2. `Base64url.antt`: giải mã base64url nghiêm ngặt

**Base64url** là cách viết byte bằng 64 ký tự an toàn cho URL: `A-Z a-z 0-9 - _`. Mỗi ký tự mang 6 bit (gọi là một **sextet**). 4 ký tự = 24 bit = 3 byte. JWT dùng bản **không padding**: không có dấu `=` ở cuối (RFC 7515 §2).

### `sextet c`

Một ký tự ra số 0–63: `'A'`→0 … `'Z'`→25, `'a'`→26 … `'z'`→51, `'0'`→52 … `'9'`→61, `'-'`→62, `'_'`→63. Mọi byte khác, kể cả `=`, `+`, `/`, khoảng trắng, đều là `None`.

Ví dụ: `TW+u` bị từ chối vì `+` là chữ của base64 thường, không phải base64url.

### `sextets text`

Áp `sextet` cho từng ký tự. Một ký tự sai là cả chuỗi sai.

### `groups`

Ghép sextet thành byte, theo **khuôn** (pattern) của danh sách:

- 4 sextet → 3 byte, rồi làm tiếp phần còn lại.
- Đuôi 3 sextet → 2 byte, với điều kiện 2 bit cuối không dùng phải bằng 0.
- Đuôi 2 sextet → 1 byte, với điều kiện 4 bit cuối không dùng phải bằng 0.
- Đuôi 1 sextet → từ chối (độ dài chia 4 dư 1 thì không thể là base64).
- Rỗng → rỗng.

Ví dụ thật: `TQ` → byte `M` (77). `TR` cũng "gần như" ra `M`, nhưng sextet cuối là 17 = `010001`, 4 bit cuối là `0001` khác 0, nên bị từ chối. Nhờ luật này, **mỗi chuỗi byte chỉ có đúng một cách viết** được chấp nhận. Kẻ tấn công không thể tạo token "khác chữ nhưng cùng nghĩa".

`TQ==` bị từ chối (có `=`). `TWFuT` bị từ chối (5 ký tự, dư 1).

Hàm này dùng **đệ quy cấu trúc** (structural recursion): mỗi lần gọi lại chỉ trên phần đuôi của danh sách, nên AnTT tự thấy hàm luôn dừng. Không cần chỉ số hay phép trừ.

### `b64_decode text`

`sextets` rồi `groups`. Đây là hàm được dùng cho cả 3 phần của token.

Phục vụ: định lý 2 (chữ ký rỗng giải mã ra 0 byte, không phải 32), định lý 4 (chữ ký giải mã ra đúng 32 byte), định lý 7 (định nghĩa cho mọi chuỗi).

---

## 3. `Json.antt`: đọc một object JSON

**JSON** là định dạng văn bản `{"key": value, …}`. RFC 8259 là chuẩn của nó. Spec đọc **toàn bộ** văn bản, kể cả những trường không ai dùng, vì một JSON lỗi ở chỗ "không quan trọng" vẫn có thể bị thư viện khác hiểu khác đi.

### `View`: những gì spec giữ lại của một giá trị

Spec chỉ giữ object ngoài cùng, dưới dạng danh sách `(key đã giải mã, View)` theo thứ tự trong văn bản. `View` có 4 dạng:

| Dạng | Khi nào | Ví dụ |
|---|---|---|
| `json_string t` | chuỗi, đã giải mã escape | `"api"` → `json_string [ 97, 112, 105 ]` |
| `json_strings ts` | mảng mà mọi phần tử là chuỗi (kể cả mảng rỗng) | `["x","api"]` |
| `json_nat n` | số viết dạng `0` hoặc `1-9` rồi các chữ số: không dấu, không phần thập phân, không mũ | `1767225600` |
| `json_other` | mọi thứ khác | `-1`, `-0`, `1.0`, `1e3`, `true`, `null`, object, mảng có số |

Chú ý: `"123"` (có ngoặc kép) là `json_string`, **không** phải số.

Spec không dựng cây JSON đầy đủ. Lý do: kiểu dữ liệu đệ quy lồng qua danh sách khó viết và khó chứng minh trong AnTT, mà định lý chỉ cần các trường ở tầng ngoài.

### `lookup key members`, `has_key key members`

Tìm giá trị theo key, so key bằng `same`. Vì key không được trùng, `lookup` chỉ có tối đa một kết quả.

### UTF-8: `utf8_lead`, `utf8_from`, `utf8_valid`

**UTF-8** là cách viết chữ Unicode bằng 1–4 byte. Ví dụ `é` là `[195, 169]`, `😀` là `[240, 159, 152, 128]`.

`utf8_valid` kiểm cả văn bản theo bảng của RFC 3629 §4. Nó từ chối:

- dạng viết dài thừa (overlong), ví dụ `C0 AF` thay cho `/`;
- vùng surrogate `ED A0 80`…;
- mã lớn hơn U+10FFFF, ví dụ `F4 90 80 80`;
- byte tiếp nối bị thiếu hoặc lạc chỗ.

Ngoài chuỗi, JSON chỉ có ký tự ASCII, nên kiểm cả văn bản cũng chính là kiểm các byte thô trong chuỗi. BOM (`EF BB BF` ở đầu) bị từ chối vì nó không phải khoảng trắng JSON.

`utf8_from` là một **máy trạng thái**: nhớ "còn nợ bao nhiêu byte tiếp nối, byte kế tiếp phải nằm trong khoảng nào". Nhờ vậy nó đệ quy cấu trúc trên danh sách.

### Khoảng trắng và dấu: `is_space`, `skip_ws`, `after_byte`, `comma_or_close`

Khoảng trắng JSON chỉ gồm space, tab, LF, CR. `after_byte 58 s` nghĩa là "bỏ khoảng trắng rồi phải gặp `:`". `comma_or_close 125 s` nghĩa là "phải gặp `,` (còn tiếp) hoặc `}` (hết)".

### Chuỗi: `hex`, `hex4`, `utf8_encode`, `simple_escape`, `low_surrogate`, `unicode_escape`, `escape`, `string_body`, `text_at`

Quyết định: **giải mã đầy đủ mọi escape của RFC 8259**, rồi so sánh byte đã giải mã.

- `\" \\ \/ \b \f \n \r \t` → byte tương ứng.
- `\uXXXX` → mã Unicode đó, viết lại bằng UTF-8 (`utf8_encode`).
- **Cặp surrogate**: emoji nằm ngoài vùng 16 bit được viết bằng hai `\u` liên tiếp. Ví dụ `\ud83d\ude00` → U+1F600 → `[240, 159, 152, 128]`, giống hệt khi viết thẳng 😀.
- Surrogate đứng lẻ (`\ud800` một mình, hoặc `\udc00` đứng trước) → từ chối.
- Byte < 0x20 (ký tự điều khiển) đứng trần trong chuỗi → từ chối. RFC bắt chúng phải viết bằng escape.
- `\u0000` → **từ chối** (câu hỏi mở 8, đã chốt). Byte 0 viết trần cũng bị từ chối vì nó là ký tự điều khiển. Vậy không chuỗi nào đã giải mã, dù là key hay value, ở header hay payload, chứa byte 0. Ví dụ: payload `{"sub":"a\u0000b"}` → từ chối cả token; `{"a\u0000":1}` (byte 0 trong key) cũng vậy.

`string_body` dùng **nhiên liệu (fuel)**: một số đếm giảm 1 sau mỗi lần gọi lại; hết nhiên liệu thì trả `None`. Đây là cách AnTT chấp nhận một hàm luôn dừng khi bước đệ quy không còn là "phần đuôi" đơn giản (ở đây, escape ăn nhiều byte một lúc). Mỗi lần gọi đọc ít nhất 1 byte, nên `text_at s` cho nhiên liệu `length s + 1` là không bao giờ hết. Cách này chép từ `at_most`/`loop` của zlib.

### Số: `digits`, `some_digits`, `int_part`, `fraction`, `exponent_digits`, `exponent`, `unsigned_number`, `number_text`, `all_digits`, `decimal`, `number_view`

Spec kiểm số theo đúng ngữ pháp JSON `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`, rồi lấy đúng phần chữ của số (`number_text`).

`number_view` quyết định: phần chữ chỉ toàn chữ số thì là `json_nat` (giá trị tính bằng `decimal`), còn lại là `json_other`.

- `01`: sau `0` còn thừa chữ số `1`, nên object bị hỏng → từ chối cả token.
- `1.`, `-`, `1e`: sai ngữ pháp → từ chối cả token.
- `-1`, `-0`, `1.0`, `1e3`: đúng JSON, nhưng là `json_other`. Nếu chúng nằm ở `exp`/`nbf` thì token bị từ chối (xem `as_time`).

### `true`, `false`, `null`: `after_word`, `literal`

So từng byte với `true`, `false`, `null`. `tru` hay `nul` → từ chối.

### Mảng: `strings_of`, `array_view`

Mảng mà mọi phần tử là chuỗi → `json_strings`. Có một phần tử không phải chuỗi → `json_other`.

### `MAX_JSON_DEPTH`, `json_value`, `json_members`, `json_items`

Ba hàm này gọi lẫn nhau (khối `mutual`): giá trị có thể là object, object chứa giá trị, mảng chứa giá trị.

- Cả ba đều nhận nhiên liệu đầu tiên và giảm nó mỗi lần gọi.
- Tham số `depth` đếm số tầng mảng/object đang lồng nhau; object ngoài cùng là tầng 1. Mở thêm một tầng khi đã ở tầng `MAX_JSON_DEPTH` = 32 → từ chối, cả ở header lẫn payload. RFC 8259 §9 cho phép đặt giới hạn này. Giới hạn nằm **trong spec**, vì contract là đẳng thức: code giới hạn độ sâu (để không tràn stack) thì spec cũng phải nói y vậy.
- `json_members` mang theo danh sách `seen` (các cặp đã đọc). Key mới đã có trong `seen` → **từ chối**. Việc này xảy ra ở mọi tầng, kể cả object lồng bên trong.
- Dấu phẩy thừa (`{"a":1,}`, `[1,]`) bị từ chối: sau dấu phẩy, `first` là `false`, nên `}` hay `]` không được đứng ngay.

Ví dụ chống tấn công: header `{"alg":"HS256","al\u0067":"none"}` (base64url `eyJhbGciOiJIUzI1NiIsImFsXHUwMDY3Ijoibm9uZSJ9`). `\u0067` là chữ `g`, nên key thứ hai cũng là `alg`. Một thư viện lấy key đầu sẽ thấy `HS256`, một thư viện lấy key sau sẽ thấy `none`. Spec so key **sau khi giải mã**, thấy trùng, và từ chối.

### `json_fuel`, `finish`, `json_object`

- `json_object text`: văn bản phải là UTF-8 hợp lệ, bắt đầu (sau khoảng trắng) bằng `{`, là **một** object trọn vẹn, và sau nó chỉ còn khoảng trắng (`finish`). `{"a":1}x` → từ chối. `[1]` → từ chối (không phải object).
- `json_fuel text = 2 · length text + 1`. Mỗi lần gọi đọc ít nhất một byte, trừ `json_items` gọi ngay `json_value` cho phần tử, nên hai lần gọi cho mỗi byte là đủ. Khi chứng minh sẽ cần một bổ đề "thêm nhiên liệu không đổi kết quả".

Phục vụ: định lý 1 (đọc `alg`), định lý 5 (đọc `exp`, `nbf`, `iss`, `aud`), định lý 7.

---

## 4. `Hmac.antt`: HMAC-SHA256 từ bên ngoài

**HMAC-SHA256** là cách tạo "dấu niêm phong" 32 byte từ key bí mật và nội dung. Không có key thì không làm giả được.

Spec **không** tự định nghĩa HMAC hay SHA-256. Nó lấy `hmac_sha256_spec key msg` từ `hmac/specs/Lib.antt` của crate `hmac` trong rattle-seeds (bên thứ ba, Apache-2.0). Đây là file duy nhất nhắc tên đó, nên đổi nguồn chỉ sửa một dòng.

Mọi định lý đều dựa vào spec của seed. Nó đã được đối chiếu với FIPS 180-4 và RFC 2104 (xem `docs/seeds-audit.md`). `hmac/specs/Lib.antt` và spec `sha256` mà nó dùng đã được chép nguyên vẹn vào `third_party/rattle-seeds/` (file `hmac/specs/Lib.antt` giống hệt bản trong `rattle-seeds-ro`), và `BUILD.bazel` đã khai báo crate `hmac`. Cả hai build được kèm chứng minh.

Phục vụ: định lý 4.

---

## 5. `Jws.antt`: cắt token và kiểm chữ ký

**JWS dạng compact** là `header_b64.payload_b64.signature_b64` (RFC 7515 §7.1).

### `onto_first`, `parts token`

Cắt token ở mọi dấu `.` (byte 46). Ví dụ `a.b.c` → `[a, b, c]`. `a.b` → 2 phần. `a.b.c.d` → 4 phần. `""` (rỗng) → 1 phần rỗng.

### `Pieces`, `three`, `pieces token`

`Pieces` là bản ghi 3 trường `header`, `payload`, `signature`: chữ base64url **nguyên văn** trong token. `pieces token` chỉ là `Some` khi có **đúng 3 phần**, tức đúng hai dấu chấm.

Ví dụ với token mẫu: `header = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`, `signature = wQLTdL08DJgWoVgv6g5RxgeGGzqLgbAIT4sXclWx2PU`.

### `signing_input t`

`t.header ++ [ 46 ] ++ t.payload`: byte gốc của token cho tới trước dấu chấm thứ hai. Spec **không** mã hóa lại header/payload. Nếu làm vậy, hai token khác chữ nhưng cùng nội dung có thể được coi là cùng chữ ký.

### `signature_ok key input mac`

Chữ ký đã giải mã dài đúng 32 byte **và** bằng từng byte `hmac_sha256_spec key input`.

Code phải so sánh trong **thời gian hằng** (constant time): thời gian so không phụ thuộc vào byte nào khác, để kẻ tấn công không đo được. Rattle không chứng minh được điều này, nên nó **không nằm trong spec**. Đây là phần được tin (trusted), chỉ kiểm bằng test.

Phục vụ: định lý 2 (chữ ký rỗng), định lý 3 và 4 (key là khóa đã chọn theo `kid`).

---

## 6. `Payload.antt`: các claim

**Claim** là một trường trong payload, ví dụ `"exp": 1767225600`. RFC 7519 §4.1 định nghĩa các claim đăng ký sẵn.

### `exp_name`, `nbf_name`, `iss_name`, `aud_name`

Tên claim viết bằng byte: `exp` = `[ 101, 120, 112 ]`… Spec không dùng chuỗi `"exp"` trong AnTT vì chưa chắc thư viện chữ (`text`) có sẵn cho crate này.

### `Claims`

Kết quả khi chấp nhận:

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `payload` | `List ℕ` | JSON của payload đã giải mã base64url, để ứng dụng tự đọc claim riêng (`sub`, `role`…) |
| `exp` | `Option ℕ` | hạn dùng, nếu có |
| `nbf` | `Option ℕ` | thời điểm bắt đầu có hiệu lực, nếu có |
| `iss` | `Option (List ℕ)` | bên phát hành, nếu có |
| `aud` | `Option (List (List ℕ))` | người nhận; một chuỗi được coi như mảng một phần tử |

### `as_time`, `as_text`, `as_audience`

- `as_time`: chỉ nhận `json_nat n` với `n < 2^64` (code giữ trong `u64`). Số âm, `-0`, `1.0`, `1e3`, `"123"`, hay `18446744073709551616` (= 2^64) → `None`.
- `as_text`: chỉ nhận chuỗi.
- `as_audience`: nhận chuỗi, hoặc mảng toàn chuỗi.

### `optional`

Claim **không có** → `Some None` (được, không kiểm). Claim **có nhưng sai kiểu** → `None` → **từ chối cả token**. Đây là "fail-closed": nghi ngờ thì từ chối.

Ví dụ: payload `{"exp":"1767225600"}` (exp là chuỗi) → từ chối, dù server có cấu hình gì đi nữa.

### `claims_of text members`

Đọc 4 claim bằng `optional`, rồi dựng `Claims`.

Phục vụ: định lý 5.

---

## 7. `Policy.antt`: cấu hình và phép kiểm của server

### `Config`

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `allowed_algs` | `List (List ℕ)` | thuật toán server cho phép, so từng byte với `alg` |
| `keys` | `List Key` | các khóa của máy chủ, mỗi khóa có `kid` (có thể không có) và `secret` |
| `expected_iss` | `Option (List ℕ)` | `Some x` thì `iss` phải đúng là `x` |
| `expected_aud` | `Option (List ℕ)` | `Some x` thì `aud` phải là hoặc chứa `x` |
| `require_exp` | `Bool` | bật thì token phải có `exp` |
| `leeway` | `ℕ` | số giây cho phép đồng hồ lệch |
| `one_reading` | `Bool` | bật thì mọi số trong payload phải là số nguyên có trị tuyệt đối dưới 2^53, để mọi thư viện JSON đọc payload như nhau (docs/one-reading.md) |

Struct `Config` bên Rust sẽ được nhìn thành bản ghi này qua `impl Model` (GUIDE.md, "Invariants and models"). Ví dụ phác thảo, cũng chưa kiểm:

```rattle
impl Model for Config {
    ghost Value = { specs.Config };
    ghost Config = { λ algs keys iss aud require_exp leeway.
        record { allowed_algs = algs; keys = keys; expected_iss = iss; expected_aud = aud; require_exp = require_exp;
                 leeway = leeway } };
}
```

Chú ý: `λ` lấy các trường **theo thứ tự khai báo** trong struct. Đổi thứ tự trường bên Rust thì phải sửa dòng này (THREAT_MODEL_DETAILS, "Contracts that mislead").

### `MAX_TOKEN_LEN`

`MAX_TOKEN_LEN = 65536` (64 KiB). `verify_spec` kiểm `length token ≤ MAX_TOKEN_LEN` **đầu tiên**, trước khi cắt hay giải mã gì. Token dài hơn → từ chối.

Cùng với `MAX_JSON_DEPTH`, giới hạn này chặn **cạn tài nguyên** (resource exhaustion: kẻ tấn công gửi input khổng lồ hoặc lồng rất sâu để làm server tốn CPU, bộ nhớ hay tràn stack). Hai giới hạn nằm **trong spec**, vì contract là đẳng thức: code từ chối thì spec cũng phải từ chối. Nhờ vậy `verify` vẫn là hàm toàn phần (total: luôn dừng và trả kết quả cho mọi input) mà không cần `requires` bắt người gọi tự giới hạn input.

Ví dụ: token mẫu dài 172 byte → qua. Một chuỗi 65537 byte, dù là gì → từ chối.

### `hs256`, `alg_name`, `crit_name`

`hs256 = [ 72, 83, 50, 53, 54 ]` là `HS256`. Ở v0.1 đây là thuật toán duy nhất được hỗ trợ.

### `alg_ok allowed (lookup alg_name header)`

`alg` phải là chuỗi, phải **đúng từng byte** là `HS256`, **và** phải nằm trong `allowed_algs`. Thuật toán thật sự dùng luôn là HMAC-SHA256: spec không bao giờ đọc `alg` để chọn thuật toán.

Hệ quả:

- `none`, `None`, `NONE`, `nOnE`: khác `HS256` → từ chối, kể cả khi server lỡ ghi `"none"` vào `allowed_algs`.
- `hs256` (chữ thường) → từ chối.
- `allowed_algs = ["HS512"]` → mọi token bị từ chối.
- Header thiếu `alg`, hoặc `alg` là số → từ chối.

Ví dụ: header `{"alg":"none"}` = `eyJhbGciOiJub25lIn0` → từ chối.

Trong AnTT, mẫu `(Some (json_string alg))` chỉ khớp khi `Some` và `json_string` là **constructor đang trong phạm vi** (được import). Nếu quên import, mẫu đó biến thành một biến bắt mọi thứ, và phép kiểm thành vô nghĩa. Vì vậy `Policy.antt` import đủ cả 4 constructor của `View`.

### `header_ok`

Không có `crit` (dù giá trị là gì), `cty_ok`, **và** `alg_ok`. `cty_ok` từ chối `cty` là `JWT`/`application/jwt` (JWT lồng nhau) hoặc không phải chuỗi. `crit` là danh sách phần mở rộng mà bên nhận *bắt buộc* phải hiểu (RFC 7515 §4.1.11). Ta không hiểu phần mở rộng nào, nên phải từ chối. Các trường khác của header, kể cả `typ` và `kid`, không được đọc nhưng vẫn phải là JSON đúng.

Ví dụ: `{"alg":"HS256","crit":["exp"]}` = `eyJhbGciOiJIUzI1NiIsImNyaXQiOlsiZXhwIl19` → từ chối.

### `key_ok`

`MIN_KEY_LEN ≤ length key`, với `MIN_KEY_LEN = 32` (256 bit, RFC 7518 §3.2; câu hỏi mở 6, đã chốt). Key ngắn hơn 32 byte, kể cả key rỗng → từ chối **mọi** token.

Ví dụ: key mẫu `secret-key-for-tests-only-32byte` dài đúng 32 byte → qua. Bỏ chữ cuối (31 byte) → mọi token bị từ chối, kể cả token ký đúng bằng key đó.

### `exp_ok`, `nbf_ok`

- `exp` có thì phải `now < exp + leeway`. Không có thì chỉ bị từ chối khi bật `require_exp` (`exp_there`).
- `nbf` có thì phải `nbf ≤ now + leeway`.

Leeway luôn được **cộng** vào vế bên kia, không trừ. Lý do: trong AnTT, phép trừ số tự nhiên dừng ở 0 (`3 - 5 = 0`), nên `nbf - leeway ≤ now` sẽ sai nghĩa khi `leeway > nbf`.

Ví dụ với token mẫu, `leeway = 0`:

- `now = 1767225599` (06:59:59 giờ VN) → còn hạn.
- `now = 1767225600` (07:00:00) → hết hạn (dấu `<` chặt).
- `now = 1767221999` (05:59:59) → chưa tới `nbf`, từ chối.
- `leeway = 60`, `now = 1767225659` → vẫn nhận.

Ghi chú cho code (không phải spec): `exp + leeway` có thể tràn `u64`. Code phải so mà không tràn, ví dụ cộng trong `u128`.

### `iss_ok`

Server có `expected_iss = Some x`: token phải có `iss` và `same x iss`. Thiếu `iss` → từ chối. Server để `None`: không kiểm (nhưng `iss` có mặt thì vẫn phải là chuỗi, xem `optional`).

### `aud_ok`

- Server có `expected_aud = Some x`: token phải có `aud`, và `aud` là `x` hoặc là mảng chứa `x`. Ví dụ `"aud":["x","api"]` với `x = "api"` → nhận.
- Server để `None` mà token **có** `aud` → **từ chối**. Đây là quyết định của tôi, theo RFC 7519 §4.1.3: bên xử lý không nhận ra mình trong `aud` thì phải từ chối. Xem câu hỏi mở 2.

### `claims_ok`

Phép "và" của 4 phép kiểm trên.

Phục vụ: định lý 1, 3, 5.

---

## 8. `Lib.antt`: kết quả

### `header_view`, `alg_of`, `payload_view`

Các bước có **tên riêng**, để định lý có thể nói "`alg` của token này là…". Một biến `let` giấu bên trong `verify_spec` thì định lý không gọi tên được.

- `header_view t`: header giải mã ra một object JSON hợp lệ.
- `alg_of token`: `alg` của header, nếu token có 3 phần, header đọc được, và `alg` là chuỗi.
- `payload_view t`: chữ JSON của payload và các member của nó.

### `verify_pieces`, `verify_spec`

`verify_spec token config now` = độ dài token ≤ `MAX_TOKEN_LEN`, cắt token thành 3 phần, rồi `verify_pieces`: header dài tối đa 4 KiB, chọn được đúng một khóa theo `kid`, khóa dài ít nhất 32 byte, chữ ký đúng, header đúng, payload đọc được, claim đúng kiểu, claim qua kiểm → `Some claims`. Một bước hỏng → `None`.

Token mẫu với `allowed_algs = ["HS256"]`, `expected_iss = "auth.example"`, `expected_aud = "api"`, `leeway = 0`, `now = 1767222000` → `Some claims`, với `exp = Some 1767225600`, `nbf = Some 1767222000`, `iss = Some "auth.example"`, `aud = Some ["api"]`.

### `ok_of`

`Ok x` → `Some x`, `Err _` → `None`. Nhờ nó contract là một đẳng thức mà không cần spec định nghĩa từng loại lỗi. Xem câu hỏi mở 1.

Phục vụ: định lý 6.

---

## 9. Các định lý: viết được thành câu AnTT

Phần này kiểm rằng spec có đủ tên để **phát biểu** từng định lý. Các câu dưới đây là **bản nháp ban đầu**. Bản chính thức, đã được chứng minh, nằm ở `crates/theorems/specs/Statements.antt`. Ký hiệu `(x : A) × B` nghĩa là "có `x` kiểu `A` sao cho `B`". `→` nghĩa là "suy ra".

**1. Server chọn thuật toán.** Đã nhận thì `alg` của header nằm trong `allowed_algs` (so từng byte) và chính là `HS256`.

```antt
AlgChosenByServer : Type 0
AlgChosenByServer = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) →
  verify_spec token config now ≡ Some c →
  (alg : List ℕ) × (alg_of token ≡ Some alg) × (contains config.allowed_algs alg ≡ true) × (alg ≡ hs256)
```

Thuật toán dùng luôn là HS256: `verify_pieces` chỉ gọi `hmac_sha256_spec`, không đọc `alg` để chọn.

**2. Không bao giờ nhận `none`.** Đây là hệ quả của định lý 1, vì không biến thể hoa/thường nào của `none` bằng `HS256`. `ascii_lower` (trong `Bytes.antt`) đổi `A-Z` thành `a-z`, còn `none_name` (trong `Policy.antt`) là `none`. Cả hai chỉ dùng để phát biểu định lý này.

```antt
NoneNeverPasses : Type 0
NoneNeverPasses = (token : List ℕ) (config : Config) (now : ℕ) (alg : List ℕ) →
  alg_of token ≡ Some alg → map ascii_lower alg ≡ none_name →
  verify_spec token config now ≡ None

EmptySignatureFails : Type 0
EmptySignatureFails = (token : List ℕ) (config : Config) (now : ℕ) (t : Pieces) →
  pieces token ≡ Some t → t.signature ≡ [] → verify_spec token config now ≡ None
```

**3. Đúng một khóa, dài ít nhất 32 byte.** `KeyOfToken` nói: khóa này là khóa duy nhất có tên bằng `kid` trong header của chính token, hoặc là khóa duy nhất của máy chủ và hai tên không khác nhau.

```antt
KeyLongEnough : Type 0
KeyLongEnough = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) →
  Accepted token config now c → (key : Key) × KeyOfToken token config key × (32 ≤ length key.secret)
```

**4. Chữ ký đúng**, trên byte gốc của token.

```antt
SignatureIsRight : Type 0
SignatureIsRight = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) →
  Accepted token config now c →
  (t : Pieces)
    × (pieces token ≡ Some t)
    × ((key : Key) × KeyOfToken token config key
      × (b64_decode t.signature ≡ Some (hmac_sha256_spec key.secret (t.header ++ [ 46 ] ++ t.payload))))
```

`NoKeyConfusion` nối thêm đoạn đầu: nếu mọi khóa đều do `read_key` đọc ra, thì khóa đó là `k` của một JWK ghi `"kty":"oct"` và `"alg":"HS256"`. `OtherKeysRefused` nói JWK loại khác (như khóa công khai RSA) không bao giờ thành khóa.

**5. Claim fail-closed.**

```antt
TimesHold : Type 0
TimesHold = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) →
  verify_spec token config now ≡ Some c →
  ((e : ℕ) → c.exp ≡ Some e → now < e + config.leeway)
    × ((n : ℕ) → c.nbf ≡ Some n → n ≤ now + config.leeway)

ClaimsFromPayload : Type 0
ClaimsFromPayload = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) (t : Pieces)
    (text : List ℕ) (members : List (List ℕ × View)) →
  verify_spec token config now ≡ Some c → pieces token ≡ Some t →
  payload_view t ≡ Some (text, members) → claims_of text members ≡ Some c

BadExpFails : Type 0
BadExpFails = (token : List ℕ) (config : Config) (now : ℕ) (t : Pieces)
    (text : List ℕ) (members : List (List ℕ × View)) (v : View) →
  pieces token ≡ Some t → payload_view t ≡ Some (text, members) →
  lookup exp_name members ≡ Some v → as_time v ≡ None → verify_spec token config now ≡ None
-- the same for nbf_name

IssuerMatches : Type 0
IssuerMatches = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) (want : List ℕ) →
  config.expected_iss ≡ Some want → verify_spec token config now ≡ Some c → c.iss ≡ Some want

AudienceMatches : Type 0
AudienceMatches = (token : List ℕ) (config : Config) (now : ℕ) (c : Claims) (want : List ℕ) →
  config.expected_aud ≡ Some want → verify_spec token config now ≡ Some c →
  (got : List (List ℕ)) × (c.aud ≡ Some got) × (contains got want ≡ true)
```

`IssuerMatches` cần thêm một bổ đề nhỏ: `same a b ≡ true → a ≡ b`.

**6. Tổng thể.** Chính là contract: `specs.ok_of result ≡ specs.verify_spec token.now config.now now`. Vì đây là đẳng thức, `Ok` xảy ra *khi và chỉ khi* mọi điều kiện đều qua, và claims trả về khớp hoàn toàn.

**7. Không có `requires`.** Không phải một câu AnTT. Đó là chữ ký của hàm Rust: không có dòng `requires`. Mọi hàm trong spec đều trả lời cho mọi input. Các hàm đệ quy đều đệ quy cấu trúc hoặc có nhiên liệu tính từ độ dài input, nên AnTT chấp nhận chúng là luôn dừng.

---

## 10. Câu hỏi mở cho bạn

Tất cả đã chốt. Ghi lại để biết vì sao spec như hiện tại.

1. **Loại lỗi.** Đã chốt (bạn duyệt 2026-12-22): spec chỉ nói nhận hay từ chối (`ok_of`), không quy định code trả `Err` loại nào. Code được tự chọn thứ tự kiểm (ví dụ kiểm chữ ký trước).

2. **Token có `aud` mà server không cấu hình `expected_aud`.** Đã chốt (bạn duyệt 2026-12-22): từ chối, theo RFC 7519 §4.1.3 (`aud_ok`). Server nào nhận token có `aud` thì phải cấu hình `expected_aud`.

3. **`iss`/`aud` sai kiểu khi server không kiểm chúng** (ví dụ `"iss": 5` mà `expected_iss = None`). Đã chốt (bạn duyệt 2026-12-22): từ chối, giống `exp`/`nbf` (`optional` trong `Payload.antt`).

4. **Giới hạn độ sâu JSON.** Đã chốt: `MAX_JSON_DEPTH = 32` (bạn quyết định).

5. **Giới hạn độ dài token.** Đã chốt: `MAX_TOKEN_LEN = 65536` (bạn quyết định).

6. **Độ dài tối thiểu của key.** Đã chốt (bạn duyệt 2026-12-22): `MIN_KEY_LEN = 32` byte (RFC 7518 §3.2), `key_ok` kiểm `MIN_KEY_LEN ≤ length key`. Định lý 3 thành "length ≥ 32".

7. **`typ`.** Đã chốt (bạn duyệt 2026-12-22): không đọc `typ` ở v0.1. Nó vẫn phải là JSON đúng như mọi trường khác của header.

8. **`\u0000` trong chuỗi.** Đã chốt (bạn duyệt 2026-12-22): từ chối mọi chuỗi (key hay value, ở header hay payload) chứa byte 0 sau khi giải mã. Spec làm việc này trong `unicode_escape`; byte 0 viết trần đã bị từ chối vì là ký tự điều khiển.

9. **Spec HMAC của seed.** Đã chốt (bạn duyệt 2026-12-22): giữ nguyên, chưa đổi gì. Việc còn phải làm trước giai đoạn chứng minh: đọc lại spec HMAC và SHA-256 của seed (so với RFC 2104 và FIPS 180-4, chạy vector test RFC 4231 qua `antt nf`), rồi build thử crate `third_party/rattle-seeds/hmac` đã chép sẵn.

10. **Định lý "mỗi token chỉ có một cách viết".** Đã chốt (bạn duyệt 2026-12-22): **để sang giai đoạn 2**. Khi đó thêm `b64_encode` (khoảng 10 dòng) và phát biểu `b64_decode s ≡ Some b → s ≡ b64_encode b`. Ở giai đoạn 1, tính chất này chỉ được bảo đảm bởi định nghĩa `groups`, chưa có định lý.

11. **Bắt buộc có `exp`.** Đã chốt (bạn duyệt 2026-12-22, sau khi soi lại đặc tả): thêm `require_exp : Bool` vào `Config`. Bật lên thì token không có `exp` bị từ chối (`exp_there` trong `Policy.antt`).

12. **`cty`.** Đã chốt (bạn duyệt 2026-12-22): từ chối `cty` là `JWT` hay `application/jwt`, không phân biệt hoa thường (RFC 7519 §7.2 bước 8 coi đó là JWT lồng nhau, mà ta không đọc loại này). `cty` không phải chuỗi cũng bị từ chối. Giá trị khác, ví dụ `json`, vẫn được nhận (`cty_ok` trong `Policy.antt`).

---

## 11. Chỗ dễ không biên dịch (đoán, xếp theo mức lo)

1. **Khối `abbrev mutual`** trong `Json.antt`, với ba hàm đệ quy cùng trên nhiên liệu. Có ví dụ mẫu (`TypeCodes.antt` cho `abbrev mutual` với `pub` bên trong, `even`/`odd` cho đệ quy trên ℕ), nhưng chưa có mẫu nào đệ quy bên trong `elim` và `λ` như ở đây.
2. **`abbrev pub` hay `unfoldable pub`** cho các hàm lớn. Skill Rattle bảo dùng `abbrev pub`, còn ví dụ zlib dùng `unfoldable pub` cho parser. `abbrev` mở ra ở mọi nơi, nên `verify_spec` có thể làm AnTT chạm giới hạn bước. Nếu vậy, đổi sang `unfoldable pub`.
3. **Tuple và bản ghi mà kiểu phải suy từ ngữ cảnh**: `Some (seen, rest)`, `Some (1, 0x80, 0xBF)`, `(c ∷ r.0, r.1)` bên trong `cond`, `Some (record { … })`. Primer nói tuple cần biết kiểu. Nếu báo `CannotInfer`, dùng `let x : T = … in`.
4. **Mẫu `None`/`Some`**: đây là tên mới mà prelude Rattle đặt cho `none`/`some` (`none as None`). Tôi giả định chúng vẫn là constructor khi dùng làm mẫu, trong mệnh đề lẫn trong `elim`.
5. **`Hmac.antt`** chỉ có một dòng `pub from Rattle.hmac.specs use …`. Nó cần crate `hmac` (đã chép ở `third_party/rattle-seeds/hmac`, chưa build) biên dịch được trước. Mẫu `pub from` khác crate mới thấy ở `Lib.antt` (zlib deflate), chưa thấy ở file con.
6. **Header của `Lib.antt`**: `pub mod`, `from Child use`, `pub from Child use`, rồi khối import chuẩn. Có thể phải sắp lại thứ tự (chạy `antt fmt`).
7. **`λ _ after.`**: dùng `_` làm tên tham số λ (có mẫu `λ _. false` trong `set/tree`, nhưng chưa thấy mẫu nhiều tham số).

Các chỗ ít lo hơn: đệ quy cấu trúc với mẫu danh sách sâu (`groups`, `hex4`), `elim` nhiều dòng với `|` ở đầu (`Step.antt`), số hex `0xC2` (seed hmac), bản ghi `pub record` (`set/tree`).
