# Pay Crosscheck — Tài liệu hướng dẫn sử dụng

Pay Crosscheck giúp bạn kiểm tra nhanh một tin nhắn, đường link, mã QR hoặc ảnh chụp mà bạn nghi là lừa đảo, trước khi bấm
link, chuyển tiền hay nhập thông tin.

> Sản phẩm demo cho MoMo TechDay 2026, không phải sản phẩm chính thức của MoMo. Kết quả chỉ mang tính tham khảo.

## 1. Mở ứng dụng

- Bản chạy trên máy: mở **http://localhost:8000** (cách cài đặt xem [README](../README.md)).
- Bản triển khai cho buổi demo: mở địa chỉ do nhóm cung cấp, dạng `http://<địa-chỉ-máy-chủ>:8000`.

Không cần đăng ký hay đăng nhập. Giao diện là một khung chat.

## 2. Bạn có thể gửi gì

| Bạn có | Cách gửi |
|---|---|
| Tin nhắn SMS, Zalo, Messenger... | Sao chép toàn bộ nội dung tin nhắn, dán vào ô **"Dán tin, link hoặc ảnh…"**, bấm **Gửi** |
| Chỉ một đường link | Dán đường link vào ô và bấm **Gửi**. Không cần mở link trước |
| Ảnh chụp màn hình tin nhắn | Bấm nút đính kèm ảnh (**Đính kèm ảnh chụp hoặc mã QR**) hoặc dán ảnh, rồi bấm **Gửi** |
| Mã QR (dán ở quán, gửi qua chat...) | Chụp hoặc lưu ảnh mã QR, đính kèm như ảnh chụp. **Không cần quét mã bằng điện thoại** |
| Nhiều ảnh của cùng một cuộc trò chuyện | Đính kèm **tối đa 3 ảnh**, theo đúng thứ tự trong cuộc trò chuyện, rồi gửi trong cùng một lượt |

Mỗi ảnh tối đa 6MB. Muốn thử nhanh, bấm **"Thử một tin nhắn mẫu"** trên màn hình chào.

**Mẹo để có kết quả chính xác hơn**

- Dán **cả tin nhắn kèm đường link** thay vì chỉ link: công cụ so sánh được người gửi tự xưng là ai với địa chỉ thật của link.
- Nếu ảnh chụp mờ hoặc chữ nhỏ, hãy dán trực tiếp nội dung chữ hoặc sao chép đường link từ tin nhắn gốc.
- Che số điện thoại, số tài khoản của bạn trong ảnh trước khi gửi nếu không cần thiết.

## 3. Đọc kết quả

Mỗi lần kiểm tra trả về một thẻ kết quả.

### Mức rủi ro

| Nhãn | Ý nghĩa | Bạn nên |
|---|---|---|
| **! Nguy hiểm** | Có dấu hiệu lừa đảo rõ ràng | Không bấm link, không chuyển tiền, không nhập gì. Làm theo mục "Bạn nên làm gì" |
| **! Cần cẩn trọng** | Có dấu hiệu đáng ngờ nhưng chưa đủ để kết luận | Dừng lại, tự kiểm tra qua app hoặc tổng đài chính thức |
| **✓ Có vẻ an toàn** | Không tìm thấy dấu hiệu lừa đảo | Vẫn nên tự kiểm tra nếu tin nhắn đòi tiền hoặc mã OTP |
| **? Chưa đủ thông tin** | Không đủ dữ kiện để đánh giá (ví dụ chỉ có link, hoặc ảnh không đọc được) | Gửi thêm nội dung theo câu hỏi gợi ý của công cụ |

Điểm **Rủi ro x/100** đi kèm cho biết mức độ, càng cao càng nguy hiểm.

### Các phần trong thẻ kết quả

- **Bằng chứng**: lý do cụ thể, ví dụ "Tin nhắn tự xưng là Vietcombank nhưng đường link dẫn tới … không phải tên miền chính thức".
- **Bằng chứng từ cuộc trò chuyện**: khi gửi nhiều ảnh, trích câu liên quan và ghi rõ ảnh số mấy.
- **Bạn nên làm gì**: một bước xác minh an toàn, ví dụ tự mở app chính thức hoặc gọi tổng đài.
- **Đối chiếu cộng đồng**: tên miền có giống các cụm lừa đảo đã được báo cáo không.
- **Địa chỉ đã phát hiện**: đường link tìm thấy trong tin nhắn hoặc ảnh, được viết ở dạng vô hiệu hóa
  (`hxxps://example[.]top`) để không bấm nhầm. **Đừng sửa lại để mở.**
- **Chưa xác minh được**: những gì công cụ chưa kiểm tra được (ví dụ không mở được trang). Mục này không có nghĩa là an toàn.

## 4. Công cụ kiểm tra những gì

- Tổ chức mà tin nhắn tự xưng (ngân hàng, ví điện tử, đơn vị giao hàng, cơ quan nhà nước...) có khớp với tên miền thật của link không.
- Tên miền có nằm trong danh sách lừa đảo đã biết, có nhái tên thương hiệu, dùng ký tự giả, đuôi tên miền hay bị lạm dụng,
  hoặc nằm trên dịch vụ tạo web miễn phí không.
- Tin nhắn có đòi mã OTP, đòi phí để nhận thưởng hoặc hoàn tiền, hay tạo áp lực thời gian không.
- **Mở thử trang đích trong môi trường cô lập** (không phải trên máy của bạn) để xem trang có đòi OTP, số thẻ, mật khẩu, CCCD
  hoặc mời cài ứng dụng APK không.
- Mã QR chuyển khoản (VietQR): đọc thông tin người nhận để bạn đối chiếu.

## 5. Ví dụ

**Tin nhắn giả ngân hàng**

```
[Vietcombank] Tài khoản của Quý khách sẽ bị tạm khoá do chưa cập nhật sinh trắc học. Vui lòng xác thực trước 24h tại vietcombank-xacthuc.top
```

Kết quả: **Nguy hiểm**. Bằng chứng: tin nhắn tự xưng là Vietcombank nhưng link không thuộc tên miền chính thức, tên miền
nhái thương hiệu, đuôi `.top` hay bị lạm dụng, tin nhắn tạo áp lực thời gian.

**Đòi phí để nhận tiền hoàn**

```
MoMo: Bạn được hoàn 680.000đ. Để nhận tiền, vui lòng chuyển trước 49.000đ phí mở hồ sơ tại momo-hoantien.top
```

Kết quả: **Nguy hiểm**. Bằng chứng: hứa hoàn tiền nhưng đòi trả phí trước, link không phải momo.vn.

**Chỉ dán một đường link**

Kết quả thường là **Chưa đủ thông tin** kèm câu hỏi "Bạn dán giúp nội dung tin nhắn đi kèm…", trừ khi bản thân link hoặc trang
đích đã có dấu hiệu rõ (khi đó là Cần cẩn trọng hoặc Nguy hiểm). Hãy dán thêm tin nhắn gốc để có kết quả đầy đủ.

## 6. Giới hạn cần biết

- Công cụ **chỉ kiểm tra nội dung nghi lừa đảo**, không trả lời câu hỏi khác.
- Kết quả có thể sai. "Có vẻ an toàn" không phải là bảo đảm. Với mọi yêu cầu chuyển tiền hoặc cung cấp OTP, hãy tự xác minh qua
  kênh chính thức.
- Một số trang lừa đảo che giấu nội dung với công cụ tự động; khi đó trang được ghi vào "Chưa xác minh được".
- Danh sách tên miền chính thức do nhóm tự tổng hợp, chưa được các tổ chức xác nhận.
- Kẻ gian dùng link thật của ví hoặc ngân hàng để lừa chuyển tiền thì công cụ không phát hiện được qua tên miền.

## 7. Quyền riêng tư

- Nội dung bạn gửi chỉ dùng để kiểm tra. Đường link nghi vấn được mở trong một dịch vụ cô lập trên máy chủ, không phải trên máy bạn.
- Khi bật mô hình AI, nội dung chữ được gửi tới dịch vụ AI (Amazon Bedrock) để phân tích.
- Kết quả được lưu đệm tạm thời trên máy chủ để trả lời nhanh hơn ở lần kiểm tra sau.

## 8. Gặp sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| Ảnh gửi lên nhưng kết quả "Chưa đủ thông tin" | Ảnh mờ hoặc chữ nhỏ: chụp lại rõ hơn hoặc dán nội dung chữ |
| Báo "Chỉ nhận file ảnh, tối đa 6MB mỗi ảnh" | Gửi file ảnh (PNG, JPG) dưới 6MB, tối đa 3 ảnh |
| Báo "rate limit: thử lại sau 1 phút" | Đã gửi quá nhiều lượt trong một phút, chờ rồi gửi lại |
| Trang không tải được | Kiểm tra lại địa chỉ, hoặc liên hệ nhóm vận hành |

Nếu bạn đã lỡ nhập thông tin vào trang lừa đảo: đổi mật khẩu ngay, gọi tổng đài ngân hàng hoặc ví để khóa tài khoản, và báo cáo
tại [canhbao.khonggianmang.gov.vn](https://canhbao.khonggianmang.gov.vn).
