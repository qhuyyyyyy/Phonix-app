# Phonix

Phonix là app nhắn tin viết bằng Rust. Nó chạy trong một file duy nhất, mở lên là có màn hình chào, bấm Install rồi đăng nhập. Toàn bộ app nặng chưa tới 3 MB. Server chạy nền dùng khoảng 5 MB RAM lúc rảnh.

<p align="center"><img src="assets/logo.svg" width="160" alt="Logo Phonix"></p>

## Có gì trong app

Chat theo kênh, danh sách người đang online, lịch sử chat được lưu lại. Gọi thoại, gọi video và chia sẻ màn hình chạy qua WebRTC, có STUN và TURN công khai để hai máy khác mạng vẫn nối được với nhau. Cuộc gọi mã hóa đầu cuối, server chỉ chuyển tín hiệu bắt tay.

Trang trí không mất tiền. Khung avatar, màu avatar, banner hồ sơ và theme đều mở sẵn cho mọi tài khoản. Bấm vào tên một người sẽ thấy hồ sơ của họ, kèm ngày tham gia.

App có 14 ngôn ngữ. Lần đầu mở, app tự chọn theo ngôn ngữ của máy. Muốn đổi thì chọn ở nút ngôn ngữ trên thanh trên cùng.

Mỗi tin nhắn có nút báo cáo. Hệ thống chấm điểm theo nội dung và ngữ cảnh, ví dụ câu đùa giữa bạn bè sẽ bị trừ điểm thay vì bị phạt. Điểm cao chỉ gắn cờ để người thật xem lại. App không tự khóa tài khoản của ai.

Có nút báo lỗi gửi thẳng cho admin. Admin xem danh sách lỗi bằng khóa riêng đặt trong biến môi trường `PHONIX_ADMIN_KEY`.

## Bảo mật

Mật khẩu được băm bằng Argon2id. Token phiên đăng nhập chỉ lưu bản băm SHA-256 ở server. Đăng nhập sai 5 lần thì tài khoản bị khóa 5 phút. Nội dung người dùng gửi lên đều được escape trước khi hiển thị.

Bản cập nhật tự tải về khi có bản mới, nhưng chỉ cài khi SHA-256 khớp với manifest. Sai checksum thì app hủy cập nhật và giữ bản cũ.

Mã nguồn mở theo giấy phép MIT. Khóa admin, khóa ký bản phát hành và ngưỡng kiểm duyệt chi tiết của máy chủ chính thức không nằm trong repo.

## Chạy thử

Tải `Phonix.exe`, bấm đúp. App tự mở trình duyệt tới giao diện của nó.

Từ mã nguồn:

```bash
cargo run --release
```

Mặc định app chạy ở cổng 8787. Đổi cổng bằng biến `PORT`. Dữ liệu tài khoản và tin nhắn lưu ở `%APPDATA%\Phonix` trên Windows, `~/.local/share/Phonix` trên Linux. Đặt `PHONIX_DATA` nếu muốn lưu chỗ khác.

Muốn bạn bè ở xa vào cùng một nơi, chạy một máy chủ Phonix công khai rồi mọi người kết nối vào đó. File exe chạy trên máy cá nhân chỉ phục vụ mạng nội bộ của máy đó.

## Giấy phép

MIT. Xem file `LICENSE`.
