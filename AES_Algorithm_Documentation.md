# Tài liệu Thuật toán AES (Advanced Encryption Standard)

## 1. Tổng quan về AES

### 1.1 Giới thiệu
AES (Advanced Encryption Standard) là thuật toán mã hóa khối đối xứng được Viện Tiêu chuẩn và Công nghệ Quốc gia Mỹ (NIST) chấp nhận làm tiêu chuẩn vào năm 2001, thay thế cho DES.

### 1.2 Đặc điểm chính
- **Block size**: 128 bit (16 bytes) - cố định
- **Key sizes**: 128, 192, 256 bit (AES-128, AES-192, AES-256)
- **Rounds**: 10 rounds (AES-128), 12 rounds (AES-192), 14 rounds (AES-256)
- **Cấu trúc**: Substitution-Permutation Network (SPN)

### 1.3 So sánh với DES
| Đặc điểm | DES | AES |
|----------|-----|-----|
| Block size | 64 bit | 128 bit |
| Key size | 56 bit hiệu dụng | 128/192/256 bit |
| Rounds | 16 | 10/12/14 |
| Cấu trúc | Feistel Network | SPN |
| Bảo mật | Không an toàn (2^56) | An toàn (2^128+) |

## 2. Cấu trúc thuật toán AES-128

### 2.1 State Matrix
AES hoạt động trên **State** - ma trận 4×4 bytes (16 bytes = 128 bit):
```
s0,0  s0,1  s0,2  s0,3
s1,0  s1,1  s1,2  s1,3
s2,0  s2,1  s2,2  s2,3
s3,0  s3,1  s3,2  s3,3
```

### 2.2 Quy trình mã hóa AES-128
1. **Key Expansion**: Tạo 11 round keys từ master key
2. **Initial Round**: AddRoundKey
3. **9 Main Rounds**: SubBytes → ShiftRows → MixColumns → AddRoundKey
4. **Final Round**: SubBytes → ShiftRows → AddRoundKey (không có MixColumns)

## 3. Các phép biến đổi trong AES

### 3.1 SubBytes Transformation
**Mục đích**: Tạo tính phi tuyến (non-linearity)

**Cách thực hiện**:
- Thay thế mỗi byte trong state bằng S-box
- S-box được tính toán dựa trên nghịch đảo trong trường Galois GF(2^8)
- 256 giá trị được định nghĩa trước

**Ví dụ**:
```
Input byte:  0x19 (25 decimal)
S-box[0x19]: 0xd4 (212 decimal)
```

### 3.2 ShiftRows Transformation
**Mục đích**: Tạo độ khuếch tán (diffusion) giữa các cột

**Cách thực hiện**:
- Hàng 0: không dịch chuyển
- Hàng 1: dịch trái 1 vị trí
- Hàng 2: dịch trái 2 vị trí
- Hàng 3: dịch trái 3 vị trí

**Ví dụ**:
```
Trước ShiftRows:        Sau ShiftRows:
s0,0  s0,1  s0,2  s0,3   s0,0  s0,1  s0,2  s0,3
s1,0  s1,1  s1,2  s1,3   s1,1  s1,2  s1,3  s1,0
s2,0  s2,1  s2,2  s2,3   s2,2  s2,3  s2,0  s2,1
s3,0  s3,1  s3,2  s3,3   s3,3  s3,0  s3,1  s3,2
```

### 3.3 MixColumns Transformation
**Mục đích**: Tạo độ khuếch tán mạnh trong mỗi cột

**Cách thực hiện**:
- Nhân mỗi cột với ma trận cố định trong trường Galois GF(2^8)
- Ma trận MixColumns:
```
[2 3 1 1]
[1 2 3 1]
[1 1 2 3]
[3 1 1 2]
```

**Phép nhân Galois**:
- Khác với phép nhân số nguyên thông thường
- Sử dụng polynomial bất khả quy: x^8 + x^4 + x^3 + x + 1
- Ví dụ: 2 × 0x53 = 0xa6 trong GF(2^8)

### 3.4 AddRoundKey Transformation
**Mục đích**: Kết hợp dữ liệu với khóa

**Cách thực hiện**:
- XOR từng byte của state với round key tương ứng
- Đây là bước duy nhất sử dụng key trong mỗi round

## 4. Key Expansion (Mở rộng khóa)

### 4.1 Mục đích
Tạo 11 round keys (44 words = 176 bytes) từ master key 128-bit (16 bytes)

### 4.2 Quy trình
1. **Round key 0**: Chính là master key
2. **Các round key tiếp theo**: Được tạo từ round key trước đó
3. **Sử dụng**: SubWord, RotWord, XOR với Rcon

### 4.3 Các hàm phụ trợ
- **RotWord**: Xoay word lên 1 byte
- **SubWord**: Áp dụng S-box cho từng byte
- **Rcon**: Round constants [0x01, 0x02, 0x04, 0x08, ...]

### 4.4 Ví dụ Key Expansion
```
Master Key: 2b7e151628aed2a6abf7158809cf4f3c
Round 0:    2b7e151628aed2a6abf7158809cf4f3c
Round 1:    a0fafe1788542cb123a339392a6c7605
Round 2:    f2c295f27a96b9435935807a7359f67f
...
```

## 5. Quá trình giải mã AES

### 5.1 Nguyên tắc
Giải mã AES thực hiện các phép biến đổi nghịch đảo theo thứ tự ngược lại:

### 5.2 Các phép nghịch đảo
- **InvSubBytes**: Sử dụng Inverse S-box
- **InvShiftRows**: Dịch chuyển ngược (dịch phải)
- **InvMixColumns**: Nhân với ma trận nghịch đảo
- **AddRoundKey**: Giống như mã hóa (XOR có tính chất nghịch đảo)

### 5.3 Quy trình giải mã AES-128
1. **AddRoundKey** với round key 10
2. **InvShiftRows** → **InvSubBytes**
3. **9 rounds**: AddRoundKey → InvMixColumns → InvShiftRows → InvSubBytes
4. **AddRoundKey** với round key 0

## 6. Tính bảo mật của AES

### 6.1 Độ phức tạp tấn công
- **AES-128**: 2^128 phép thử (≈ 3.4 × 10^38)
- **AES-192**: 2^192 phép thử
- **AES-256**: 2^256 phép thử

### 6.2 Các loại tấn công đã biết
- **Differential Cryptanalysis**: Không hiệu quả với AES
- **Linear Cryptanalysis**: Không hiệu quả với AES
- **Side-channel attacks**: Cần bảo vệ implementation
- **Related-key attacks**: Chỉ ảnh hưởng trong trường hợp đặc biệt

### 6.3 Thời gian phá mã ước tính
Với máy tính hiện tại (2024):
- **DES**: Vài giờ đến vài ngày
- **AES-128**: Hàng tỷ tỷ năm (không khả thi)

## 7. Ứng dụng thực tế

### 7.1 Các chế độ hoạt động
- **ECB** (Electronic Codebook): Đơn giản nhưng không an toàn
- **CBC** (Cipher Block Chaining): Phổ biến, cần IV
- **CTR** (Counter): Có thể song song hóa
- **GCM** (Galois/Counter Mode): Vừa mã hóa vừa xác thực

### 7.2 Ứng dụng
- **HTTPS/TLS**: Bảo mật web
- **VPN**: Mã hóa kết nối mạng
- **File encryption**: Mã hóa tệp tin
- **Database encryption**: Bảo vệ cơ sở dữ liệu
- **Mobile apps**: Bảo mật ứng dụng di động

## 8. Implementation trong Python

### 8.1 Cấu trúc code
```python
class AESCipher:
    # S-box và các bảng tra cứu
    S_BOX = [...]
    INV_S_BOX = [...]
    RCON = [...]
    
    # Các phép biến đổi
    def sub_bytes(state): ...
    def shift_rows(state): ...
    def mix_columns(state): ...
    def add_round_key(state, round_key): ...
    
    # Key expansion
    def key_expansion(key): ...
    
    # Mã hóa/giải mã
    def aes_encrypt_block(plaintext, round_keys): ...
    def aes_decrypt_block(ciphertext, round_keys): ...
```

### 8.2 Đặc điểm implementation
- **Padding**: PKCS#7 để xử lý dữ liệu không chia hết cho 16
- **Key handling**: Tự động chuẩn hóa key về 16 bytes
- **Output format**: Hex string để dễ hiển thị

## 9. So sánh hiệu suất

### 9.1 Tốc độ
| Thuật toán | Tốc độ (MB/s) | Ghi chú |
|------------|---------------|---------|
| DES | ~25 | Chậm do 16 rounds |
| 3DES | ~8 | Rất chậm (3× DES) |
| AES-128 | ~200 | Nhanh nhờ tối ưu hóa |
| AES-256 | ~150 | Chậm hơn do nhiều rounds |

### 9.2 Bộ nhớ
- **DES**: ~2KB (S-boxes, permutation tables)
- **AES**: ~1KB (S-box, inverse S-box, Rcon)

## 10. Kết luận

### 10.1 Ưu điểm của AES
- **Bảo mật cao**: Chưa có tấn công thực tế hiệu quả
- **Hiệu suất tốt**: Nhanh trên cả phần cứng và phần mềm
- **Linh hoạt**: Nhiều key size và chế độ hoạt động
- **Chuẩn hóa**: Được chấp nhận rộng rãi toàn cầu

### 10.2 Nhược điểm
- **Phức tạp hơn DES**: Khó implement chính xác
- **Side-channel**: Cần cẩn thận khi implement
- **Quantum threat**: Có thể bị phá bởi máy tính lượng tử

### 10.3 Khuyến nghị sử dụng
- **Sử dụng AES-128** cho hầu hết ứng dụng
- **AES-256** cho dữ liệu cực kỳ nhạy cảm
- **Luôn sử dụng chế độ an toàn** (CBC, GCM)
- **Quản lý key cẩn thận** và sử dụng IV/nonce ngẫu nhiên

---

*Tài liệu này cung cấp cái nhìn tổng quan về thuật toán AES. Để hiểu sâu hơn, nên tham khảo thêm các tài liệu chuyên môn và thực hành implementation.*