def md5_hash(text):
    """Tính giá trị MD5 của chuỗi"""
    
    # Chuyển chuỗi thành bytes
    message = text.encode('utf-8')
    
    # Khởi tạo 4 giá trị hash ban đầu
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    
    # Thêm padding vào message
    msg_len = len(message)
    message += b'\x80'  # Thêm bit 1
    
    # Thêm các bit 0 để độ dài chia hết cho 64 (còn dư 8 byte)
    while len(message) % 64 != 56:
        message += b'\x00'
    
    # Thêm độ dài gốc vào cuối
    message += (msg_len * 8).to_bytes(8, 'little')
    
    # Xử lý từng khối 64 bytes
    for chunk_start in range(0, len(message), 64):
        chunk = message[chunk_start:chunk_start + 64]
        
        # Chia khối thành 16 số 32-bit
        w = []
        for i in range(16):
            w.append(int.from_bytes(chunk[i*4:(i+1)*4], 'little'))
        
        # Khởi tạo các biến làm việc
        a, b, c, d = h
        
        # Vòng lặp chính - 64 lần lặp
        for i in range(64):
            if i < 16:
                f = (b & c) | (~b & d)
                g = i
            elif i < 32:
                f = (d & b) | (~d & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | ~d)
                g = (7 * i) % 16
            
            # Bảng hằng số MD5
            k = [0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
                 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
                 0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
                 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
                 0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA,
                 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
                 0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED,
                 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
                 0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
                 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
                 0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05,
                 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
                 0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039,
                 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
                 0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
                 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391]
            
            # Số bit dịch trái
            s = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
            
            # Tính toán MD5
            f = (f + a + k[i] + w[g]) & 0xFFFFFFFF
            a, b, c, d = d, (b + ((f << s[i]) | (f >> (32 - s[i])))) & 0xFFFFFFFF, b, c
        
        # Cộng kết quả vào hash tổng
        h[0] = (h[0] + a) & 0xFFFFFFFF
        h[1] = (h[1] + b) & 0xFFFFFFFF
        h[2] = (h[2] + c) & 0xFFFFFFFF
        h[3] = (h[3] + d) & 0xFFFFFFFF
    
    # Tạo kết quả cuối cùng
    digest = b''
    for i in range(4):
        digest += h[i].to_bytes(4, 'little')
    
    return digest.hex()

# Chương trình chính
if __name__ == "__main__":
    print("=== CHƯƠNG TRÌNH TÍNH HASH MD5 ===")
    
    # Nhập chuỗi từ người dùng
    input_text = input("Nhập chuỗi cần băm: ")
    
    # Tính MD5
    md5_result = md5_hash(input_text)
    
    # Hiển thị kết quả
    print(f"\nChuỗi gốc: {input_text}")
    print(f"MD5 Hash: {md5_result}")
    print(f"Độ dài: {len(md5_result)} ký tự hex")