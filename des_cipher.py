class DESCipher:
    """Thuật toán mã hóa DES (Data Encryption Standard) - Phiên bản giáo dục
    
    DES là thuật toán mã hóa khối đối xứng, hoạt động trên blocks 64-bit
    với khóa 56-bit hiệu dụng (64-bit bao gồm 8 bit parity).
    
    Cấu trúc chính:
    1. Initial Permutation (IP) - Hoán vị ban đầu
    2. 16 rounds Feistel Network - Mạng Feistel 16 vòng
    3. Final Permutation (IP⁻¹) - Hoán vị cuối (nghịch đảo IP)
    
    Mỗi round Feistel bao gồm:
    - Expansion (E) - Mở rộng 32→48 bit
    - XOR với round key - Phép XOR với khóa vòng
    - S-box substitution - Thay thế qua bảng S
    - Permutation (P) - Hoán vị cuối
    """
    
    # Bảng hoán vị ban đầu IP (Initial Permutation)
    # Chuyển đổi thứ tự bit đầu vào 64-bit theo pattern cố định
    # Bit 58 của input sẽ thành bit 1 của output, bit 50 thành bit 2, v.v.
    IP = [58, 50, 42, 34, 26, 18, 10, 2,   # Bits 1-8 của output
          60, 52, 44, 36, 28, 20, 12, 4,   # Bits 9-16 của output
          62, 54, 46, 38, 30, 22, 14, 6,   # Bits 17-24 của output
          64, 56, 48, 40, 32, 24, 16, 8,   # Bits 25-32 của output
          57, 49, 41, 33, 25, 17, 9, 1,    # Bits 33-40 của output
          59, 51, 43, 35, 27, 19, 11, 3,   # Bits 41-48 của output
          61, 53, 45, 37, 29, 21, 13, 5,   # Bits 49-56 của output
          63, 55, 47, 39, 31, 23, 15, 7]   # Bits 57-64 của output
    
    # Bảng hoán vị cuối IP⁻¹ (Inverse Initial Permutation)
    # Là nghịch đảo của IP, hoàn tác quá trình hoán vị ban đầu
    # Được áp dụng sau 16 rounds để tạo ra ciphertext cuối cùng
    IP_INV = [40, 8, 48, 16, 56, 24, 64, 32,   # Bits 1-8 của output
              39, 7, 47, 15, 55, 23, 63, 31,   # Bits 9-16 của output
              38, 6, 46, 14, 54, 22, 62, 30,   # Bits 17-24 của output
              37, 5, 45, 13, 53, 21, 61, 29,   # Bits 25-32 của output
              36, 4, 44, 12, 52, 20, 60, 28,   # Bits 33-40 của output
              35, 3, 43, 11, 51, 19, 59, 27,   # Bits 41-48 của output
              34, 2, 42, 10, 50, 18, 58, 26,   # Bits 49-56 của output
              33, 1, 41, 9, 49, 17, 57, 25]    # Bits 57-64 của output
    
    # Bảng mở rộng E (Expansion Table)
    # Mở rộng nửa phải 32-bit thành 48-bit cho hàm Feistel
    # Một số bit được lặp lại để tạo độ khuếch tán (diffusion)
    # Ví dụ: bit 32 và bit 1 đều xuất hiện ở đầu và cuối
    E = [32, 1, 2, 3, 4, 5,      # Bits 1-6 của output (bit 32 được lặp)
         4, 5, 6, 7, 8, 9,       # Bits 7-12 (bit 4,5 được lặp)
         8, 9, 10, 11, 12, 13,   # Bits 13-18 (bit 8,9 được lặp)
         12, 13, 14, 15, 16, 17, # Bits 19-24 (bit 12,13 được lặp)
         16, 17, 18, 19, 20, 21, # Bits 25-30 (bit 16,17 được lặp)
         20, 21, 22, 23, 24, 25, # Bits 31-36 (bit 20,21 được lặp)
         24, 25, 26, 27, 28, 29, # Bits 37-42 (bit 24,25 được lặp)
         28, 29, 30, 31, 32, 1]  # Bits 43-48 (bit 28,29,32,1 được lặp)
    
    # S-boxes (Substitution boxes) - 8 S-boxes chuẩn DES giống hệt Java
    S_BOXES = [
        # S1
        [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
         [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
         [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
         [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
        # S2
        [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
         [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
         [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
         [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
        # S3
        [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
         [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
         [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
         [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
        # S4
        [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
         [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
         [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
         [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
        # S5
        [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
         [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
         [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
         [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
        # S6
        [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
         [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
         [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
         [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
        # S7
        [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
         [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
         [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
         [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
        # S8
        [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
         [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
         [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
         [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]
    ]
    
    # Bảng hoán vị P (giống Java)
    P = [16, 7, 20, 21, 29, 12, 28, 17,
         1, 15, 23, 26, 5, 18, 31, 10,
         2, 8, 24, 14, 32, 27, 3, 9,
         19, 13, 30, 6, 22, 11, 4, 25]
    
    # Bảng PC1 - Key schedule permutation 1 (64→56 bit)
    PC1 = [57, 49, 41, 33, 25, 17, 9,
           1, 58, 50, 42, 34, 26, 18,
           10, 2, 59, 51, 43, 35, 27,
           19, 11, 3, 60, 52, 44, 36,
           63, 55, 47, 39, 31, 23, 15,
           7, 62, 54, 46, 38, 30, 22,
           14, 6, 61, 53, 45, 37, 29,
           21, 13, 5, 28, 20, 12, 4]
    
    # Bảng PC2 - Key schedule permutation 2 (56→48 bit)
    PC2 = [14, 17, 11, 24, 1, 5,
           3, 28, 15, 6, 21, 10,
           23, 19, 12, 4, 26, 8,
           16, 7, 27, 20, 13, 2,
           41, 52, 31, 37, 47, 55,
           30, 40, 51, 45, 33, 48,
           44, 49, 39, 56, 34, 53,
           46, 42, 50, 36, 29, 32]
    
    # Số lượng left shifts cho mỗi round
    SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
    
    @staticmethod
    def text_to_binary(text):
        """Chuyển đổi text thành chuỗi binary với padding
        
        Args:
            text (str): Văn bản đầu vào
            
        Returns:
            str: Chuỗi binary với độ dài là bội số của 64
            
        Process:
            1. Chuyển mỗi ký tự thành 8-bit binary (ASCII)
            2. Nối các bit lại thành chuỗi dài
            3. Thêm padding (null bytes) để độ dài chia hết cho 64
        """
        # Bước 1: Chuyển mỗi ký tự thành 8-bit binary
        binary = ''.join(format(ord(c), '08b') for c in text)
        
        # Bước 2: Padding để độ dài là bội số của 64 (DES block size)
        while len(binary) % 64 != 0:
            binary += '00000000'  # Thêm null byte (8 bit 0)
            
        return binary
    
    @staticmethod
    def binary_to_text(binary):
        """Chuyển chuỗi binary về text, bỏ qua padding
        
        Args:
            binary (str): Chuỗi binary (bội số của 8)
            
        Returns:
            str: Văn bản đã giải mã (không có null bytes)
        """
        text = ''
        # Xử lý từng byte (8 bit)
        for i in range(0, len(binary), 8):
            byte = binary[i:i+8]
            if len(byte) == 8:  # Đảm bảo byte đầy đủ
                char_code = int(byte, 2)  # Chuyển binary thành số
                if char_code != 0:  # Bỏ qua null bytes (padding)
                    text += chr(char_code)  # Chuyển ASCII thành ký tự
        return text
    
    @staticmethod
    def permute(data, table):
        """Thực hiện hoán vị bit theo bảng cho trước
        
        Args:
            data (str): Chuỗi binary đầu vào
            table (list): Bảng hoán vị (các chỉ số bit)
            
        Returns:
            str: Chuỗi binary sau hoán vị
            
        Lưu ý: Bảng sử dụng chỉ số bắt đầu từ 1 (không phải 0)
        """
        return ''.join(data[i-1] for i in table)  # i-1 vì bảng bắt đầu từ 1
    
    @staticmethod
    def xor(a, b):
        """Phép XOR (Exclusive OR) giữa hai chuỗi binary cùng độ dài
        
        Args:
            a, b (str): Hai chuỗi binary cùng độ dài
            
        Returns:
            str: Kết quả XOR (1 nếu khác nhau, 0 nếu giống nhau)
            
        XOR Truth Table:
        0 XOR 0 = 0
        0 XOR 1 = 1  
        1 XOR 0 = 1
        1 XOR 1 = 0
        """
        return ''.join('1' if x != y else '0' for x, y in zip(a, b))
    
    @staticmethod
    def s_box_substitution(data):
        """Thay thế 48-bit thành 32-bit qua 8 S-boxes
        
        Args:
            data (str): Chuỗi 48-bit (output của XOR giữa expanded R và round key)
            
        Returns:
            str: Chuỗi 32-bit sau khi thay thế
            
        Process:
            1. Chia 48-bit thành 8 khối 6-bit
            2. Mỗi khối đi qua 1 S-box tương ứng
            3. Mỗi S-box: 6-bit input → 4-bit output
            4. Kết quả: 8 × 4 = 32 bit
            
        S-box lookup:
            - Bit đầu + bit cuối = row (0-3)
            - 4 bit giữa = column (0-15)
        """
        result = ''
        
        # Xử lý 8 khối 6-bit (48 ÷ 6 = 8)
        for i in range(0, 48, 6):
            block = data[i:i+6]  # Lấy khối 6-bit
            
            if len(block) == 6:
                # Tính row: bit đầu (0) + bit cuối (5)
                row = int(block[0] + block[5], 2)  # 2-bit → 0-3
                
                # Tính column: 4 bit giữa (1,2,3,4)
                col = int(block[1:5], 2)  # 4-bit → 0-15
                
                # Chọn S-box tương ứng (S1, S2, ..., S8)
                s_box_idx = i // 6  # 0,1,2,...,7
                
                if s_box_idx < len(DESCipher.S_BOXES):
                    # Lookup giá trị trong S-box[row][col]
                    val = DESCipher.S_BOXES[s_box_idx][row][col]
                    # Chuyển giá trị (0-15) thành 4-bit binary
                    result += format(val, '04b')
                    
        return result  # 32-bit output
    
    @staticmethod
    def generate_round_keys(key_int):
        """Tạo 16 subkeys chuẩn DES giống Java
        
        Args:
            key_int (int): Khóa 64-bit dưới dạng integer
            
        Returns:
            list: 16 subkeys, mỗi cái là integer 48-bit
        """
        subkeys = []
        
        # Bước 1: Áp dụng PC1 permutation (64→56 bit)
        key_56 = DESCipher.permutation_int(key_int, DESCipher.PC1, 64)
        
        # Bước 2: Chia thành C và D (mỗi nửa 28 bit)
        C = (key_56 >> 28) & 0x0FFFFFFF  # 28 bit trái
        D = key_56 & 0x0FFFFFFF          # 28 bit phải
        
        # Bước 3: Tạo 16 subkeys
        for round_num in range(16):
            # Left circular shift
            shift_amount = DESCipher.SHIFTS[round_num]
            C = ((C << shift_amount) | (C >> (28 - shift_amount))) & 0x0FFFFFFF
            D = ((D << shift_amount) | (D >> (28 - shift_amount))) & 0x0FFFFFFF
            
            # Kết hợp C và D
            CD = (C << 28) | D
            
            # Áp dụng PC2 permutation (56→48 bit)
            subkey = DESCipher.permutation_int(CD, DESCipher.PC2, 56)
            subkeys.append(subkey)
        
        return subkeys
    
    @staticmethod
    def permutation_int(block, perm_table, input_bits):
        """Thực hiện permutation trên integer (giống Java)"""
        result = 0
        for i, pos in enumerate(perm_table):
            result <<= 1
            result |= (block >> (input_bits - pos)) & 0x01
        return result
    
    @staticmethod
    def feistel_function_int(right, round_key):
        """Hàm Feistel chuẩn DES với integer operations (giống Java)"""
        # Expansion: 32-bit -> 48-bit
        expanded = DESCipher.permutation_int(right, DESCipher.E, 32)
        
        # XOR với round key
        xored = expanded ^ round_key
        
        # S-box substitution: 48-bit -> 32-bit
        result = DESCipher.s_box_substitution_int(xored)
        
        # P permutation
        result = DESCipher.permutation_int(result, DESCipher.P, 32)
        
        return result & 0xFFFFFFFF
    
    @staticmethod
    def s_box_substitution_int(block):
        """S-box substitution với integer (giống Java)"""
        result = 0
        for i in range(8):
            # Lấy 6-bit input cho S-box thứ i
            s_box_input = (block >> (42 - 6 * i)) & 0x3F
            
            # Tính row và column
            row = ((s_box_input & 0x20) >> 4) | (s_box_input & 0x01)
            col = (s_box_input >> 1) & 0x0F
            
            # Lookup S-box và shift kết quả
            result <<= 4
            result |= DESCipher.S_BOXES[i][row][col]
        
        return result
    
    @staticmethod
    def des_function_int(block, subkeys, is_encrypt):
        """Hàm DES chính với integer operations (giống Java)"""
        # Initial permutation
        block = DESCipher.permutation_int(block, DESCipher.IP, 64)
        
        # Chia thành L và R
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        # 16 rounds
        for round_num in range(16):
            temp_R = R
            
            # Chọn subkey theo hướng (encrypt/decrypt)
            if is_encrypt:
                subkey = subkeys[round_num]
            else:
                subkey = subkeys[15 - round_num]
            
            # Feistel function
            R = DESCipher.feistel_function_int(R, subkey)
            R ^= L
            L = temp_R
        
        # Kết hợp R + L (chú ý: R trước!)
        block = (R << 32) | (L & 0xFFFFFFFF)
        
        # Final permutation
        block = DESCipher.permutation_int(block, DESCipher.IP_INV, 64)
        
        return block
    
    @staticmethod
    def encrypt_int(plaintext, key_int):
        """Mã hóa 64-bit block (giống Java)"""
        subkeys = DESCipher.generate_round_keys(key_int)
        return DESCipher.des_function_int(plaintext, subkeys, True)
    
    @staticmethod
    def decrypt_int(ciphertext, key_int):
        """Giải mã 64-bit block (giống Java)"""
        subkeys = DESCipher.generate_round_keys(key_int)
        return DESCipher.des_function_int(ciphertext, subkeys, False)
    
    @staticmethod
    def text_to_int64(text):
        """Chuyển text thành các 64-bit integers"""
        # Padding text để độ dài chia hết cho 8
        while len(text) % 8 != 0:
            text += '\0'
        
        blocks = []
        for i in range(0, len(text), 8):
            block_text = text[i:i+8]
            block_int = 0
            for j, char in enumerate(block_text):
                block_int |= ord(char) << (56 - 8 * j)
            blocks.append(block_int)
        
        return blocks
    
    @staticmethod
    def int64_to_text(blocks):
        """Chuyển các 64-bit integers về text"""
        text = ''
        for block in blocks:
            for i in range(8):
                byte_val = (block >> (56 - 8 * i)) & 0xFF
                if byte_val != 0:  # Bỏ qua null bytes
                    text += chr(byte_val)
        return text
    
    @staticmethod
    def key_to_int64(key):
        """Chuyển key string thành 64-bit integer"""
        if len(key) < 8:
            key = (key * 8)[:8]
        
        key_int = 0
        for i, char in enumerate(key[:8]):
            key_int |= ord(char) << (56 - 8 * i)
        
        return key_int
    
    @staticmethod
    def des_encode(text, key):
        """Mã hóa DES chuẩn (giống Java)"""
        # Chuyển input thành 64-bit blocks
        plaintext_blocks = DESCipher.text_to_int64(text)
        key_int = DESCipher.key_to_int64(key)
        
        # Mã hóa từng block
        encrypted_blocks = []
        for block in plaintext_blocks:
            encrypted_block = DESCipher.encrypt_int(block, key_int)
            encrypted_blocks.append(encrypted_block)
        
        # Chuyển về hex string
        hex_result = ''
        for block in encrypted_blocks:
            hex_result += format(block, '016X')
        
        return hex_result
    
    @staticmethod
    def des_decode(hex_ciphertext, key):
        """Giải mã DES chuẩn (giống Java)"""
        key_int = DESCipher.key_to_int64(key)
        
        # Chuyển hex thành 64-bit blocks
        encrypted_blocks = []
        for i in range(0, len(hex_ciphertext), 16):
            hex_block = hex_ciphertext[i:i+16]
            if len(hex_block) == 16:
                block_int = int(hex_block, 16)
                encrypted_blocks.append(block_int)
        
        # Giải mã từng block
        decrypted_blocks = []
        for block in encrypted_blocks:
            decrypted_block = DESCipher.decrypt_int(block, key_int)
            decrypted_blocks.append(decrypted_block)
        
        # Chuyển về text
        return DESCipher.int64_to_text(decrypted_blocks)