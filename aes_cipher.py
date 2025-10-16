class AESCipher:
    """
    Thuật toán mã hóa AES (Advanced Encryption Standard) - AES-128
    
    AES là thuật toán mã hóa khối đối xứng hiện đại, thay thế DES.
    Đặc điểm:
    - Block size: 128 bit (16 bytes)
    - Key sizes: 128, 192, 256 bit (implementation này dùng AES-128)
    - Rounds: 10 rounds cho AES-128
    - Cấu trúc: Substitution-Permutation Network (SPN)
    
    Cấu trúc mỗi round:
    1. SubBytes - Thay thế byte qua S-box
    2. ShiftRows - Dịch chuyển hàng
    3. MixColumns - Trộn cột (trừ round cuối)
    4. AddRoundKey - XOR với round key
    """
    
    # S-box cho SubBytes transformation trong trường Galois GF(2^8)
    S_BOX = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    ]
    
    # Inverse S-box cho InvSubBytes (giải mã)
    INV_S_BOX = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    ]
    
    # Round constants cho key expansion
    # Được sử dụng trong thuật toán tạo round keys
    RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]
    
    @staticmethod
    def sub_bytes(state):
        """
        SubBytes transformation - Thay thế mỗi byte trong state bằng S-box
        
        Args:
            state (list): Ma trận 4x4 bytes (16 bytes tổng cộng)
            
        Returns:
            list: Ma trận 4x4 sau khi thay thế
            
        Mục đích: Tạo tính phi tuyến (non-linearity) cho thuật toán
        """
        # Áp dụng S-box cho từng byte trong ma trận 4x4
        for i in range(4):
            for j in range(4):
                state[i][j] = AESCipher.S_BOX[state[i][j]]
        return state
    
    @staticmethod
    def inv_sub_bytes(state):
        """
        Inverse SubBytes - Phép nghịch đảo của SubBytes (dùng cho giải mã)
        """
        for i in range(4):
            for j in range(4):
                state[i][j] = AESCipher.INV_S_BOX[state[i][j]]
        return state
    
    @staticmethod
    def shift_rows(state):
        """
        ShiftRows transformation - Dịch chuyển các hàng theo pattern cố định
        
        Args:
            state (list): Ma trận 4x4 bytes
            
        Returns:
            list: Ma trận sau khi dịch chuyển hàng
            
        Pattern dịch chuyển:
        - Hàng 0: không dịch
        - Hàng 1: dịch trái 1 vị trí
        - Hàng 2: dịch trái 2 vị trí  
        - Hàng 3: dịch trái 3 vị trí
        
        Mục đích: Tạo độ khuếch tán (diffusion) giữa các cột
        """
        # Hàng 0: không thay đổi
        # Hàng 1: dịch trái 1 vị trí
        state[1] = state[1][1:] + state[1][:1]
        # Hàng 2: dịch trái 2 vị trí
        state[2] = state[2][2:] + state[2][:2]
        # Hàng 3: dịch trái 3 vị trí
        state[3] = state[3][3:] + state[3][:3]
        return state
    
    @staticmethod
    def inv_shift_rows(state):
        """
        Inverse ShiftRows - Dịch chuyển ngược lại (dùng cho giải mã)
        """
        # Dịch ngược: dịch phải thay vì trái
        state[1] = state[1][-1:] + state[1][:-1]  # Dịch phải 1
        state[2] = state[2][-2:] + state[2][:-2]  # Dịch phải 2
        state[3] = state[3][-3:] + state[3][:-3]  # Dịch phải 3
        return state
    
    @staticmethod
    def gf_multiply(a, b):
        """
        Phép nhân trong trường Galois GF(2^8)
        
        Args:
            a, b (int): Hai số 8-bit cần nhân
            
        Returns:
            int: Kết quả phép nhân trong GF(2^8)
            
        Lưu ý: Đây là phép nhân đặc biệt trong toán học trường hữu hạn,
        khác với phép nhân số nguyên thông thường.
        Sử dụng polynomial bất khả quy: x^8 + x^4 + x^3 + x + 1
        """
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            high_bit = a & 0x80
            a <<= 1
            if high_bit:
                a ^= 0x1b  # Polynomial bất khả quy
            b >>= 1
        return result & 0xff
    
    @staticmethod
    def mix_columns(state):
        """
        MixColumns transformation - Trộn các cột bằng phép nhân ma trận
        
        Args:
            state (list): Ma trận 4x4 bytes
            
        Returns:
            list: Ma trận sau khi trộn cột
            
        Mỗi cột được nhân với ma trận cố định:
        [2 3 1 1]
        [1 2 3 1]  
        [1 1 2 3]
        [3 1 1 2]
        
        Phép nhân thực hiện trong trường Galois GF(2^8)
        Mục đích: Tạo độ khuếch tán mạnh giữa các byte trong cột
        """
        for col in range(4):
            # Lưu cột gốc
            c0, c1, c2, c3 = state[0][col], state[1][col], state[2][col], state[3][col]
            
            # Áp dụng ma trận MixColumns
            state[0][col] = AESCipher.gf_multiply(2, c0) ^ AESCipher.gf_multiply(3, c1) ^ c2 ^ c3
            state[1][col] = c0 ^ AESCipher.gf_multiply(2, c1) ^ AESCipher.gf_multiply(3, c2) ^ c3
            state[2][col] = c0 ^ c1 ^ AESCipher.gf_multiply(2, c2) ^ AESCipher.gf_multiply(3, c3)
            state[3][col] = AESCipher.gf_multiply(3, c0) ^ c1 ^ c2 ^ AESCipher.gf_multiply(2, c3)
        
        return state
    
    @staticmethod
    def inv_mix_columns(state):
        """
        Inverse MixColumns - Phép nghịch đảo của MixColumns (dùng cho giải mã)
        
        Sử dụng ma trận nghịch đảo:
        [14 11 13  9]
        [ 9 14 11 13]
        [13  9 14 11]
        [11 13  9 14]
        """
        for col in range(4):
            c0, c1, c2, c3 = state[0][col], state[1][col], state[2][col], state[3][col]
            
            state[0][col] = (AESCipher.gf_multiply(14, c0) ^ AESCipher.gf_multiply(11, c1) ^ 
                           AESCipher.gf_multiply(13, c2) ^ AESCipher.gf_multiply(9, c3))
            state[1][col] = (AESCipher.gf_multiply(9, c0) ^ AESCipher.gf_multiply(14, c1) ^ 
                           AESCipher.gf_multiply(11, c2) ^ AESCipher.gf_multiply(13, c3))
            state[2][col] = (AESCipher.gf_multiply(13, c0) ^ AESCipher.gf_multiply(9, c1) ^ 
                           AESCipher.gf_multiply(14, c2) ^ AESCipher.gf_multiply(11, c3))
            state[3][col] = (AESCipher.gf_multiply(11, c0) ^ AESCipher.gf_multiply(13, c1) ^ 
                           AESCipher.gf_multiply(9, c2) ^ AESCipher.gf_multiply(14, c3))
        
        return state
    
    @staticmethod
    def add_round_key(state, round_key):
        """
        AddRoundKey transformation - XOR state với round key
        
        Args:
            state (list): Ma trận 4x4 bytes (column-major)
            round_key (list): Round key 4x4 bytes (column-major)
            
        Returns:
            list: Ma trận sau khi XOR với round key
        """
        for col in range(4):
            for row in range(4):
                state[col][row] ^= round_key[col][row]
        return state
    
    @staticmethod
    def key_expansion(key):
        """
        Key Expansion - Tạo 11 round keys từ master key 128-bit
        
        Args:
            key (bytes): Master key 16 bytes (128 bit)
            
        Returns:
            list: 11 round keys, mỗi cái là ma trận 4x4 (column-major)
        """
        Nk = 4
        Nr = 10
        Nb = 4
        w = [0] * (Nb * (Nr + 1))
        for i in range(Nk):
            w[i] = [key[4 * i + j] for j in range(4)]
        for i in range(Nk, Nb * (Nr + 1)):
            temp = w[i - 1][:]
            if i % Nk == 0:
                temp = temp[1:] + temp[:1]  # RotWord
                temp = [AESCipher.S_BOX[b] for b in temp]  # SubWord
                temp[0] ^= AESCipher.RCON[(i // Nk) - 1]
            w[i] = [w[i - Nk][j] ^ temp[j] for j in range(4)]
        # Convert to round keys (column-major)
        round_keys = []
        for r in range(Nr + 1):
            round_key = [w[4 * r + c][:] for c in range(4)]
            round_keys.append(round_key)
        return round_keys
    
    @staticmethod
    def bytes_to_state(data):
        """Chuyển 16 bytes thành ma trận 4x4 state (column-major, AES chuẩn)"""
        # AES state is column-major: state[column][row]
        return [[data[4 * col + row] for row in range(4)] for col in range(4)]

    @staticmethod
    def state_to_bytes(state):
        """Chuyển ma trận 4x4 state thành 16 bytes (column-major, AES chuẩn)"""
        # Flatten column-major state
        return bytes([state[col][row] for col in range(4) for row in range(4)])
    
    @staticmethod
    def aes_encrypt_block(plaintext_block, round_keys):
        """
        Mã hóa một block 128-bit bằng AES
        
        Args:
            plaintext_block (bytes): Block 16 bytes cần mã hóa
            round_keys (list): 11 round keys từ key expansion
            
        Returns:
            bytes: Block 16 bytes đã mã hóa
            
        Quy trình AES-128:
        1. AddRoundKey ban đầu
        2. 9 rounds: SubBytes → ShiftRows → MixColumns → AddRoundKey
        3. Round cuối: SubBytes → ShiftRows → AddRoundKey (không có MixColumns)
        """
        # Chuyển plaintext thành state matrix
        state = AESCipher.bytes_to_state(plaintext_block)
        
        # AddRoundKey ban đầu (round 0)
        state = AESCipher.add_round_key(state, round_keys[0])
        
        # 9 rounds đầu (rounds 1-9)
        for round_num in range(1, 10):
            state = AESCipher.sub_bytes(state)
            state = AESCipher.shift_rows(state)
            state = AESCipher.mix_columns(state)
            state = AESCipher.add_round_key(state, round_keys[round_num])
        
        # Round cuối (round 10) - không có MixColumns
        state = AESCipher.sub_bytes(state)
        state = AESCipher.shift_rows(state)
        state = AESCipher.add_round_key(state, round_keys[10])
        
        # Chuyển state về bytes
        return AESCipher.state_to_bytes(state)
    
    @staticmethod
    def aes_decrypt_block(ciphertext_block, round_keys):
        """
        Giải mã một block 128-bit bằng AES
        
        Args:
            ciphertext_block (bytes): Block 16 bytes cần giải mã
            round_keys (list): 11 round keys từ key expansion
            
        Returns:
            bytes: Block 16 bytes đã giải mã
            
        Quy trình giải mã (ngược với mã hóa):
        1. AddRoundKey với round key cuối
        2. InvShiftRows → InvSubBytes
        3. 9 rounds: AddRoundKey → InvMixColumns → InvShiftRows → InvSubBytes
        4. AddRoundKey cuối với round key đầu
        """
        # Chuyển ciphertext thành state matrix
        state = AESCipher.bytes_to_state(ciphertext_block)
        
        # AddRoundKey với round key cuối (round 10)
        state = AESCipher.add_round_key(state, round_keys[10])
        
        # Inverse round cuối
        state = AESCipher.inv_shift_rows(state)
        state = AESCipher.inv_sub_bytes(state)
        
        # 9 rounds ngược (rounds 9-1)
        for round_num in range(9, 0, -1):
            state = AESCipher.add_round_key(state, round_keys[round_num])
            state = AESCipher.inv_mix_columns(state)
            state = AESCipher.inv_shift_rows(state)
            state = AESCipher.inv_sub_bytes(state)
        
        # AddRoundKey cuối với round key đầu (round 0)
        state = AESCipher.add_round_key(state, round_keys[0])
        
        # Chuyển state về bytes
        return AESCipher.state_to_bytes(state)
    
    @staticmethod
    def pad_data(data):
        """PKCS#7 padding - Thêm padding để độ dài chia hết cho 16"""
        pad_len = 16 - (len(data) % 16)
        if pad_len == 0:
            pad_len = 16
        return data + bytes([pad_len] * pad_len)
    
    @staticmethod
    def unpad_data(data):
        """Loại bỏ PKCS#7 padding"""
        pad_len = data[-1]
        if pad_len < 1 or pad_len > 16:
            raise ValueError("Invalid padding")
        return data[:-pad_len]
    
    @staticmethod
    def aes_encode(text, key):
        """
        Mã hóa AES hoàn chỉnh cho text
        
        Args:
            text (str): Văn bản cần mã hóa
            key (str): Khóa mã hóa (16 ký tự cho AES-128)
            
        Returns:
            str: Ciphertext dưới dạng hex string
        """
        # Chuẩn hóa key về 16 bytes
        if len(key) < 16:
            key = (key * 16)[:16]
        elif len(key) > 16:
            key = key[:16]
        
        key_bytes = key.encode('utf-8')
        
        # Tạo round keys
        round_keys = AESCipher.key_expansion(key_bytes)
        
        # Chuyển text thành bytes và padding
        plaintext_bytes = text.encode('utf-8')
        padded_data = AESCipher.pad_data(plaintext_bytes)
        
        # Mã hóa từng block 16 bytes
        ciphertext = b''
        for i in range(0, len(padded_data), 16):
            block = padded_data[i:i+16]
            encrypted_block = AESCipher.aes_encrypt_block(block, round_keys)
            ciphertext += encrypted_block
        
        # Chuyển về hex string
        return ciphertext.hex().upper()
    
    @staticmethod
    def aes_decode(hex_ciphertext, key):
        """
        Giải mã AES từ hex ciphertext
        
        Args:
            hex_ciphertext (str): Ciphertext dưới dạng hex
            key (str): Khóa giải mã
            
        Returns:
            str: Plaintext gốc
        """
        # Chuẩn hóa key
        if len(key) < 16:
            key = (key * 16)[:16]
        elif len(key) > 16:
            key = key[:16]
        
        key_bytes = key.encode('utf-8')
        
        # Tạo round keys
        round_keys = AESCipher.key_expansion(key_bytes)
        
        # Chuyển hex về bytes
        ciphertext_bytes = bytes.fromhex(hex_ciphertext)
        
        # Giải mã từng block 16 bytes
        plaintext = b''
        for i in range(0, len(ciphertext_bytes), 16):
            block = ciphertext_bytes[i:i+16]
            decrypted_block = AESCipher.aes_decrypt_block(block, round_keys)
            plaintext += decrypted_block
        
        # Loại bỏ padding và chuyển về string
        unpadded_data = AESCipher.unpad_data(plaintext)
        return unpadded_data.decode('utf-8')