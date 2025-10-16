import numpy as np
from math import gcd

class ClassicalCiphers:
    """Lớp chứa các thuật toán mã hóa cổ điển với chú thích chi tiết"""
    
    @staticmethod
    def encode(text, shift, cipher_type='caesar'):
        """Hàm mã hóa chung theo yêu cầu - trả về chuỗi đã được mã hóa"""
        if cipher_type == 'caesar':
            return ClassicalCiphers.caesar_encode(text, shift)
        # Có thể mở rộng cho các loại khác
        return text
    
    @staticmethod
    def decode(ciphertext, shift, cipher_type='caesar'):
        """Hàm giải mã chung theo yêu cầu - trả về văn bản đã giải mã"""
        if cipher_type == 'caesar':
            return ClassicalCiphers.caesar_decode(ciphertext, shift)
        # Có thể mở rộng cho các loại khác
        return ciphertext
    
    @staticmethod
    def caesar_encode(text, shift):
        """Mã hóa Caesar (Mã dịch vòng) - dịch chuyển ký tự theo shift"""
        result = ""  # Chuỗi kết quả
        
        for char in text:  # Duyệt từng ký tự trong văn bản
            if char.isalpha():  # Chỉ xử lý ký tự chữ cái
                # Xác định mã ASCII cơ sở: 'A'(65) cho chữ hoa, 'a'(97) cho chữ thường
                base = ord('A') if char.isupper() else ord('a')
                
                # Công thức mã hóa Caesar: (vị_trí_hiện_tại + shift) % 26
                # ord(char) - base: chuyển ký tự về chỉ số 0-25
                # + shift: dịch chuyển theo khóa
                # % 26: đảm bảo vòng quanh trong bảng chữ cái (Z->A)
                # + base: chuyển về mã ASCII
                encrypted_char = chr((ord(char) - base + shift) % 26 + base)
                result += encrypted_char
            else:
                # Giữ nguyên các ký tự không phải chữ cái (số, dấu câu, khoảng trắng)
                result += char
        
        return result
    
    @staticmethod
    def caesar_decode(ciphertext, shift):
        """Giải mã Caesar - dịch ngược lại theo shift"""
        # Giải mã = mã hóa với shift âm
        return ClassicalCiphers.caesar_encode(ciphertext, -shift)

    @staticmethod
    def substitution_encode(text, key):
        """Mã thay thế - thay mỗi chữ cái bằng chữ khác theo bảng key"""
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"  # Bảng chữ cái gốc
        
        # Đảm bảo key có đủ 26 ký tự bằng cách lặp lại nếu cần
        if len(key) != 26:
            key = (key * 26)[:26].upper()  # Lặp lại key và cắt về 26 ký tự

        result = ""
        for char in text:
            if char.isalpha():
                # Tìm vị trí của ký tự trong bảng chữ cái (0-25)
                idx = ord(char.upper()) - ord('A')
                # Lấy ký tự thay thế từ key tại vị trí tương ứng
                new_char = key[idx]
                # Giữ nguyên định dạng hoa/thường
                result += new_char if char.isupper() else new_char.lower()
            else:
                # Giữ nguyên ký tự không phải chữ cái
                result += char
        return result
    
    @staticmethod
    def substitution_decode(ciphertext, key):
        """Giải mã thay thế - tạo bảng ánh xạ ngược"""
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if len(key) != 26:
            key = (key * 26)[:26].upper()

        # Tạo bảng ánh xạ ngược: từ ký tự mã hóa về ký tự gốc
        decode_map = {}
        for i, cipher_char in enumerate(key):
            decode_map[cipher_char] = alphabet[i]
        
        result = ""
        for char in ciphertext:
            if char.isalpha():
                # Tìm ký tự gốc từ bảng ánh xạ ngược
                original_char = decode_map.get(char.upper(), char.upper())
                result += original_char if char.isupper() else original_char.lower()
            else:
                result += char
        return result
    
    @staticmethod
    def affine_encode(text, a, b):
        """Mã Affine - công thức: E(x) = (ax + b) mod 26
        a: hệ số nhân (phải nguyên tố cùng nhau với 26)
        b: hệ số cộng
        """
        # Kiểm tra điều kiện: gcd(a, 26) = 1 để đảm bảo có nghịch đảo
        if gcd(a, 26) != 1:
            raise ValueError("Tham số 'a' phải nguyên tố cùng nhau với 26")
        
        result = ""
        for char in text:
            if char.isalpha():
                # Chuyển ký tự về số (A=0, B=1, ..., Z=25)
                x = ord(char.upper()) - ord('A')
                # Áp dụng công thức Affine: y = (ax + b) mod 26
                y = (a * x + b) % 26
                # Chuyển số về ký tự
                new_char = chr(y + ord('A'))
                result += new_char if char.isupper() else new_char.lower()
            else:
                result += char  # Giữ nguyên ký tự không phải chữ cái
        return result
    
    @staticmethod
    def affine_decode(ciphertext, a, b):
        """Giải mã Affine - công thức: D(y) = a^(-1)(y - b) mod 26"""
        if gcd(a, 26) != 1:
            raise ValueError("Tham số 'a' phải nguyên tố cùng nhau với 26")
        
        # Tìm nghịch đảo modular của a: a * a_inv ≡ 1 (mod 26)
        a_inv = pow(a, -1, 26)  # Python 3.8+ hỗ trợ pow(a, -1, m)
        
        result = ""
        for char in ciphertext:
            if char.isalpha():
                # Chuyển ký tự mã hóa về số
                y = ord(char.upper()) - ord('A')
                # Áp dụng công thức giải mã: x = a_inv * (y - b) mod 26
                x = (a_inv * (y - b)) % 26
                # Chuyển số về ký tự gốc
                original_char = chr(x + ord('A'))
                result += original_char if char.isupper() else original_char.lower()
            else:
                result += char
        return result
    
    @staticmethod
    def vigenere_encode(text, key):
        """Mã Vigenère - mã hóa đa bảng chữ cái
        Nguyên lý: Mỗi ký tự trong text được mã hóa bằng Caesar với shift khác nhau
        Shift được lấy từ key theo thứ tự lặp lại: key[0], key[1], ..., key[n-1], key[0], ...
        """
        if not key:
            raise ValueError("Key không được rỗng")
            
        key = key.upper()  # Chuẩn hóa key về chữ hoa
        result = ""
        key_idx = 0  # Chỉ số hiện tại trong key (chỉ tăng với chữ cái)
        
        for char in text:
            if char.isalpha():
                # Lấy ký tự key hiện tại và tính shift (A=0, B=1, ..., Z=25)
                key_char = key[key_idx % len(key)]
                shift = ord(key_char) - ord('A')
                
                # Xác định base ASCII tùy theo chữ hoa/thường
                base = ord('A') if char.isupper() else ord('a')
                
                # Áp dụng Caesar cipher: (vị_trí + shift) % 26
                char_pos = ord(char) - base  # Vị trí hiện tại (0-25)
                new_pos = (char_pos + shift) % 26  # Vị trí mới sau khi dịch
                encrypted_char = chr(new_pos + base)
                
                result += encrypted_char
                key_idx += 1  # Chỉ tăng key_idx với chữ cái
            else:
                # Giữ nguyên ký tự không phải chữ cái (số, dấu câu, space)
                # Không tăng key_idx để key chỉ áp dụng cho chữ cái
                result += char
                
        return result
    
    @staticmethod
    def vigenere_decode(ciphertext, key):
        """Giải mã Vigenère - quá trình ngược của mã hóa
        Trừ shift thay vì cộng shift
        """
        if not key:
            raise ValueError("Key không được rỗng")
            
        key = key.upper()
        result = ""
        key_idx = 0
        
        for char in ciphertext:
            if char.isalpha():
                # Lấy shift từ key (giống như encode)
                key_char = key[key_idx % len(key)]
                shift = ord(key_char) - ord('A')
                
                base = ord('A') if char.isupper() else ord('a')
                
                # Giải mã: (vị_trí - shift) % 26
                char_pos = ord(char) - base
                original_pos = (char_pos - shift) % 26  # Trừ shift để giải mã
                decrypted_char = chr(original_pos + base)
                
                result += decrypted_char
                key_idx += 1
            else:
                result += char
                
        return result
    
    @staticmethod
    def hill_encode(text, key_matrix):
        """Mã Hill - sử dụng phép nhân ma trận để mã hóa
        Chia văn bản thành các khối, mỗi khối nhân với ma trận key
        """
        n = len(key_matrix)  # Kích thước ma trận (n x n)
        
        # Chỉ lấy chữ cái và chuyển về chữ hoa
        clean_text = ''.join(c for c in text.upper() if c.isalpha())
        
        # Padding: thêm 'X' để độ dài chia hết cho n
        while len(clean_text) % n != 0:
            clean_text += 'X'
        
        result = ""
        # Xử lý từng khối n ký tự
        for i in range(0, len(clean_text), n):
            block = clean_text[i:i+n]  # Lấy khối n ký tự
            
            # Chuyển khối ký tự thành vector số (A=0, B=1, ...)
            vector = [ord(c) - ord('A') for c in block]
            
            # Nhân ma trận key với vector: result = key_matrix × vector
            encrypted_vector = []
            for row in key_matrix:
                # Tính tích vô hướng của hàng ma trận với vector
                dot_product = sum(row[j] * vector[j] for j in range(n))
                encrypted_vector.append(dot_product % 26)  # mod 26
            
            # Chuyển vector số về ký tự
            encrypted_block = ''.join(chr(val + ord('A')) for val in encrypted_vector)
            result += encrypted_block
        
        return result
    
    @staticmethod
    def hill_decode(ciphertext, key_matrix):
        """Giải mã Hill - hỗ trợ ma trận bất kỳ (nxn)
        Sử dụng thuật toán tính ma trận nghịch đảo modular tổng quát
        """
        n = len(key_matrix)
        key_matrix = np.array(key_matrix, dtype=int)
        
        # Tính ma trận nghịch đảo mod 26
        inv_matrix = ClassicalCiphers._matrix_inverse_mod26(key_matrix)
        
        result = ""
        # Xử lý từng khối n ký tự
        for i in range(0, len(ciphertext), n):
            if i + n > len(ciphertext):
                break  # Bỏ qua khối không đủ ký tự
                
            block = ciphertext[i:i+n]
            vector = np.array([ord(c) - ord('A') for c in block])
            
            # Nhân ma trận nghịch đảo với vector
            decrypted_vector = (inv_matrix @ vector) % 26
            
            # Chuyển về ký tự
            decrypted_block = ''.join(chr(int(val) + ord('A')) for val in decrypted_vector)
            result += decrypted_block
        
        return result
    
    @staticmethod
    def _matrix_inverse_mod26(matrix):
        """Tính ma trận nghịch đảo modular 26 cho ma trận bất kỳ
        Sử dụng phương pháp Gauss-Jordan với modular arithmetic
        """
        n = len(matrix)
        matrix = np.array(matrix, dtype=int)
        
        # Tạo ma trận mở rộng [A|I]
        augmented = np.zeros((n, 2*n), dtype=int)
        augmented[:, :n] = matrix
        augmented[:, n:] = np.eye(n, dtype=int)
        
        # Gauss-Jordan elimination với mod 26
        for i in range(n):
            # Tìm pivot khác 0
            pivot_row = i
            while pivot_row < n and augmented[pivot_row, i] % 26 == 0:
                pivot_row += 1
            
            if pivot_row == n:
                raise ValueError("Ma trận không khả nghịch trong mod 26")
            
            # Hoán đổi hàng nếu cần
            if pivot_row != i:
                augmented[[i, pivot_row]] = augmented[[pivot_row, i]]
            
            # Tìm nghịch đảo của pivot
            pivot = int(augmented[i, i]) % 26
            if gcd(pivot, 26) != 1:
                raise ValueError("Ma trận không khả nghịch trong mod 26")
            
            pivot_inv = pow(pivot, -1, 26)
            
            # Nhân hàng i với pivot_inv
            for j in range(2*n):
                augmented[i, j] = (int(augmented[i, j]) * pivot_inv) % 26
            
            # Khử các phần tử khác trong cột i
            for k in range(n):
                if k != i:
                    factor = int(augmented[k, i]) % 26
                    for j in range(2*n):
                        augmented[k, j] = (int(augmented[k, j]) - factor * int(augmented[i, j])) % 26
        
        # Lấy ma trận nghịch đảo từ phần bên phải
        inv_matrix = augmented[:, n:] % 26
        return inv_matrix
