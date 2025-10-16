import random
import math

class RSACipher:
    """
    Thuật toán mã hóa RSA (Rivest-Shamir-Adleman)
    
    RSA là thuật toán mã hóa bất đối xứng (asymmetric) đầu tiên và phổ biến nhất.
    Đặc điểm:
    - Sử dụng cặp khóa: Public key (công khai) và Private key (bí mật)
    - Dựa trên bài toán phân tích số nguyên lớn thành thừa số nguyên tố
    - An toàn dựa trên độ khó của việc phân tích số nguyên lớn
    
    Quy trình:
    1. Tạo khóa: Chọn 2 số nguyên tố p, q → n = p*q, φ(n) = (p-1)(q-1)
    2. Chọn e sao cho gcd(e, φ(n)) = 1
    3. Tính d sao cho e*d ≡ 1 (mod φ(n))
    4. Public key: (n, e), Private key: (n, d)
    5. Mã hóa: c = m^e mod n
    6. Giải mã: m = c^d mod n
    """
    
    @staticmethod
    def gcd(a, b):
        """
        Thuật toán Euclid tìm ước chung lớn nhất (GCD)
        
        Args:
            a, b (int): Hai số nguyên
            
        Returns:
            int: GCD của a và b
            
        Nguyên lý: gcd(a, b) = gcd(b, a mod b)
        """
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def extended_gcd(a, b):
        """
        Thuật toán Euclid mở rộng
        Tìm x, y sao cho ax + by = gcd(a, b)
        
        Args:
            a, b (int): Hai số nguyên
            
        Returns:
            tuple: (gcd, x, y) với ax + by = gcd
            
        Dùng để tính nghịch đảo modular
        """
        if a == 0:
            return b, 0, 1
        
        gcd, x1, y1 = RSACipher.extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        
        return gcd, x, y
    
    @staticmethod
    def mod_inverse(e, phi):
        """
        Tính nghịch đảo modular của e theo modulo phi
        Tìm d sao cho e*d ≡ 1 (mod phi)
        
        Args:
            e (int): Số cần tìm nghịch đảo
            phi (int): Modulo
            
        Returns:
            int: Nghịch đảo modular của e
            
        Sử dụng thuật toán Euclid mở rộng
        """
        gcd, x, y = RSACipher.extended_gcd(e, phi)
        if gcd != 1:
            raise ValueError("Nghịch đảo modular không tồn tại")
        return (x % phi + phi) % phi
    
    @staticmethod
    def is_prime(n, k=5):
        """
        Kiểm tra số nguyên tố bằng thuật toán Miller-Rabin
        
        Args:
            n (int): Số cần kiểm tra
            k (int): Số lần kiểm tra (độ chính xác)
            
        Returns:
            bool: True nếu n có thể là số nguyên tố
            
        Thuật toán xác suất với độ chính xác cao
        Xác suất sai: (1/4)^k
        """
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False
        
        # Viết n-1 = d * 2^r
        r = 0
        d = n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        
        # Kiểm tra k lần
        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, d, n)  # a^d mod n
            
            if x == 1 or x == n - 1:
                continue
            
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        
        return True
    
    @staticmethod
    def generate_prime(bits):
        """
        Tạo số nguyên tố ngẫu nhiên có độ dài bits
        
        Args:
            bits (int): Số bit của số nguyên tố
            
        Returns:
            int: Số nguyên tố ngẫu nhiên
            
        Tạo số lẻ ngẫu nhiên và kiểm tra tính nguyên tố
        """
        while True:
            # Tạo số ngẫu nhiên có độ dài bits
            num = random.getrandbits(bits)
            # Đảm bảo bit cao nhất = 1 (đủ bits)
            num |= (1 << bits - 1)
            # Đảm bảo số lẻ
            num |= 1
            
            if RSACipher.is_prime(num):
                return num
    
    @staticmethod
    def generate_keypair(keysize=1024):
        """
        Tạo cặp khóa RSA (public key, private key)
        
        Args:
            keysize (int): Độ dài khóa tính bằng bit
            
        Returns:
            tuple: ((n, e), (n, d)) - (public_key, private_key)
            
        Quy trình tạo khóa RSA:
        1. Chọn 2 số nguyên tố p, q khác nhau
        2. Tính n = p * q (modulus)
        3. Tính φ(n) = (p-1) * (q-1) (Euler's totient)
        4. Chọn e sao cho 1 < e < φ(n) và gcd(e, φ(n)) = 1
        5. Tính d = e^(-1) mod φ(n)
        """
        # Bước 1: Tạo 2 số nguyên tố p, q
        p = RSACipher.generate_prime(keysize // 2)
        q = RSACipher.generate_prime(keysize // 2)
        
        # Đảm bảo p ≠ q
        while p == q:
            q = RSACipher.generate_prime(keysize // 2)
        
        # Bước 2: Tính n = p * q
        n = p * q
        
        # Bước 3: Tính φ(n) = (p-1)(q-1)
        phi = (p - 1) * (q - 1)
        
        # Bước 4: Chọn e (thường dùng 65537 = 2^16 + 1)
        e = 65537
        # Kiểm tra gcd(e, φ(n)) = 1
        while RSACipher.gcd(e, phi) != 1:
            e += 2  # Chọn số lẻ tiếp theo
        
        # Bước 5: Tính d = e^(-1) mod φ(n)
        d = RSACipher.mod_inverse(e, phi)
        
        # Trả về (public_key, private_key)
        return ((n, e), (n, d))
    
    @staticmethod
    def encrypt(message, public_key):
        """
        Mã hóa thông điệp bằng public key
        
        Args:
            message (int): Thông điệp dạng số (m < n)
            public_key (tuple): (n, e)
            
        Returns:
            int: Ciphertext c = m^e mod n
            
        Lưu ý: message phải < n
        """
        n, e = public_key
        if message >= n:
            raise ValueError("Message quá lớn so với modulus")
        
        # Mã hóa: c = m^e mod n
        return pow(message, e, n)
    
    @staticmethod
    def decrypt(ciphertext, private_key):
        """
        Giải mã ciphertext bằng private key
        
        Args:
            ciphertext (int): Ciphertext cần giải mã
            private_key (tuple): (n, d)
            
        Returns:
            int: Plaintext m = c^d mod n
        """
        n, d = private_key
        
        # Giải mã: m = c^d mod n
        return pow(ciphertext, d, n)
    
    @staticmethod
    def string_to_int(text):
        """
        Chuyển string thành số nguyên
        
        Args:
            text (str): Chuỗi cần chuyển đổi
            
        Returns:
            int: Số nguyên tương ứng
            
        Sử dụng encoding UTF-8 và chuyển bytes thành int
        """
        return int.from_bytes(text.encode('utf-8'), 'big')
    
    @staticmethod
    def int_to_string(num):
        """
        Chuyển số nguyên thành string
        
        Args:
            num (int): Số nguyên cần chuyển đổi
            
        Returns:
            str: Chuỗi tương ứng
            
        Chuyển int thành bytes rồi decode UTF-8
        """
        # Tính số bytes cần thiết
        byte_length = (num.bit_length() + 7) // 8
        if byte_length == 0:
            byte_length = 1
        
        return num.to_bytes(byte_length, 'big').decode('utf-8')
    
    @staticmethod
    def rsa_encode(text, public_key):
        """
        Mã hóa RSA cho chuỗi text
        
        Args:
            text (str): Văn bản cần mã hóa
            public_key (tuple): (n, e)
            
        Returns:
            str: Ciphertext dạng hex
            
        Quy trình:
        1. Chuyển text thành số nguyên
        2. Chia thành các block nhỏ hơn n
        3. Mã hóa từng block
        4. Ghép kết quả thành hex string
        """
        n, e = public_key
        
        # Chuyển text thành bytes
        data = text.encode('utf-8')
        
        # Tính kích thước block (nhỏ hơn n)
        block_size = (n.bit_length() - 1) // 8
        
        encrypted_blocks = []
        
        # Chia data thành các block và mã hóa
        for i in range(0, len(data), block_size):
            block = data[i:i + block_size]
            
            # Chuyển block thành số nguyên
            block_int = int.from_bytes(block, 'big')
            
            # Mã hóa block
            encrypted_block = RSACipher.encrypt(block_int, public_key)
            encrypted_blocks.append(encrypted_block)
        
        # Chuyển thành hex string, mỗi block cách nhau bởi ':'
        hex_blocks = [hex(block)[2:] for block in encrypted_blocks]
        return ':'.join(hex_blocks)
    
    @staticmethod
    def rsa_decode(hex_ciphertext, private_key):
        """
        Giải mã RSA từ hex ciphertext
        
        Args:
            hex_ciphertext (str): Ciphertext dạng hex
            private_key (tuple): (n, d)
            
        Returns:
            str: Plaintext gốc
            
        Quy trình:
        1. Tách hex string thành các block
        2. Giải mã từng block
        3. Chuyển kết quả thành bytes
        4. Ghép thành chuỗi gốc
        """
        n, d = private_key
        
        # Tách các block từ hex string
        hex_blocks = hex_ciphertext.split(':')
        encrypted_blocks = [int(block, 16) for block in hex_blocks]
        
        decrypted_data = b''
        
        # Giải mã từng block
        for encrypted_block in encrypted_blocks:
            # Giải mã block
            decrypted_int = RSACipher.decrypt(encrypted_block, private_key)
            
            # Chuyển thành bytes
            byte_length = (decrypted_int.bit_length() + 7) // 8
            if byte_length == 0:
                byte_length = 1
            
            decrypted_block = decrypted_int.to_bytes(byte_length, 'big')
            decrypted_data += decrypted_block
        
        # Chuyển bytes thành string
        return decrypted_data.decode('utf-8')

# Ví dụ sử dụng
if __name__ == "__main__":
    # Tạo cặp khóa RSA
    print("Đang tạo cặp khóa RSA...")
    public_key, private_key = RSACipher.generate_keypair(512)  # 512-bit cho demo
    
    print(f"Public Key (n, e): {public_key}")
    print(f"Private Key (n, d): {private_key}")
    
    # Test mã hóa/giải mã
    message = "Hello RSA!"
    print(f"\nMessage gốc: {message}")
    
    # Mã hóa
    encrypted = RSACipher.rsa_encode(message, public_key)
    print(f"Encrypted: {encrypted}")
    
    # Giải mã
    decrypted = RSACipher.rsa_decode(encrypted, private_key)
    print(f"Decrypted: {decrypted}")
    
    print(f"\nKết quả: {'✓ Thành công' if message == decrypted else '✗ Thất bại'}")