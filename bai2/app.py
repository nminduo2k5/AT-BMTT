from flask import Flask, render_template, request
import sys
import os
import numpy as np
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from classical_ciphers import ClassicalCiphers
from des_cipher import DESCipher
from aes_cipher import AESCipher
from rsa_cipher import RSACipher

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    """Route chính xử lý giao diện và logic mã hóa"""
    result = ""
    input_text = ""
    key_value = "3"
    mode = "encode"
    cipher_type = "caesar"
    cipher_category = "classical"
    modern_type = "des"
    error_msg = ""
    
    if request.method == 'POST':
        # Lấy dữ liệu từ form
        input_text = request.form.get('inputText', '')
        key_value = request.form.get('keyValue', '3')
        mode = request.form.get('mode', 'encode')
        cipher_type = request.form.get('cipherType', 'caesar')
        cipher_category = request.form.get('cipherCategory', 'classical')
        modern_type = request.form.get('modernType', 'des')
        
        if input_text.strip():  # Kiểm tra văn bản không rỗng
            try:
                if cipher_category == 'classical':
                    # Xử lý mã hóa cổ điển
                    if cipher_type == 'caesar':
                        shift = int(key_value)
                        if mode == 'encode':
                            result = ClassicalCiphers.caesar_encode(input_text, shift)
                        else:
                            result = ClassicalCiphers.caesar_decode(input_text, shift)

                    elif cipher_type == 'substitution':
                        if mode == 'encode':
                            result = ClassicalCiphers.substitution_encode(input_text, key_value)
                        else:
                            result = ClassicalCiphers.substitution_decode(input_text, key_value)
                    
                    elif cipher_type == 'affine':
                        a, b = map(int, key_value.split(','))
                        if mode == 'encode':
                            result = ClassicalCiphers.affine_encode(input_text, a, b)
                        else:
                            result = ClassicalCiphers.affine_decode(input_text, a, b)
                    
                    elif cipher_type == 'vigenere':
                        if mode == 'encode':
                            result = ClassicalCiphers.vigenere_encode(input_text, key_value)
                        else:
                            result = ClassicalCiphers.vigenere_decode(input_text, key_value)
                    
                    elif cipher_type == 'hill':
                        matrix_str = key_value.replace(' ', '').split(',')
                        n = int(len(matrix_str) ** 0.5)
                        matrix = np.array([int(x) for x in matrix_str]).reshape(n, n)
                        if mode == 'encode':
                            result = ClassicalCiphers.hill_encode(input_text, matrix)
                        else:
                            result = ClassicalCiphers.hill_decode(input_text, matrix)
                
                elif cipher_category == 'modern':
                    # Xử lý mã hóa hiện đại
                    if modern_type == 'des':
                        if mode == 'encode':
                            result = DESCipher.des_encode(input_text, key_value)
                        else:
                            result = DESCipher.des_decode(input_text, key_value)
                    elif modern_type == 'aes':
                        if mode == 'encode':
                            result = AESCipher.aes_encode(input_text, key_value)
                        else:
                            result = AESCipher.aes_decode(input_text, key_value)
                    elif modern_type == 'rsa':
                        if mode == 'encode':
                            if key_value.strip() == '' or key_value.lower() == 'generate':
                                # Tự sinh khóa mới
                                public_key, private_key = RSACipher.generate_keypair(512)
                                encrypted = RSACipher.rsa_encode(input_text, public_key)
                                result = f"Public Key (n,e): ({public_key[0]},{public_key[1]})\nPrivate Key (n,d): ({private_key[0]},{private_key[1]})\nEncrypted: {encrypted}"
                            else:
                                # Sử dụng khóa đã nhập
                                try:
                                    # Format: n,e hoặc (n,e)
                                    key_clean = key_value.strip()
                                    if key_clean.startswith('(') and key_clean.endswith(')'):
                                        key_clean = key_clean[1:-1]
                                    
                                    parts = key_clean.split(',')
                                    if len(parts) == 2:
                                        n = int(parts[0].strip())
                                        e = int(parts[1].strip())
                                        public_key = (n, e)
                                        encrypted = RSACipher.rsa_encode(input_text, public_key)
                                        result = f"Encrypted: {encrypted}"
                                    else:
                                        raise ValueError('Cần đúng 2 số: n,e')
                                except ValueError as ve:
                                    if 'invalid literal' in str(ve):
                                        raise ValueError('Khóa chứa ký tự không hợp lệ')
                                    else:
                                        raise ve
                        else:
                            # Giải mã RSA - xử lý nhiều format
                            try:
                                # Nếu input_text chứa thông tin khóa và cipher
                                if 'Private Key' in input_text and 'Encrypted:' in input_text:
                                    # Tách private key và encrypted data từ kết quả mã hóa
                                    lines = input_text.strip().split('\n')
                                    private_line = [line for line in lines if 'Private Key' in line][0]
                                    encrypted_line = [line for line in lines if 'Encrypted:' in line][0]
                                    
                                    # Lấy private key
                                    private_part = private_line.split('(')[1].split(')')[0]
                                    n, d = map(int, private_part.split(','))
                                    private_key = (n, d)
                                    
                                    # Lấy encrypted data
                                    encrypted_data = encrypted_line.split('Encrypted: ')[1]
                                    result = RSACipher.rsa_decode(encrypted_data, private_key)
                                    
                                elif ',' in key_value:
                                    # Khóa private được nhập riêng: n,d
                                    key_clean = key_value.strip()
                                    if key_clean.startswith('(') and key_clean.endswith(')'):
                                        key_clean = key_clean[1:-1]  # Bỏ dấu ngoặc
                                    
                                    parts = key_clean.split(',')
                                    if len(parts) == 2:
                                        n = int(parts[0].strip())
                                        d = int(parts[1].strip())
                                        private_key = (n, d)
                                        encrypted_data = input_text.strip()
                                        result = RSACipher.rsa_decode(encrypted_data, private_key)
                                    else:
                                        raise ValueError('Cần đúng 2 số: n,d')
                                        
                                elif key_value.strip() == '':
                                    if 'Private Key' in input_text:
                                        lines = input_text.strip().split('\n')
                                        private_line = [line for line in lines if 'Private Key' in line][0]
                                        encrypted_line = [line for line in lines if 'Encrypted:' in line][0]
                                        
                                        private_part = private_line.split('(')[1].split(')')[0]
                                        n, d = map(int, private_part.split(','))
                                        private_key = (n, d)
                                        
                                        encrypted_data = encrypted_line.split('Encrypted: ')[1]
                                        result = RSACipher.rsa_decode(encrypted_data, private_key)
                                    else:
                                        raise ValueError('Cần nhập private key (n,d) hoặc dùng kết quả mã hóa đầy đủ')
                                else:
                                    raise ValueError('Format giải mã không hợp lệ')
                                    
                            except ValueError as ve:
                                if 'invalid literal' in str(ve):
                                    raise ValueError('Khóa chứa ký tự không hợp lệ. Chỉ được nhập số')
                                else:
                                    raise ve
                            except Exception as e:
                                raise ValueError(f'Lỗi giải mã RSA: {str(e)}')
                    
            except Exception as e:
                error_msg = f"Lỗi: {str(e)}"
    
    # Trả về template với dữ liệu
    return render_template('index.html', 
                         result=result, 
                         input_text=input_text, 
                         key_value=key_value, 
                         mode=mode,
                         cipher_type=cipher_type,
                         cipher_category=cipher_category,
                         modern_type=modern_type,
                         error_msg=error_msg)

if __name__ == '__main__':
    app.run(debug=True, port=5000)