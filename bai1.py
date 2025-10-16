def encode(text, shift):
    result = ""
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result
def decode(ciphertext, shift):
    return encode(ciphertext, -shift)

def test():
    text = "Lionel Messi > Ronaldo,1232,2222"
    shift = 5
    
    print(f"Văn bản gốc: {text}")
    
    encoded_text = encode(text, shift)
    print(f"Văn bản mã hóa: {encoded_text}")
    
    decoded_text = decode(encoded_text, shift)
    print(f"Văn bản giải mã: {decoded_text}")
    
    print(f"Kiểm tra: {text == decoded_text}")

def main():
    # Chạy test tự động
    test()
    
    # input
    text = input("Nhập văn bản: ")
    shift = int(input("Nhập độ dịch chuyển: "))
    
    encoded = encode(text, shift)
    print(f"Mã hóa: {encoded}")
    
    decoded = decode(encoded, shift)
    print(f"Giải mã: {decoded}")

if __name__ == "__main__":
    main()