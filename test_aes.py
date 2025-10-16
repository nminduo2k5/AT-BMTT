from aes_cipher import AESCipher

def test_aes():
    """Test AES encryption/decryption"""
    
    print("=== TEST AES CIPHER ===")
    
    # Test case 1: Basic functionality
    text = "Hello AES World!"
    key = "MYAESKEY1234567"  # 16 characters = 128 bit
    
    print(f"Original text: '{text}'")
    print(f"Key: '{key}'")
    
    # Encrypt
    encrypted_hex = AESCipher.aes_encode(text, key)
    print(f"Encrypted (hex): {encrypted_hex}")
    
    # Decrypt
    decrypted_text = AESCipher.aes_decode(encrypted_hex, key)
    print(f"Decrypted text: '{decrypted_text}'")
    
    # Verify
    if text == decrypted_text:
        print("✓ AES Test PASSED!")
    else:
        print("✗ AES Test FAILED!")
    
    print("\n" + "="*50)
    
    # Test case 2: Different text lengths
    test_cases = [
        "A",  # 1 character
        "Hello",  # 5 characters  
        "This is a longer message for AES testing",  # Long message
        "Special chars: !@#$%^&*()_+-=[]{}|;:,.<>?",  # Special characters
    ]
    
    for i, test_text in enumerate(test_cases, 1):
        print(f"Test case {i}: '{test_text}'")
        
        encrypted = AESCipher.aes_encode(test_text, key)
        decrypted = AESCipher.aes_decode(encrypted, key)
        
        if test_text == decrypted:
            print(f"✓ Test case {i} PASSED")
        else:
            print(f"✗ Test case {i} FAILED")
        print()
    
    # Test case 3: Different key lengths
    print("=== KEY LENGTH TESTS ===")
    test_text = "Key length test"
    
    key_tests = [
        "SHORT",  # Short key (will be padded)
        "EXACTLYSIXTEENCH",  # Exactly 16 chars
        "THISISAVERYLONGKEYTHATWILLBETRUNCATED",  # Long key (will be truncated)
    ]
    
    for i, test_key in enumerate(key_tests, 1):
        print(f"Key test {i}: '{test_key}' (length: {len(test_key)})")
        
        try:
            encrypted = AESCipher.aes_encode(test_text, test_key)
            decrypted = AESCipher.aes_decode(encrypted, test_key)
            
            if test_text == decrypted:
                print(f"✓ Key test {i} PASSED")
            else:
                print(f"✗ Key test {i} FAILED")
        except Exception as e:
            print(f"✗ Key test {i} ERROR: {e}")
        print()

if __name__ == "__main__":
    test_aes()