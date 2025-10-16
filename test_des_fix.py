from des_cipher import DESCipher

def test_des_simple():
    """Test DES với input đơn giản"""
    
    print("=== TEST DES SIMPLE ===")
    
    # Test case đơn giản
    text = "Hello"
    key = "MYDESKEY"
    
    print(f"Text: '{text}'")
    print(f"Key:  '{key}'")
    
    try:
        # Test mã hóa
        encrypted = DESCipher.des_encode(text, key)
        print(f"Encrypted: {encrypted}")
        
        # Test giải mã
        decrypted = DESCipher.des_decode(encrypted, key)
        print(f"Decrypted: '{decrypted}'")
        
        # Verify
        if text == decrypted:
            print("[SUCCESS] DES Test PASSED!")
        else:
            print("[FAIL] DES Test FAILED!")
            
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_des_simple()