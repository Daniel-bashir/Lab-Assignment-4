"""
COMSATS University Islamabad, Attack Campus
Department of Computer Science
Lab Assignment 4 - RSA Cryptography
Student: [Muhammad Danial Bashir]
Roll No: [sp24-bse-038]
"""

import random
import math
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
import binascii

# ============================================
# TASK 1: Simple RSA Implementation (Without Libraries)
# ============================================

def is_prime(n, k=5):
    """Miller-Rabin primality test"""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^s * d
    s, d = 0, n - 1
    while d % 2 == 0:
        s += 1
        d //= 2
    
    # Test k times
    for _ in range(k):
        a = random.randint(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime_candidate(length):
    """Generate an odd integer of given bit length"""
    p = random.getrandbits(length)
    p |= (1 << length - 1) | 1  # Set MSB and LSB to 1
    return p

def generate_prime_number(length=8):
    """Generate a prime number of given bit length"""
    p = 4
    while not is_prime(p, 20):
        p = generate_prime_candidate(length)
    return p

def gcd(a, b):
    """Euclidean algorithm for GCD"""
    while b:
        a, b = b, a % b
    return a

def mod_inverse(e, phi):
    """Extended Euclidean Algorithm to find modular inverse"""
    def egcd(a, b):
        if a == 0:
            return (b, 0, 1)
        else:
            g, y, x = egcd(b % a, a)
            return (g, x - (b // a) * y, y)
    
    g, x, y = egcd(e, phi)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    else:
        return x % phi

def simple_rsa_key_generation():
    """Generate RSA keys using small primes"""
    print("\n" + "="*60)
    print("TASK 1: SIMPLE RSA IMPLEMENTATION (WITHOUT LIBRARIES)")
    print("="*60)
    
    # Generate two small primes
    p = generate_prime_number(8)  # 8-bit prime
    q = generate_prime_number(8)  # Another 8-bit prime
    
    while p == q:
        q = generate_prime_number(8)
    
    print(f"Generated prime p: {p}")
    print(f"Generated prime q: {q}")
    
    # Compute n and φ(n)
    n = p * q
    phi = (p - 1) * (q - 1)
    print(f"n = p * q = {n}")
    print(f"φ(n) = (p-1)*(q-1) = {phi}")
    
    # Choose e (public exponent)
    e = 65537
    while gcd(e, phi) != 1:
        e = random.randint(2, phi - 1)
    
    # Compute d (private exponent)
    d = mod_inverse(e, phi)
    
    print(f"Public exponent e: {e}")
    print(f"Private exponent d: {d}")
    print(f"Public key: (e={e}, n={n})")
    print(f"Private key: (d={d}, n={n})")
    
    return (e, n), (d, n)

def simple_rsa_encrypt(message, public_key):
    """Encrypt message using RSA public key"""
    e, n = public_key
    # Convert message to integer
    if isinstance(message, str):
        message_int = int(''.join(format(ord(c), '08b') for c in message), 2)
    else:
        message_int = message
    
    if message_int >= n:
        raise ValueError("Message too large for key size")
    
    # Encryption: c = m^e mod n
    cipher_int = pow(message_int, e, n)
    return cipher_int

def simple_rsa_decrypt(cipher_int, private_key):
    """Decrypt ciphertext using RSA private key"""
    d, n = private_key
    
    # Decryption: m = c^d mod n
    message_int = pow(cipher_int, d, n)
    
    # Convert back to string
    try:
        binary_str = bin(message_int)[2:]
        # Pad to multiple of 8
        while len(binary_str) % 8 != 0:
            binary_str = '0' + binary_str
        
        message = ''.join(chr(int(binary_str[i:i+8], 2)) 
                         for i in range(0, len(binary_str), 8))
        return message.strip('\x00')
    except:
        return f"[As integer: {message_int}]"

def test_simple_rsa():
    """Test the simple RSA implementation"""
    print("\n--- Testing Simple RSA ---")
    
    # Generate keys
    public_key, private_key = simple_rsa_key_generation()
    
    # Test message
    message = "ALI"
    print(f"\nOriginal message: '{message}'")
    
    # Encrypt
    ciphertext = simple_rsa_encrypt(message, public_key)
    print(f"Encrypted ciphertext (as integer): {ciphertext}")
    
    # Decrypt
    decrypted = simple_rsa_decrypt(ciphertext, private_key)
    print(f"Decrypted message: '{decrypted}'")
    
    # Verify
    if decrypted == message:
        print("✓ RSA encryption/decryption successful!")
    else:
        print("✗ Decryption failed!")
    
    return public_key, private_key

# ============================================
# TASK 2: RSA with PyCryptodome
# ============================================

def rsa_with_pycryptodome():
    """Implement RSA using PyCryptodome library"""
    print("\n" + "="*60)
    print("TASK 2: RSA WITH PyCryptodome (2048-bit keys)")
    print("="*60)
    
    # Generate 2048-bit RSA key pair
    print("Generating 2048-bit RSA key pair...")
    key = RSA.generate(2048)
    
    # Extract keys
    private_key = key
    public_key = key.publickey()
    
    print(f"\nPublic Key (in PEM format):")
    print(public_key.export_key().decode())
    
    print(f"\nPrivate Key (in PEM format, first few chars):")
    priv_key_str = private_key.export_key().decode()
    print(priv_key_str[:100] + "...")
    
    # Get message from user
    message = input("\nEnter a message to encrypt: ")
    if not message:
        message = "Hello COMSATS University!"
    
    print(f"\nOriginal message: '{message}'")
    
    # Encrypt using public key
    cipher = PKCS1_OAEP.new(public_key)
    message_bytes = message.encode('utf-8')
    ciphertext = cipher.encrypt(message_bytes)
    
    print(f"\nEncrypted ciphertext (hex):")
    print(binascii.hexlify(ciphertext).decode())
    
    # Decrypt using private key
    cipher_dec = PKCS1_OAEP.new(private_key)
    decrypted_bytes = cipher_dec.decrypt(ciphertext)
    decrypted_message = decrypted_bytes.decode('utf-8')
    
    print(f"\nDecrypted message: '{decrypted_message}'")
    
    if decrypted_message == message:
        print("✓ PyCryptodome RSA encryption/decryption successful!")
    else:
        print("✗ Decryption failed!")
    
    return private_key, public_key, ciphertext

# ============================================
# TASK 3: Create a Digital Signature
# ============================================

def digital_signature_demo(private_key, public_key):
    """Demonstrate digital signature creation and verification"""
    print("\n" + "="*60)
    print("TASK 3: DIGITAL SIGNATURE CREATION AND VERIFICATION")
    print("="*60)
    
    # Original message
    original_message = "This is an important document from COMSATS University."
    print(f"Original message: '{original_message}'")
    
    # Create hash of the message
    hash_obj = SHA256.new(original_message.encode('utf-8'))
    print(f"\nSHA256 hash of original message (hex):")
    print(hash_obj.hexdigest())
    
    # Sign the hash with private key
    signer = pkcs1_15.new(private_key)
    signature = signer.sign(hash_obj)
    
    print(f"\nDigital signature (hex, first 128 chars):")
    print(binascii.hexlify(signature).decode()[:128] + "...")
    
    # Verify the signature with public key
    print("\n--- Verifying original message ---")
    hash_obj_verify = SHA256.new(original_message.encode('utf-8'))
    verifier = pkcs1_15.new(public_key)
    
    try:
        verifier.verify(hash_obj_verify, signature)
        print("✓ Signature verification SUCCESSFUL!")
        print("  The message is authentic and unchanged.")
    except (ValueError, TypeError):
        print("✗ Signature verification FAILED!")
        print("  The message may have been tampered with.")
    
    # Try with modified message
    print("\n--- Testing with modified message ---")
    modified_message = "This is an important document from COMSATS University!"
    print(f"Modified message: '{modified_message}'")
    print("(Added exclamation mark at the end)")
    
    hash_obj_modified = SHA256.new(modified_message.encode('utf-8'))
    print(f"SHA256 hash of modified message (hex):")
    print(hash_obj_modified.hexdigest())
    
    try:
        verifier.verify(hash_obj_modified, signature)
        print("✗ ERROR: Signature verification should have failed but didn't!")
    except (ValueError, TypeError):
        print("✓ Signature verification FAILED as expected!")
        print("  This proves that even a tiny change in the message")
        print("  invalidates the digital signature.")
    
    return signature

# ============================================
# MAIN EXECUTION
# ============================================

def main():
    """Main function to run all tasks"""
    print("COMSATS University Islamabad - Information Security Lab 4")
    print("RSA Cryptography Implementation\n")
    
    # Task 1: Simple RSA
    public_key_simple, private_key_simple = test_simple_rsa()
    
    # Task 2: RSA with PyCryptodome
    private_key, public_key, ciphertext = rsa_with_pycryptodome()
    
    # Task 3: Digital Signature
    signature = digital_signature_demo(private_key, public_key)
    
    print("\n" + "="*60)
    print("ALL TASKS COMPLETED SUCCESSFULLY!")
    print("="*60)
    
    # Summary
    print("\n" + "="*60)
    print("SUMMARY OF IMPLEMENTED SECURITY FEATURES:")
    print("="*60)
    print("1. RSA Key Generation (manual and using PyCryptodome)")
    print("2. RSA Encryption/Decryption")
    print("3. Digital Signature Creation")
    print("4. Signature Verification")
    print("5. Tamper Detection (via hash mismatch)")
    print("="*60)

if __name__ == "__main__":
    main()