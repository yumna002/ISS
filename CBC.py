import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto import Random
import json

def generate_cbc_key(password):
    """Generates a 16-byte key for AES encryption using the provided password.
    Args:password (str): The password to use for key derivation.
    Returns:bytes: The generated 16-byte key."""
    key = hashlib.sha256(password.encode()).digest()[:16] 
    return key


def encrypt_cbc(data, key):
    """Encrypts the given data using AES-CBC mode.
    Args:
        data (bytes or dict): The data to encrypt (can be bytes or a dictionary).
        key (bytes): The 16-byte encryption key.
    Returns:bytes: The encrypted data.
    """
    if isinstance(data, dict):
        data = json.dumps(data).encode()  # Convert dict to JSON string and then bytes

    iv = Random.new().read(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(data, AES.block_size)
    ciphertext = iv + cipher.encrypt(padded_data)
    return ciphertext

def decrypt_cbc(ciphertext, key):
    """Decrypts the given ciphertext using AES-CBC mode.
    Args:ciphertext (bytes): The encrypted data.
    key (bytes): The 16-byte encryption key.
    Returns:bytes: The decrypted data."""
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_data = cipher.decrypt(ciphertext[AES.block_size:])
    return unpad(decrypted_data, AES.block_size)