from src.modes import get_mode
from src.csprng import generate_key

key = generate_key(16)
mode = get_mode("gcm")

plaintext = b"Secret message"
aad = b"header"
ciphertext = mode.encrypt(plaintext, key, None, aad)
print(f"Ciphertext: {ciphertext.hex()}")

decrypted = mode.decrypt(ciphertext, key, None, aad)
print(f"Decrypted: {decrypted}")