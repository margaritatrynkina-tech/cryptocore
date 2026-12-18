from src.kdf import pbkdf2_hmac_sha256, derive_key

master = pbkdf2_hmac_sha256(b"password", b"salt", 100000, 32)
print(f"Master: {master.hex()}")

key_enc  = derive_key(master, "encryption", 32)
key_auth = derive_key(master, "authentication", 32)
print(f"Enc key:  {key_enc.hex()}")
print(f"Auth key: {key_auth.hex()}")