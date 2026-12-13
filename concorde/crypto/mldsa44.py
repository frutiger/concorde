# concorde.crypto.mldsa44

from cryptography.hazmat.primitives.asymmetric import mldsa

def make_key():
    return mldsa.MLDSA44PrivateKey.generate()

def sign_csr(key, builder):
    # ML-DSA hashes the message itself, so no hash algorithm is given
    return builder.sign(key, None)
