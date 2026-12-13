# concorde.crpyto.secp384r1

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives            import hashes

import cryptography.hazmat.backends
backend = cryptography.hazmat.backends.default_backend()

def make_key():
    return ec.generate_private_key(ec.SECP384R1(), backend)

def sign_csr(key, builder):
    return builder.sign(key, hashes.SHA384(), backend)
