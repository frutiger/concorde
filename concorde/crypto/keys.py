# concorde.crypto.keys

import os

from cryptography.hazmat.primitives import serialization

import cryptography.hazmat.backends
backend = cryptography.hazmat.backends.default_backend()

def opener(path, flags):
    # for use as the 'opener' of the builtin 'open', to keep private keys
    # readable by the owner only
    return os.open(path, flags, 0o600)

def to_file(key, f):
    f.write(key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))

def from_file(f):
    return serialization.load_pem_private_key(f.read(), None, backend)
