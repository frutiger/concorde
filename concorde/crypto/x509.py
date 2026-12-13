# concorde.crpyto.x509

from cryptography                   import x509
from cryptography.hazmat.primitives import serialization

import cryptography.hazmat.backends
backend = cryptography.hazmat.backends.default_backend()

def get_validity(pem):
    # return the start and end of the validity period of the PEM encoded
    # certificate
    cert = x509.load_pem_x509_certificate(pem, backend)
    return cert.not_valid_before_utc, cert.not_valid_after_utc

def prepare_csr(names):
    builder = x509.CertificateSigningRequestBuilder()
    builder = builder.subject_name(x509.Name(
        [x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, names[0])]
    ))
    return builder.add_extension(x509.SubjectAlternativeName(
        [x509.DNSName(name) for name in names]
    ), critical=True)

def to_bytes(csr):
    return csr.public_bytes(serialization.Encoding.DER)

def load_csr(pem):
    # return the DER encoding and the set of names (CN and DNS SANs) of the PEM
    # encoded CSR, raising 'ValueError' if it is malformed or badly signed
    csr = x509.load_pem_x509_csr(pem, backend)
    if not csr.is_signature_valid:
        raise ValueError('signature is not valid')

    names = {a.value for a in
             csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)}
    try:
        san = csr.extensions.get_extension_for_class(
                                                 x509.SubjectAlternativeName)
        names.update(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass

    return to_bytes(csr), names
