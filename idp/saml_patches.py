"""
One small, explicit adjustment to pysaml2, applied before the IdP builds any message:

AES-256-CBC instead of Triple-DES for the assertion (data) encryption.
pysaml2's default is 3DES (legacy, Sweet32).  The one-time session key is still wrapped with the
SP's RSA public key (RSA-OAEP) that is taken from the SP metadata.  The XML-Encryption template
(algorithm URI) and the xmlsec1 session-key type must agree, so both defaults are changed.
"""
from saml2 import sigver

AES256_CBC_URI = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"


def apply():
    sigver.pre_encryption_part.__kwdefaults__["msg_enc"] = AES256_CBC_URI
    for func in (sigver.SecurityContext.encrypt_assertion, sigver.CryptoBackendXmlSec1.encrypt_assertion):
        d = list(func.__defaults__)
        d[0] = "aes-256"          # first default is key_type (xmlsec1 syntax)
        func.__defaults__ = tuple(d)
