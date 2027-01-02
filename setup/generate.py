#!/usr/bin/env python3
"""
Generates everything the lab needs, in one repeatable step:

  certs/ca/              private CA (signs the two TLS certificates)
  certs/tls/             TLS key+cert for idp.example.com and sp.example.com   (purpose: HTTPS only)
  certs/saml/            SAML key+cert for the IdP and for the SP              (purpose: sign / encrypt SAML)
  metadata/              idp-metadata.xml and sp-metadata.xml                   (purpose: federation trust)

Usage:
  python generate.py all                create whatever is missing (CA, TLS certs, SAML keys) and write the metadata
  python generate.py all --force        also renew the two SAML key pairs + metadata (CA and TLS certs are kept,
                                        so the browser keeps trusting the CA)
  python generate.py all --new-ca       renew EVERYTHING including the CA (browser must trust the new CA again)
  python generate.py break-trust [--entity idp|sp]
                                        replace ONLY that entity's SAML key/cert; metadata is NOT updated
                                        (demo: the other side must now reject the signature)
"""
import argparse
import base64
import datetime as dt
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(os.environ.get("PROJECT_ROOT", "/work"))
CERTS = ROOT / "certs"
META = ROOT / "metadata"

IDP_HOST = "idp.example.com"
SP_HOST = "sp.example.com"
IDP_ENTITY_ID = f"https://{IDP_HOST}"
SP_ENTITY_ID = f"https://{SP_HOST}"

# ---------------------------------------------------------------- helpers
def new_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def write_key(path: Path, key):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    os.chmod(path, 0o600)


def write_cert(path: Path, cert):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(path, 0o644)


def load_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_cert(path: Path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def name(cn, org="CSE722 SAML Lab"):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def now():
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)


def make_ca():
    key = new_key(4096)
    subject = name("CSE722 SAML Lab Private CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_tls_cert(host, ca_key, ca_cert):
    key = new_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(host))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=825))  # browsers reject longer-lived leaf certs
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=True, key_cert_sign=False, crl_sign=False,
                content_commitment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def make_saml_cert(entity_id, purpose):
    """Self-signed certificate. Trust comes from the METADATA, not from a CA."""
    key = new_key()
    subject = name(f"{entity_id} SAML {purpose}")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def cert_b64(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


# ---------------------------------------------------------------- metadata
def idp_metadata(cert):
    c = cert_b64(cert)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                     entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="true"
                       protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                            Location="{IDP_ENTITY_ID}/sso/redirect"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                            Location="{IDP_ENTITY_ID}/sso/post"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
"""


def sp_metadata(cert):
    c = cert_b64(cert)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                     entityID="{SP_ENTITY_ID}">
  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true"
                      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                 Location="{SP_ENTITY_ID}/acs" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"""


# ---------------------------------------------------------------- commands
def put(path: Path, writer, obj, force):
    if path.exists() and not force:
        print(f"  keep    {path.relative_to(ROOT)}")
        return False
    writer(path, obj)
    print(f"  create  {path.relative_to(ROOT)}")
    return True


def cmd_all(force, new_ca):
    print("== Private CA")
    ca_key_p, ca_crt_p = CERTS / "ca/ca.key", CERTS / "ca/ca.crt"
    if new_ca or not ca_key_p.exists():       # a fresh clone has no CA key (keys are not in Git) -> new CA
        ca_key, ca_cert = make_ca()
        put(ca_key_p, write_key, ca_key, True)
        put(ca_crt_p, write_cert, ca_cert, True)
        new_ca = True                         # a new CA invalidates old TLS certs
    else:
        print("  keep    certs/ca/*")
    ca_key, ca_cert = load_key(ca_key_p), load_cert(ca_crt_p)

    print("== TLS certificates (HTTPS only; signed by the private CA)")
    for host in (IDP_HOST, SP_HOST):
        k, c = CERTS / f"tls/{host}.key", CERTS / f"tls/{host}.crt"
        if new_ca or not k.exists():
            key, cert = make_tls_cert(host, ca_key, ca_cert)
            put(k, write_key, key, True)
            put(c, write_cert, cert, True)
        else:
            print(f"  keep    certs/tls/{host}.*")

    print("== SAML keys/certificates (sign/encrypt SAML; different from the TLS keys)")
    saml = {}
    for label, eid in (("idp", IDP_ENTITY_ID), ("sp", SP_ENTITY_ID)):
        k, c = CERTS / f"saml/{label}-saml.key", CERTS / f"saml/{label}-saml.crt"
        if force or new_ca or not k.exists():
            key, cert = make_saml_cert(eid, "signing+encryption")
            put(k, write_key, key, True)
            put(c, write_cert, cert, True)
        else:
            print(f"  keep    certs/saml/{label}-saml.*")
        saml[label] = load_cert(c)

    print("== SAML metadata (each file embeds that entity's SAML certificate)")
    META.mkdir(parents=True, exist_ok=True)
    (META / "idp-metadata.xml").write_text(idp_metadata(saml["idp"]))
    (META / "sp-metadata.xml").write_text(sp_metadata(saml["sp"]))
    print("  write   metadata/idp-metadata.xml   (IdP exports -> SP imports)")
    print("  write   metadata/sp-metadata.xml    (SP exports  -> IdP imports)")
    print("\nDone. Next: hosts-file entries + trust certs/ca/ca.crt (first time only), then `docker compose up -d --build`.")


def cmd_break_trust(entity):
    """Replace ONE entity's SAML key/cert without touching the metadata the other side imported."""
    eid = IDP_ENTITY_ID if entity == "idp" else SP_ENTITY_ID
    other = "SP" if entity == "idp" else "IdP"
    key, cert = make_saml_cert(eid, "ROGUE")
    write_key(CERTS / f"saml/{entity}-saml.key", key)
    write_cert(CERTS / f"saml/{entity}-saml.crt", cert)
    print(f"{entity.upper()} SAML key/cert replaced. The {other} still trusts the OLD certificate from the imported metadata.")
    print(f"Restart it:   docker compose restart {entity}")
    if entity == "idp":
        print("Expected:     the SP rejects the IdP's signature  ->  'Signature validation failed'  (HTTP 403)")
    else:
        print("Expected:     the IdP rejects the SP's signed AuthnRequest  ->  'AuthnRequest rejected: IncorrectlySigned'  (HTTP 400)")
    print("Restore with: docker compose run --rm setup all --force   &&   docker compose restart idp sp")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["all", "break-trust"])
    ap.add_argument("--force", action="store_true", help="renew the SAML key pairs and metadata")
    ap.add_argument("--new-ca", action="store_true", help="renew everything, including the CA")
    ap.add_argument("--entity", choices=["idp", "sp"], default="idp", help="for break-trust (default: idp)")
    a = ap.parse_args()
    cmd_all(a.force, a.new_ca) if a.command == "all" else cmd_break_trust(a.entity)
