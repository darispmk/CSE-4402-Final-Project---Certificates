"""Interpret the observed leaf certificate, preserving unrecognized policies."""
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

POLICY = {"2.23.140.1.2.1":"DV", "2.23.140.1.2.2":"OV",
          "2.23.140.1.1":"EV", "2.23.140.1.2.3":"IV"}

def parse(raw):
    cert = (x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw
            else x509.load_der_x509_certificate(raw))
    org = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    key = cert.public_key()
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    # Some issuers have no organization name, so keep their full issuer name instead.
    info = dict(subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                ca=org[0].value if org else cert.issuer.rfc4514_string(),
                serial=hex(cert.serial_number), fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
                version=cert.version.name, start=start.isoformat(), end=end.isoformat(),
                days=(end-start).total_seconds()/86400, signature=cert.signature_algorithm_oid.dotted_string,
                key_type=type(key).__name__, bits=getattr(key,'key_size',None),
                extensions={}, policies=[], usage=[], eku=[], san_count=0, wildcard=False)
    for ext in cert.extensions:
        info['extensions'][ext.oid.dotted_string] = ext.critical
        value = ext.value
        if isinstance(value, x509.CertificatePolicies):
            info['policies'] = [p.policy_identifier.dotted_string for p in value]
        elif isinstance(value, x509.SubjectAlternativeName):
            names = value.get_values_for_type(x509.DNSName)
            info.update(san_count=len(names), wildcard=any(n.startswith('*.') for n in names))
        elif isinstance(value, x509.KeyUsage):
            flags = 'digital_signature content_commitment key_encipherment data_encipherment key_agreement key_cert_sign crl_sign'
            if value.key_agreement:
                flags += ' encipher_only decipher_only'
            info['usage'] = [flag for flag in flags.split() if getattr(value,flag)]
        elif isinstance(value, x509.ExtendedKeyUsage):
            info['eku'] = [oid.dotted_string for oid in value]
    # Only label policy identifiers this project recognizes; leave the rest as unknown.
    labels = {POLICY[p] for p in info['policies'] if p in POLICY}
    info['validation'] = ('Multiple' if len(labels)>1 else next(iter(labels),'Unknown'))
    return info
