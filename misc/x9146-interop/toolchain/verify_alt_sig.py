#!/usr/bin/env python3
"""Independent check of an X.509 (2019) sec. 9.8 alternative signature.

usage: verify_alt_sig.py <openssl-3.5-binary> <subject.pem> <issuer.pem>

Rebuilds the PreTBSCertificate from the *original* DER (TBSCertificate minus the
'signature' AlgorithmIdentifier and minus the altSignatureValue extension) and
verifies altSignatureValue with the issuer's subjectAltPublicKeyInfo using
OpenSSL (pure ML-DSA, empty context).  No re-encoding of any other field.
"""
import base64, subprocess, sys, tempfile, os

def pem(path):
    b = open(path, 'rb').read()
    if b.lstrip().startswith(b'-----'):
        s = b.split(b'-----BEGIN CERTIFICATE-----')[1].split(b'-----END')[0]
        return base64.b64decode(b''.join(s.split()))
    return b

def tlv(b, o):
    """return (tag, header_len, content_len) at offset o"""
    tag = b[o]; l = b[o + 1]; h = 2
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(b[o + 2:o + 2 + n], 'big'); h = 2 + n
    return tag, h, l

def children(b, o):
    tag, h, l = tlv(b, o)
    p = o + h; end = p + l; out = []
    while p < end:
        t, hh, ll = tlv(b, p)
        out.append((t, p, hh, ll)); p += hh + ll
    return out

def enc(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    lb = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(lb)]) + lb + content

OID_SAPKI = bytes.fromhex('0603551d48')   # 2.5.29.72
OID_ASIGV = bytes.fromhex('0603551d4a')   # 2.5.29.74

def exts(cert):
    tbs = children(cert, 0)[0]
    for t, p, h, l in children(cert, tbs[1]):
        if t == 0xa3:
            seq = children(cert, p)[0]
            return tbs, (t, p, h, l), children(cert, seq[1])
    raise SystemExit('no extensions')

def ext_value(cert, e):
    kids = children(cert, e[1])
    t, p, h, l = kids[-1]                 # OCTET STRING
    return cert[p + h:p + h + l]

def main():
    ossl, subj, iss = sys.argv[1:4]
    c = pem(subj); i = pem(iss)
    tbs, extwrap, es = exts(c)
    sig = None; kept = b''
    for e in es:
        raw = c[e[1]:e[1] + e[2] + e[3]]
        if c[e[1] + e[2]:].startswith(OID_ASIGV):
            sig = ext_value(c, e)
        else:
            kept += raw
    if sig is None:
        raise SystemExit('no altSignatureValue')
    t, h, l = tlv(sig, 0)                 # BIT STRING
    sig = sig[h + 1:h + l]
    body = b''
    for n, (t, p, h, l) in enumerate(children(c, tbs[1])):
        raw = c[p:p + h + l]
        if t == 0xa3:
            raw = enc(0xa3, enc(0x30, kept))
        elif t == 0x30 and n == 2:        # version, serial, *signature*
            continue
        body += raw
    pre = enc(0x30, body)
    spki = None
    for e in exts(i)[2]:
        if i[e[1] + e[2]:].startswith(OID_SAPKI):
            spki = ext_value(i, e)
    if spki is None:
        raise SystemExit('issuer has no subjectAltPublicKeyInfo')
    d = tempfile.mkdtemp()
    for name, data in (('pre', pre), ('sig', sig), ('spki', spki)):
        open(os.path.join(d, name), 'wb').write(data)
    r = subprocess.run([ossl, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER',
                        '-inkey', d + '/spki', '-rawin', '-in', d + '/pre',
                        '-sigfile', d + '/sig'], capture_output=True, text=True)
    print('%s: alt signature %s (preTBS %d bytes, sig %d bytes)' % (
        os.path.basename(subj), 'OK' if r.returncode == 0 else 'FAILED', len(pre), len(sig)))
    if r.returncode:
        print(r.stdout.strip(), r.stderr.strip())
    sys.exit(r.returncode)

main()
