#!/usr/bin/env python3
"""usage: alt_spki.py <cert.pem>  -- writes the subjectAltPublicKeyInfo (2.5.29.72) DER to stdout"""
import sys, base64
b = open(sys.argv[1], 'rb').read()
d = base64.b64decode(b''.join(b.split(b'-----BEGIN CERTIFICATE-----')[1].split(b'-----END')[0].split()))
p = d.find(bytes.fromhex('0603551d48')) + 5
if d[p] == 1:            # critical BOOLEAN
    p += 3
assert d[p] == 4
n = d[p + 1] & 0x7f
l = int.from_bytes(d[p + 2:p + 2 + n], 'big')
sys.stdout.buffer.write(d[p + 2 + n:p + 2 + n + l])
