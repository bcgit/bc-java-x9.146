package org.bouncycastle.tls.test;

import org.bouncycastle.tls.crypto.TlsCrypto;

/**
 * Runs every {@link TlsX9146ProtocolTest} row with both endpoints on the JCA crypto backend
 * ({@code JcaTlsCrypto}), covering the X9.146 chimera alternate-key verifier
 * ({@code JcaTlsRawKeyCertificate.createAltVerifier}) and the dual (native + alternate key) signer
 * credential ({@code JcaDefaultTlsCredentialedSigner}) for CKS 2 and 3.
 */
public class JcaTlsX9146ProtocolTest
    extends TlsX9146ProtocolTest
{
    protected TlsCrypto newCrypto()
    {
        return newJcaCrypto();
    }
}
