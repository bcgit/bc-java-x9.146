package org.bouncycastle.tls.crypto;

import java.io.IOException;
import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureScheme;

/**
 * Interface providing the functional representation of a single X.509 certificate.
 */
public interface TlsCertificate
{
    /**
     * Return an encryptor based on the public key in this certificate.
     *
     * @param tlsCertificateRole
     *            {@link TlsCertificateRole}
     * @return a TlsEncryptor based on this certificate's public key.
     */
    TlsEncryptor createEncryptor(int tlsCertificateRole) throws IOException;

    /**
     * @param signatureAlgorithm
     *            {@link SignatureAlgorithm}
     */
    TlsVerifier createVerifier(short signatureAlgorithm) throws IOException;

    /**
     * @param signatureScheme
     *            {@link SignatureScheme}
     */
    Tls13Verifier createVerifier(int signatureScheme) throws IOException;
    Tls13Verifier createAltVerifier(SubjectPublicKeyInfo altKeyInfo, int signatureScheme) throws IOException;
    Tls13Verifier createAltVerifier(int signatureScheme) throws IOException;

    /**
     * Return a verifier for a signature made over a certificate by this certificate's key, i.e. with this
     * certificate in the issuer role of a certification path (X9.146 chimera chain checks). Unlike
     * {@link #createVerifier(int)}, which is for a CertificateVerify and so requires the digitalSignature
     * key usage, this requires keyCertSign when a keyUsage extension is present (RFC 5280 sec. 4.2.1.3).
     *
     * @param signatureScheme
     *            {@link SignatureScheme}
     */
    Tls13Verifier createCertificateVerifier(int signatureScheme) throws IOException;

    /**
     * The alternate-key counterpart of {@link #createCertificateVerifier(int)}: a verifier for an
     * altSignatureValue made by {@code altKeyInfo}, this certificate's subjectAltPublicKeyInfo key.
     *
     * @param signatureScheme
     *            {@link SignatureScheme}
     */
    Tls13Verifier createCertificateAltVerifier(SubjectPublicKeyInfo altKeyInfo, int signatureScheme)
        throws IOException;

    byte[] getEncoded() throws IOException;

    byte[] getExtension(ASN1ObjectIdentifier extensionOID) throws IOException;

    BigInteger getSerialNumber();

    /**
     * @return the OID of this certificate's 'signatureAlgorithm', as a String.
     */
    String getSigAlgOID();
    String getAltSigAlgOID();

    ASN1Encodable getSigAlgParams() throws IOException;
    ASN1Encodable getAltSigAlgParams() throws IOException;

    /**
     * @return {@link SignatureAlgorithm}
     */
    short getLegacySignatureAlgorithm() throws IOException;

    /**
     * @param signatureAlgorithm {@link SignatureAlgorithm}
     * @return true if (and only if) this certificate can be used to verify the given signature algorithm. 
     */
    boolean supportsSignatureAlgorithm(short signatureAlgorithm) throws IOException;

    boolean supportsSignatureAlgorithmCA(short signatureAlgorithm) throws IOException;

    /**
     * @param tlsCertificateRole
     *            {@link TlsCertificateRole}
     */
    TlsCertificate checkUsageInRole(int tlsCertificateRole) throws IOException;
}
