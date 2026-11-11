package org.bouncycastle.tls;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * The ExtendedCertificateVerify message of ANSI X9.146 QTLS (draft 2026-07-07 sec. 6.4).
 * <p>
 * It carries two independently-signalled signatures and is used in place of the RFC 8446
 * {@link CertificateVerify} body (under handshake type {@code certificate_verify(15)}) if and
 * only if the negotiated CKS value is {@code cks_chimera_hybrid(3)} or
 * {@code cks_related_certs_hybrid(5)}:
 * <pre>
 * struct {
 *     SignatureScheme primaryAlgorithm;
 *     opaque         signature&lt;0..2^16-1&gt;;
 *     SignatureScheme altAlgorithm;
 *     opaque         altSignature&lt;0..2^16-1&gt;;
 * } ExtendedCertificateVerify;
 * </pre>
 * Each signature is verified against its own explicitly-signalled scheme, unlike the pre-2026
 * interim transport that repurposed a single combined {@code SignatureScheme} codepoint and
 * concatenated the two signatures into one {@code DigitallySigned} body.
 *
 * <p>
 * Under {@link CertificateKeySelectionDialect#wolfssl} the same two signatures travel in wolfSSL's
 * form instead (see {@link #encode(OutputStream, int)}).
 *
 * @see TlsUtils#cksUsesExtendedCertificateVerify(short)
 */
public final class ExtendedCertificateVerify
{
    private final int primaryAlgorithm;
    private final byte[] primarySignature;
    private final int altAlgorithm;
    private final byte[] altSignature;

    public ExtendedCertificateVerify(int primaryAlgorithm, byte[] primarySignature, int altAlgorithm,
        byte[] altSignature)
    {
        if (!TlsUtils.isValidUint16(primaryAlgorithm))
        {
            throw new IllegalArgumentException("'primaryAlgorithm'");
        }
        if (!TlsUtils.isValidUint16(altAlgorithm))
        {
            throw new IllegalArgumentException("'altAlgorithm'");
        }
        if (primarySignature == null)
        {
            throw new NullPointerException("'primarySignature' cannot be null");
        }
        if (altSignature == null)
        {
            throw new NullPointerException("'altSignature' cannot be null");
        }

        this.primaryAlgorithm = primaryAlgorithm;
        this.primarySignature = primarySignature;
        this.altAlgorithm = altAlgorithm;
        this.altSignature = altSignature;
    }

    /**
     * @return the primary algorithm (a signature scheme)
     * @see SignatureScheme
     */
    public int getPrimaryAlgorithm()
    {
        return primaryAlgorithm;
    }

    public byte[] getPrimarySignature()
    {
        return primarySignature;
    }

    /**
     * @return the alternate algorithm (a signature scheme)
     * @see SignatureScheme
     */
    public int getAltAlgorithm()
    {
        return altAlgorithm;
    }

    public byte[] getAltSignature()
    {
        return altSignature;
    }

    /**
     * Encode this {@link ExtendedCertificateVerify} to an {@link OutputStream}.
     *
     * @param output
     *            the {@link OutputStream} to encode to.
     * @throws IOException
     */
    public void encode(OutputStream output) throws IOException
    {
        TlsUtils.writeUint16(primaryAlgorithm, output);
        TlsUtils.writeOpaque16(primarySignature, output);
        TlsUtils.writeUint16(altAlgorithm, output);
        TlsUtils.writeOpaque16(altSignature, output);
    }

    /**
     * Encode this {@link ExtendedCertificateVerify} in the given {@link CertificateKeySelectionDialect}.
     * <p>
     * {@link CertificateKeySelectionDialect#wolfssl} writes what wolfSSL (v5.9.4) sends for its
     * {@code WOLFSSL_CKS_SIGSPEC_BOTH}: a single combined hybrid SignatureScheme (see
     * {@link #getWolfSSLHybridScheme(int, int)}) followed by
     * {@code opaque signatures<0..2^16-1>}, whose content is the primary and then the alternative
     * signature, each as {@code opaque<0..2^16-1>}.
     *
     * @param output
     *            the {@link OutputStream} to encode to.
     * @param dialect
     *            a {@link CertificateKeySelectionDialect} value.
     * @throws IOException
     *            if the dialect has no encoding for this pair of signature schemes.
     */
    public void encode(OutputStream output, int dialect) throws IOException
    {
        if (dialect != CertificateKeySelectionDialect.wolfssl)
        {
            encode(output);
            return;
        }

        int hybridScheme = getWolfSSLHybridScheme(primaryAlgorithm, altAlgorithm);
        if (hybridScheme < 0)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, "no wolfSSL hybrid SignatureScheme for "
                + SignatureScheme.getText(primaryAlgorithm) + " + " + SignatureScheme.getText(altAlgorithm));
        }

        ByteArrayOutputStream signatures = new ByteArrayOutputStream();
        TlsUtils.writeOpaque16(primarySignature, signatures);
        TlsUtils.writeOpaque16(altSignature, signatures);

        TlsUtils.writeUint16(hybridScheme, output);
        TlsUtils.writeOpaque16(signatures.toByteArray(), output);
    }

    /**
     * Parse an {@link ExtendedCertificateVerify} in the given {@link CertificateKeySelectionDialect}
     * (see {@link #encode(OutputStream, int)}).
     *
     * @param context
     *            the {@link TlsContext} of the current connection.
     * @param input
     *            the {@link InputStream} to parse from.
     * @param dialect
     *            a {@link CertificateKeySelectionDialect} value.
     * @return an {@link ExtendedCertificateVerify} object.
     * @throws IOException
     */
    public static ExtendedCertificateVerify parse(TlsContext context, InputStream input, int dialect)
        throws IOException
    {
        if (dialect != CertificateKeySelectionDialect.wolfssl)
        {
            return parse(context, input);
        }

        if (!TlsUtils.isTLSv13(context))
        {
            throw new IllegalStateException();
        }

        int hybridScheme = TlsUtils.readUint16(input);
        int[] components = getWolfSSLHybridComponents(hybridScheme);
        if (null == components)
        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                "unknown wolfSSL hybrid SignatureScheme " + SignatureScheme.getText(hybridScheme));
        }

        ByteArrayInputStream signatures = new ByteArrayInputStream(TlsUtils.readOpaque16(input));
        byte[] primarySignature = TlsUtils.readOpaque16(signatures);
        byte[] altSignature = TlsUtils.readOpaque16(signatures);
        TlsProtocol.assertEmpty(signatures);

        return new ExtendedCertificateVerify(components[0], primarySignature, components[1], altSignature);
    }

    /*
     * wolfSSL v5.9.4 src/tls13.c EncodeDualSigAlg / DecodeTls13HybridSigAlg ("These match up with what
     * the OQS team has defined"): {hybrid, native, alternative}. wolfSSL picks the code from the two key
     * types alone and derives the native hash from the code, so the native scheme here is the one whose
     * hash the code implies. wolfSSL's ML-DSA-first (0xFED1-0xFED4) and Falcon codes are not mapped.
     */
    private static final int[][] WOLFSSL_HYBRID_SCHEMES = {
        { SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2, SignatureScheme.ecdsa_secp256r1_sha256,
            SignatureScheme.mldsa44 },
        { SignatureScheme.WOLFSSL_HYBRID_RSA3072_MLDSA_LEVEL2, SignatureScheme.rsa_pss_rsae_sha256,
            SignatureScheme.mldsa44 },
        { SignatureScheme.WOLFSSL_HYBRID_P384_MLDSA_LEVEL3, SignatureScheme.ecdsa_secp384r1_sha384,
            SignatureScheme.mldsa65 },
        { SignatureScheme.WOLFSSL_HYBRID_P521_MLDSA_LEVEL5, SignatureScheme.ecdsa_secp521r1_sha512,
            SignatureScheme.mldsa87 },
    };

    /*
     * Encode-only aliases: wolfSSL treats a brainpool native key as plain ECDSA here, so it sends (and
     * expects) the same code as for the NIST curve with the same hash. Parsing always yields the NIST
     * scheme name; the ECDSA verifier works from the certificate's key, so a brainpool key still verifies.
     */
    private static final int[][] WOLFSSL_HYBRID_SCHEME_ALIASES = {
        { SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2, SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256,
            SignatureScheme.mldsa44 },
        { SignatureScheme.WOLFSSL_HYBRID_P384_MLDSA_LEVEL3, SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384,
            SignatureScheme.mldsa65 },
        { SignatureScheme.WOLFSSL_HYBRID_P521_MLDSA_LEVEL5, SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512,
            SignatureScheme.mldsa87 },
    };

    /**
     * @return the wolfSSL combined hybrid SignatureScheme for a primary (native) and alternative
     *         scheme, or -1 if wolfSSL defines none for the pair.
     */
    public static int getWolfSSLHybridScheme(int primaryScheme, int altScheme)
    {
        int scheme = findWolfSSLHybridScheme(WOLFSSL_HYBRID_SCHEMES, primaryScheme, altScheme);
        return scheme >= 0 ? scheme : findWolfSSLHybridScheme(WOLFSSL_HYBRID_SCHEME_ALIASES, primaryScheme, altScheme);
    }

    private static int findWolfSSLHybridScheme(int[][] table, int primaryScheme, int altScheme)
    {
        for (int i = 0; i < table.length; ++i)
        {
            int[] entry = table[i];
            if (entry[1] == primaryScheme && entry[2] == altScheme)
            {
                return entry[0];
            }
        }
        return -1;
    }

    /**
     * @return {primary, alternative} SignatureSchemes for a wolfSSL combined hybrid SignatureScheme, or
     *         null if it is not one Bouncy Castle maps.
     */
    public static int[] getWolfSSLHybridComponents(int hybridScheme)
    {
        for (int i = 0; i < WOLFSSL_HYBRID_SCHEMES.length; ++i)
        {
            int[] entry = WOLFSSL_HYBRID_SCHEMES[i];
            if (entry[0] == hybridScheme)
            {
                return new int[]{ entry[1], entry[2] };
            }
        }
        return null;
    }

    /**
     * Parse an {@link ExtendedCertificateVerify} from an {@link InputStream}.
     *
     * @param context
     *            the {@link TlsContext} of the current connection.
     * @param input
     *            the {@link InputStream} to parse from.
     * @return an {@link ExtendedCertificateVerify} object.
     * @throws IOException
     */
    public static ExtendedCertificateVerify parse(TlsContext context, InputStream input) throws IOException
    {
        if (!TlsUtils.isTLSv13(context))
        {
            throw new IllegalStateException();
        }

        int primaryAlgorithm = TlsUtils.readUint16(input);
        byte[] primarySignature = TlsUtils.readOpaque16(input);
        int altAlgorithm = TlsUtils.readUint16(input);
        byte[] altSignature = TlsUtils.readOpaque16(input);
        return new ExtendedCertificateVerify(primaryAlgorithm, primarySignature, altAlgorithm, altSignature);
    }
}
