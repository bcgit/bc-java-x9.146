package org.bouncycastle.tls;

/**
 * The on-the-wire form ("dialect") an endpoint uses for ANSI X9.146 QTLS Certificate Key Selection
 * (CKS), selected per connection by {@link TlsPeer#getCertificateKeySelectionDialect()}.
 * <p>
 * Both dialects use the same {@code certificate_key_selection} extension code point ({@code 0xff92})
 * and the same CKS values; they differ in how those values are carried. The application always
 * configures its own CKS list the same way, through
 * {@link TlsExtensionsUtils#addCertificateKeySelectionList(java.util.Hashtable, int[])}; the protocol
 * re-encodes it on the wire for the dialect in force.
 */
public class CertificateKeySelectionDialect
{
    /**
     * The X9.146 draft (QTLS-20260721 Post-Edits) as Bouncy Castle implements it, and the default:
     * <ul>
     * <li>the extension body is {@code KeySelection signature_identifier<2..2^16-1>} - a two-octet
     * length followed by one octet per value (sec. 6.1);</li>
     * <li>the server's own list is local policy only, and the value it selects travels in the
     * {@code certificate_key_selection} extension of the first CertificateEntry of its Certificate
     * message;</li>
     * <li>client authentication negotiates its own value, through the CertificateRequest;</li>
     * <li>{@code cks_chimera_hybrid(3)} sends an {@link ExtendedCertificateVerify}: two independently
     * signalled SignatureSchemes, each with its own signature (sec. 6.4).</li>
     * </ul>
     */
    public static final int draft = 0;

    /**
     * The encoding wolfSSL ships (verified against v5.9.4-stable, the version the X9 PKI toolchain
     * builds, and unchanged on the wire in wolfSSL master as of November 2026), for interoperating
     * with wolfSSL:
     * <ul>
     * <li>the extension body is the raw value octets with no length prefix; wolfSSL accepts at most
     * three octets, each of which must be 1, 2 or 3, so only {@code cks_chimera_native(1)},
     * {@code cks_chimera_alternative(2)} and {@code cks_chimera_hybrid(3)} can be offered;</li>
     * <li>the server answers in EncryptedExtensions with the single value it selected (same
     * encoding), and nothing is added to the Certificate message;</li>
     * <li>the value negotiated for server authentication also governs client authentication;</li>
     * <li>{@code cks_chimera_hybrid(3)} sends a CertificateVerify whose SignatureScheme is one combined
     * {@code 0xFExx} hybrid code point (e.g. {@code 0xFEA1} for ECDSA P-256 + ML-DSA-44) and whose
     * signature field holds the native and alternative signatures, each with its own two-octet length;
     * both are made over the standard RFC 8446 sec. 4.4.3 content, as in the draft.</li>
     * </ul>
     * This is an interoperability concession, not the draft; see
     * {@code misc/x9146-interop/WOLFSSL-DIVERGENCES.md} in the Bouncy Castle source tree.
     */
    public static final int wolfssl = 1;

    public static String getName(int dialect)
    {
        switch (dialect)
        {
        case draft:
            return "draft";
        case wolfssl:
            return "wolfssl";
        default:
            return "UNKNOWN";
        }
    }

    public static String getText(int dialect)
    {
        return getName(dialect) + "(" + dialect + ")";
    }

    public static boolean isValid(int dialect)
    {
        return dialect == draft || dialect == wolfssl;
    }
}
