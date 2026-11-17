package org.bouncycastle.tls.crypto.impl.jcajce;

import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.interfaces.DHPublicKey;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.SM2ParameterSpec;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.HashAlgorithm;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.crypto.Tls13Verifier;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCertificateRole;
import org.bouncycastle.tls.crypto.TlsEncryptor;
import org.bouncycastle.tls.crypto.TlsVerifier;
import org.bouncycastle.tls.crypto.impl.LegacyTls13Verifier;
import org.bouncycastle.tls.crypto.impl.PQCUtil;
import org.bouncycastle.tls.crypto.impl.RSAUtil;
import org.bouncycastle.util.Strings;

/**
 * Implementation class for a raw public key (RFC 7250) based on the JCA. The certificate is just a
 * DER-encoded SubjectPublicKeyInfo, with no X.509 metadata: it has no serial number, signature
 * algorithm, extensions or KeyUsage, so all signature/encryption uses are permitted by the key
 * itself.
 * <p>
 * This is the base class for {@link JcaTlsCertificate} (an X.509 certificate is a SubjectPublicKeyInfo
 * plus X.509 metadata); subclasses override {@link #getPublicKey()},
 * {@link #getSubjectPublicKeyInfo()}, {@link #supportsKeyUsageBit(int)} and the X.509 accessors
 * ({@link #getEncoded()}, {@link #getExtension(ASN1ObjectIdentifier)}, {@link #getSerialNumber()},
 * {@link #getSigAlgOID()}, {@link #getSigAlgParams()}) to source them from the certificate. This
 * mirrors the lightweight {@code BcTlsCertificate extends BcTlsRawKeyCertificate} structure.
 */
public class JcaTlsRawKeyCertificate
    implements TlsCertificate
{
    protected static final int KU_DIGITAL_SIGNATURE = 0;
    protected static final int KU_NON_REPUDIATION = 1;
    protected static final int KU_KEY_ENCIPHERMENT = 2;
    protected static final int KU_DATA_ENCIPHERMENT = 3;
    protected static final int KU_KEY_AGREEMENT = 4;
    protected static final int KU_KEY_CERT_SIGN = 5;
    protected static final int KU_CRL_SIGN = 6;
    protected static final int KU_ENCIPHER_ONLY = 7;
    protected static final int KU_DECIPHER_ONLY = 8;

    protected final JcaTlsCrypto crypto;
    protected final SubjectPublicKeyInfo keyInfo;

    protected DHPublicKey pubKeyDH = null;
    protected ECPublicKey pubKeyEC = null;
    protected PublicKey pubKeyRSA = null;

    public JcaTlsRawKeyCertificate(JcaTlsCrypto crypto, byte[] keyInfo)
    {
        this(crypto, SubjectPublicKeyInfo.getInstance(keyInfo));
    }

    public JcaTlsRawKeyCertificate(JcaTlsCrypto crypto, SubjectPublicKeyInfo keyInfo)
    {
        this.crypto = crypto;
        this.keyInfo = keyInfo;
    }

    /**
     * For subclasses (e.g. {@link JcaTlsCertificate}) that source the public key from elsewhere and
     * override {@link #getPublicKey()} / {@link #getSubjectPublicKeyInfo()}.
     */
    protected JcaTlsRawKeyCertificate(JcaTlsCrypto crypto)
    {
        this.crypto = crypto;
        this.keyInfo = null;
    }

    public TlsEncryptor createEncryptor(int tlsCertificateRole) throws IOException
    {
        validateKeyUsageBit(KU_KEY_ENCIPHERMENT);

        switch (tlsCertificateRole)
        {
        case TlsCertificateRole.RSA_ENCRYPTION:
        {
            this.pubKeyRSA = getPubKeyRSA();
            return new JcaTlsRSAEncryptor(crypto, pubKeyRSA);
        }
        // TODO[gmssl]
//        case TlsCertificateRole.SM2_ENCRYPTION:
//        {
//            this.pubKeyEC = getPubKeyEC();
//            return new JcaTlsSM2Encryptor(crypto, pubKeyEC);
//        }
        }

        throw new TlsFatalAlert(AlertDescription.internal_error);
    }

    public TlsVerifier createVerifier(short signatureAlgorithm) throws IOException
    {
        switch (signatureAlgorithm)
        {
        case SignatureAlgorithm.ed25519:
        case SignatureAlgorithm.ed448:
        {
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            Tls13Verifier tls13Verifier = createVerifier(signatureScheme);
            return new LegacyTls13Verifier(signatureScheme, tls13Verifier);
        }
        }

        validateKeyUsageBit(KU_DIGITAL_SIGNATURE);

        switch (signatureAlgorithm)
        {
        case SignatureAlgorithm.dsa:
            return new JcaTlsDSAVerifier(crypto, getPubKeyDSS());

        case SignatureAlgorithm.ecdsa:
            return new JcaTlsECDSAVerifier(crypto, getPubKeyEC());

        case SignatureAlgorithm.rsa:
        {
            validateRSA_PKCS1();
            return new JcaTlsRSAVerifier(crypto, getPubKeyRSA());
        }

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(signatureAlgorithm);
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new JcaTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new JcaTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256:
        case SignatureAlgorithm.gostr34102012_512:

        default:
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    }

    /**
     * X9.146 chimera: create a verifier for the alternate public key this certificate carries in its
     * subjectAltPublicKeyInfo extension (X.509 (2019) sec. 9.8), used for the CertificateVerify signature
     * of cks_chimera_alternative(2) and the alternate signature of cks_chimera_hybrid(3).
     */
    public Tls13Verifier createAltVerifier(int signatureScheme) throws IOException
    {
        byte[] altKeyExtension = getExtension(Extension.subjectAltPublicKeyInfo);
        if (null == altKeyExtension)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                "No subjectAltPublicKeyInfo extension for X9.146 alternate-key verification");
        }

        SubjectAltPublicKeyInfo altPublicKeyInfo;
        try
        {
            altPublicKeyInfo = SubjectAltPublicKeyInfo.getInstance(altKeyExtension);
        }
        catch (RuntimeException e)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
        }

        return createAltVerifier(
            new SubjectPublicKeyInfo(altPublicKeyInfo.getAlgorithm(), altPublicKeyInfo.getSubjectAltPublicKey()),
            signatureScheme);
    }

    /**
     * X9.146 chimera: create a verifier for the supplied alternate public key (e.g. an issuer's
     * subjectAltPublicKeyInfo when checking the alternate signature on a chain link). This is the JCA
     * counterpart of {@code BcTlsRawKeyCertificate.createAltVerifier}; the algorithm constraints of the
     * signature scheme are checked against the alternate key's own AlgorithmIdentifier.
     */
    public Tls13Verifier createAltVerifier(SubjectPublicKeyInfo altKeyInfo, int signatureScheme) throws IOException
    {
        validateKeyUsageBit(KU_DIGITAL_SIGNATURE);

        if (null == altKeyInfo)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No alternate public key");
        }

        AlgorithmIdentifier altKeyAlgID = altKeyInfo.getAlgorithm();

        switch (signatureScheme)
        {
        case SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256:
        case SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384:
        case SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512:
        case SignatureScheme.ecdsa_secp256r1_sha256:
        case SignatureScheme.ecdsa_secp384r1_sha384:
        case SignatureScheme.ecdsa_secp521r1_sha512:
        case SignatureScheme.ecdsa_sha1:
        {
            PublicKey altKey = createPublicKey(altKeyInfo);
            if (!(altKey instanceof ECPublicKey))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Alternate public key not EC");
            }

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHECDSA";

            return crypto.createTls13Verifier(sigName, null, altKey);
        }

        case SignatureScheme.ed25519:
        {
            PublicKey altKey = createPublicKey(altKeyInfo);
            if (!isEdDSAKey(altKey, "Ed25519"))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Alternate public key not Ed25519");
            }

            return crypto.createTls13Verifier("Ed25519", null, altKey);
        }

        case SignatureScheme.ed448:
        {
            PublicKey altKey = createPublicKey(altKeyInfo);
            if (!isEdDSAKey(altKey, "Ed448"))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Alternate public key not Ed448");
            }

            return crypto.createTls13Verifier("Ed448", null, altKey);
        }

        case SignatureScheme.rsa_pkcs1_sha1:
        case SignatureScheme.rsa_pkcs1_sha256:
        case SignatureScheme.rsa_pkcs1_sha384:
        case SignatureScheme.rsa_pkcs1_sha512:
        {
            if (!RSAUtil.supportsPKCS1(altKeyAlgID))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "No support for rsa_pkcs1 signature schemes");
            }

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHRSA";

            return crypto.createTls13Verifier(sigName, null, createPublicKey(altKeyInfo));
        }

        case SignatureScheme.rsa_pss_pss_sha256:
        case SignatureScheme.rsa_pss_pss_sha384:
        case SignatureScheme.rsa_pss_pss_sha512:
        {
            if (!RSAUtil.supportsPSS_PSS(SignatureScheme.getSignatureAlgorithm(signatureScheme), altKeyAlgID))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "No support for rsa_pss_pss signature schemes");
            }

            return createAltVerifierRSAPSS(altKeyInfo, signatureScheme);
        }

        case SignatureScheme.rsa_pss_rsae_sha256:
        case SignatureScheme.rsa_pss_rsae_sha384:
        case SignatureScheme.rsa_pss_rsae_sha512:
        {
            if (!RSAUtil.supportsPSS_RSAE(altKeyAlgID))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "No support for rsa_pss_rsae signature schemes");
            }

            return createAltVerifierRSAPSS(altKeyInfo, signatureScheme);
        }

        case SignatureScheme.mldsa44:
        case SignatureScheme.mldsa65:
        case SignatureScheme.mldsa87:
        {
            /*
             * draft-ietf-tls-mldsa: the scheme names the parameter set, so the alternate key has to be
             * of exactly that parameter set (the JCA "ML-DSA" signature would otherwise follow the key).
             */
            ASN1ObjectIdentifier mlDsaAlgOid = PQCUtil.getMLDSAObjectidentifier(signatureScheme);
            if (!PQCUtil.supportsMLDSA(altKeyAlgID, mlDsaAlgOid))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "No support for ML-DSA signature scheme");
            }

            return crypto.createTls13Verifier("ML-DSA", null, createPublicKey(altKeyInfo));
        }

        /*
         * Legacy hybrid codepoints (liboqs / wolfSSL) and the draft-reddy composite codepoints, when
         * signalled for a chimera certificate: the alternate half is the ML-DSA key. Same mapping as
         * BcTlsRawKeyCertificate.createAltVerifier.
         */
        case SignatureScheme.OQS_CODEPOINT_P256_MLDSA44:
        case SignatureScheme.OQS_CODEPOINT_RSA3072_MLDSA44:
        case SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2:
        case SignatureScheme.WOLFSSL_HYBRID_RSA3072_MLDSA_LEVEL2:
        case SignatureScheme.mldsa44_ecdsa_secp256r1_sha256:
        case SignatureScheme.mldsa65_ecdsa_secp384r1_sha384:
        case SignatureScheme.mldsa44_ed25519:
        case SignatureScheme.mldsa44_rsa2048_pkcs1_sha256:
        case SignatureScheme.mldsa44_rsa2048_pss_pss_sha256:
            return createAltVerifier(altKeyInfo, SignatureScheme.mldsa44);

        case SignatureScheme.mldsa65_ed25519:
        case SignatureScheme.WOLFSSL_HYBRID_P384_MLDSA_LEVEL3:
        case SignatureScheme.OQS_CODEPOINT_P384_MLDSA65:
            return createAltVerifier(altKeyInfo, SignatureScheme.mldsa65);

        case SignatureScheme.OQS_CODEPOINT_P521_MLDSA87:
        case SignatureScheme.WOLFSSL_HYBRID_P521_MLDSA_LEVEL5:
        case SignatureScheme.mldsa87_ecdsa_secp521r1_sha51:
        case SignatureScheme.mldsa87_ed448:
            return createAltVerifier(altKeyInfo, SignatureScheme.mldsa87);

        default:
            throw new TlsFatalAlert(AlertDescription.certificate_unknown);
        }
    }

    private Tls13Verifier createAltVerifierRSAPSS(SubjectPublicKeyInfo altKeyInfo, int signatureScheme)
        throws IOException
    {
        int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
        String digestName = crypto.getDigestName(cryptoHashAlgorithm);
        String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
            + "WITHRSAANDMGF1";

        // NOTE: We explicitly set them even though they should be the defaults, because providers vary
        AlgorithmParameterSpec pssSpec = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getPSSParameterSpec(
            cryptoHashAlgorithm, digestName, crypto.getHelper());

        return crypto.createTls13Verifier(sigName, pssSpec, createPublicKey(altKeyInfo));
    }

    public Tls13Verifier createVerifier(int signatureScheme) throws IOException
    {
        return createVerifier(signatureScheme, KU_DIGITAL_SIGNATURE);
    }

    /**
     * X9.146 chain checks: a verifier for a certificate signature made by this certificate's key (this
     * certificate acting as the issuer); a keyUsage extension must assert keyCertSign (RFC 5280 sec. 4.2.1.3).
     */
    public Tls13Verifier createCertificateVerifier(int signatureScheme) throws IOException
    {
        return createVerifier(signatureScheme, KU_KEY_CERT_SIGN);
    }

    public Tls13Verifier createCertificateAltVerifier(SubjectPublicKeyInfo altKeyInfo, int signatureScheme)
        throws IOException
    {
        return createAltVerifier(altKeyInfo, signatureScheme);
    }

    private Tls13Verifier createVerifier(int signatureScheme, int keyUsageBit) throws IOException
    {
        validateKeyUsageBit(keyUsageBit);

        switch (signatureScheme)
        {
        case SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256:
        case SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384:
        case SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512:
        case SignatureScheme.ecdsa_secp256r1_sha256:
        case SignatureScheme.ecdsa_secp384r1_sha384:
        case SignatureScheme.ecdsa_secp521r1_sha512:
        case SignatureScheme.ecdsa_sha1:
        {
            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHECDSA";

            return crypto.createTls13Verifier(sigName, null, getPubKeyEC());
        }

        case SignatureScheme.ed25519:
            return crypto.createTls13Verifier("Ed25519", null, getPubKeyEd25519());

        case SignatureScheme.ed448:
            return crypto.createTls13Verifier("Ed448", null, getPubKeyEd448());

        case SignatureScheme.rsa_pkcs1_sha1:
        case SignatureScheme.rsa_pkcs1_sha256:
        case SignatureScheme.rsa_pkcs1_sha384:
        case SignatureScheme.rsa_pkcs1_sha512:
        {
            validateRSA_PKCS1();

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHRSA";

            return crypto.createTls13Verifier(sigName, null, getPubKeyRSA());
        }

        case SignatureScheme.rsa_pss_pss_sha256:
        case SignatureScheme.rsa_pss_pss_sha384:
        case SignatureScheme.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(SignatureScheme.getSignatureAlgorithm(signatureScheme));

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHRSAANDMGF1";

            // NOTE: We explicitly set them even though they should be the defaults, because providers vary
            AlgorithmParameterSpec pssSpec = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getPSSParameterSpec(
                cryptoHashAlgorithm, digestName, crypto.getHelper());

            return crypto.createTls13Verifier(sigName, pssSpec, getPubKeyRSA());
        }

        case SignatureScheme.rsa_pss_rsae_sha256:
        case SignatureScheme.rsa_pss_rsae_sha384:
        case SignatureScheme.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            String digestName = crypto.getDigestName(cryptoHashAlgorithm);
            String sigName = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getDigestSigAlgName(digestName)
                + "WITHRSAANDMGF1";

            // NOTE: We explicitly set them even though they should be the defaults, because providers vary
            AlgorithmParameterSpec pssSpec = org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil.getPSSParameterSpec(
                cryptoHashAlgorithm, digestName, crypto.getHelper());

            return crypto.createTls13Verifier(sigName, pssSpec, getPubKeyRSA());
        }

        // RFC 8998
        case SignatureScheme.sm2sig_sm3:
        {
            byte[] identifier = Strings.toByteArray("TLSv1.3+GM+Cipher+Suite");
            AlgorithmParameterSpec sm2Spec = new SM2ParameterSpec(identifier);

            return crypto.createTls13Verifier("SM3withSM2", sm2Spec, getPubKeyEC());
        }

        case SignatureScheme.mldsa44:
        case SignatureScheme.mldsa65:
        case SignatureScheme.mldsa87:
        {
            ASN1ObjectIdentifier mlDsaAlgOid = PQCUtil.getMLDSAObjectidentifier(signatureScheme);
            validateMLDSA(mlDsaAlgOid);

            return crypto.createTls13Verifier("ML-DSA", null, getPubKeyMLDSA());
        }

        case SignatureScheme.DRAFT_slhdsa_sha2_128s:
        case SignatureScheme.DRAFT_slhdsa_sha2_128f:
        case SignatureScheme.DRAFT_slhdsa_sha2_192s:
        case SignatureScheme.DRAFT_slhdsa_sha2_192f:
        case SignatureScheme.DRAFT_slhdsa_sha2_256s:
        case SignatureScheme.DRAFT_slhdsa_sha2_256f:
        case SignatureScheme.DRAFT_slhdsa_shake_128s:
        case SignatureScheme.DRAFT_slhdsa_shake_128f:
        case SignatureScheme.DRAFT_slhdsa_shake_192s:
        case SignatureScheme.DRAFT_slhdsa_shake_192f:
        case SignatureScheme.DRAFT_slhdsa_shake_256s:
        case SignatureScheme.DRAFT_slhdsa_shake_256f:
        {
            ASN1ObjectIdentifier slhDsaAlgOid = PQCUtil.getSLHDSAObjectidentifier(signatureScheme);
            validateSLHDSA(slhDsaAlgOid);

            return crypto.createTls13Verifier("SLH-DSA", null, getPubKeySLHDSA());
        }

        case SignatureScheme.mldsa44_ecdsa_secp256r1_sha256:
        {
            /*
             * X9.146 QTLS CKS 4 (draft-reddy-tls-composite-mldsa): verify the WHOLE composite signature --
             * both the ML-DSA and the classical (ECDSA P-256 / SHA-256) component -- against the single
             * composite public key, via BC's JCA composite-signature provider. The TLS codepoint maps to the
             * draft-ounsworth composite algorithm OID (id_MLDSA44_ECDSA_P256_SHA256), which BC registers as a
             * Signature and against which getPublicKey() resolves a CompositePublicKey. This is real
             * composite verification, not the interim single-component split used by the lightweight path.
             *
             * NOTE: only mldsa44_ecdsa_secp256r1_sha256 is wired here (its hash matches the ounsworth combo);
             * the other draft-reddy composite codepoints need per-codepoint OID mapping and are not yet
             * bridged. Signing a composite CertificateVerify (the credential side) is a separate follow-up.
             */
            return crypto.createTls13Verifier(
                IANAObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256.getId(), null, getPublicKey());
        }

        default:
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    }

    public byte[] getEncoded() throws IOException
    {
        return keyInfo.getEncoded(ASN1Encoding.DER);
    }

    public byte[] getExtension(ASN1ObjectIdentifier extensionOID) throws IOException
    {
        return null;
    }

    public BigInteger getSerialNumber()
    {
        return null;
    }

    public String getSigAlgOID()
    {
        return null;
    }

    public ASN1Encodable getSigAlgParams() throws IOException
    {
        return null;
    }

    public String getAltSigAlgOID()
    {
        return null;
    }

    public ASN1Encodable getAltSigAlgParams() throws IOException
    {
        return null;
    }

    DHPublicKey getPubKeyDH() throws IOException
    {
        try
        {
            return (DHPublicKey)getPublicKey();
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DH", e);
        }
    }

    DSAPublicKey getPubKeyDSS() throws IOException
    {
        try
        {
            return (DSAPublicKey)getPublicKey();
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DSS", e);
        }
    }

    ECPublicKey getPubKeyEC() throws IOException
    {
        try
        {
            return (ECPublicKey)getPublicKey();
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not EC", e);
        }
    }

    PublicKey getPubKeyEd25519() throws IOException
    {
        PublicKey publicKey = getPublicKey();
        if (!"Ed25519".equals(publicKey.getAlgorithm()))
        {
            // Oracle provider (Java 15+) returns the key as an EdDSA one
            if (!("EdDSA".equals(publicKey.getAlgorithm()) && publicKey.toString().indexOf("Ed25519") >= 0))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed25519");
            }
        }
        return publicKey;
    }

    PublicKey getPubKeyEd448() throws IOException
    {
        PublicKey publicKey = getPublicKey();
        if (!"Ed448".equals(publicKey.getAlgorithm()))
        {
            // Oracle provider (Java 15+) returns the key as an EdDSA one
            if (!("EdDSA".equals(publicKey.getAlgorithm()) && publicKey.toString().indexOf("Ed448") >= 0))
            {
                throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed448");
            }
        }
        return publicKey;
    }

    PublicKey getPubKeyRSA() throws IOException
    {
        // TODO[tls] How to reliably check that this is an RSA key?
        return getPublicKey();
    }

    PublicKey getPubKeyMLDSA() throws IOException
    {
        return getPublicKey();
    }

    PublicKey getPubKeySLHDSA() throws IOException
    {
        return getPublicKey();
    }

    public short getLegacySignatureAlgorithm() throws IOException
    {
        PublicKey publicKey = getPublicKey();

        if (!supportsKeyUsageBit(KU_DIGITAL_SIGNATURE))
        {
            return -1;
        }

        /*
         * RFC 5246 7.4.6. Client Certificate
         */

        /*
         * RSA public key; the certificate MUST allow the key to be used for signing with the
         * signature scheme and hash algorithm that will be employed in the certificate verify
         * message.
         */
        if (publicKey instanceof RSAPublicKey)
        {
            return SignatureAlgorithm.rsa;
        }

        /*
         * DSA public key; the certificate MUST allow the key to be used for signing with the hash
         * algorithm that will be employed in the certificate verify message.
         */
        if (publicKey instanceof DSAPublicKey)
        {
            return SignatureAlgorithm.dsa;
        }

        /*
         * ECDSA-capable public key; the certificate MUST allow the key to be used for signing with
         * the hash algorithm that will be employed in the certificate verify message; the public
         * key MUST use a curve and point format supported by the server.
         */
        if (publicKey instanceof ECPublicKey)
        {
            // TODO Check the curve and point format
            return SignatureAlgorithm.ecdsa;
        }

        return -1;
    }

    public boolean supportsSignatureAlgorithm(short signatureAlgorithm) throws IOException
    {
        if (!supportsKeyUsageBit(KU_DIGITAL_SIGNATURE))
        {
            return false;
        }

        return implSupportsSignatureAlgorithm(signatureAlgorithm);
    }

    public boolean supportsSignatureAlgorithmCA(short signatureAlgorithm) throws IOException
    {
        return implSupportsSignatureAlgorithm(signatureAlgorithm);
    }

    public TlsCertificate checkUsageInRole(int tlsCertificateRole) throws IOException
    {
        switch (tlsCertificateRole)
        {
        case TlsCertificateRole.DH:
        {
            validateKeyUsageBit(KU_KEY_AGREEMENT);
            this.pubKeyDH = getPubKeyDH();
            return this;
        }

        case TlsCertificateRole.ECDH:
        {
            validateKeyUsageBit(KU_KEY_AGREEMENT);
            this.pubKeyEC = getPubKeyEC();
            return this;
        }
        }

        throw new TlsFatalAlert(AlertDescription.internal_error);
    }

    protected boolean implSupportsSignatureAlgorithm(short signatureAlgorithm) throws IOException
    {
        PublicKey publicKey = getPublicKey();

        switch (signatureAlgorithm)
        {
        case SignatureAlgorithm.rsa:
            return supportsRSA_PKCS1()
                && publicKey instanceof RSAPublicKey;

        case SignatureAlgorithm.dsa:
            return publicKey instanceof DSAPublicKey;

        case SignatureAlgorithm.ecdsa:
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
            return publicKey instanceof ECPublicKey;

        case SignatureAlgorithm.ed25519:
            return "Ed25519".equals(publicKey.getAlgorithm());

        case SignatureAlgorithm.ed448:
            return "Ed448".equals(publicKey.getAlgorithm());

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
            return supportsRSA_PSS_RSAE()
                && publicKey instanceof RSAPublicKey;

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
            return supportsRSA_PSS_PSS(signatureAlgorithm)
                && publicKey instanceof RSAPublicKey;

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256:
        case SignatureAlgorithm.gostr34102012_512:

        default:
            return false;
        }
    }

    protected PublicKey getPublicKey() throws IOException
    {
        return createPublicKey(keyInfo);
    }

    /**
     * Build a JCA public key from a SubjectPublicKeyInfo via the crypto's JcaJceHelper.
     */
    protected PublicKey createPublicKey(SubjectPublicKeyInfo publicKeyInfo) throws IOException
    {
        try
        {
            KeyFactory keyFactory = crypto.getHelper().createKeyFactory(
                publicKeyInfo.getAlgorithm().getAlgorithm().getId());
            return keyFactory.generatePublic(new X509EncodedKeySpec(publicKeyInfo.getEncoded(ASN1Encoding.DER)));
        }
        catch (Exception e)
        {
            throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
        }
    }

    private static boolean isEdDSAKey(PublicKey publicKey, String curveName)
    {
        // Oracle provider (Java 15+) returns the key as an EdDSA one
        return curveName.equals(publicKey.getAlgorithm())
            || ("EdDSA".equals(publicKey.getAlgorithm()) && publicKey.toString().indexOf(curveName) >= 0);
    }

    protected SubjectPublicKeyInfo getSubjectPublicKeyInfo() throws IOException
    {
        return keyInfo;
    }

    protected boolean supportsKeyUsageBit(int keyUsageBit)
    {
        return true;
    }

    protected boolean supportsMLDSA(ASN1ObjectIdentifier mlDsaAlgOid)
        throws IOException
    {
        AlgorithmIdentifier pubKeyAlgID = getSubjectPublicKeyInfo().getAlgorithm();
        return PQCUtil.supportsMLDSA(pubKeyAlgID, mlDsaAlgOid);
    }

    protected boolean supportsRSA_PKCS1()
        throws IOException
    {
        AlgorithmIdentifier pubKeyAlgID = getSubjectPublicKeyInfo().getAlgorithm();
        return RSAUtil.supportsPKCS1(pubKeyAlgID);
    }

    protected boolean supportsRSA_PSS_PSS(short signatureAlgorithm)
        throws IOException
    {
        AlgorithmIdentifier pubKeyAlgID = getSubjectPublicKeyInfo().getAlgorithm();
        return RSAUtil.supportsPSS_PSS(signatureAlgorithm, pubKeyAlgID);
    }

    protected boolean supportsRSA_PSS_RSAE()
        throws IOException
    {
        AlgorithmIdentifier pubKeyAlgID = getSubjectPublicKeyInfo().getAlgorithm();
        return RSAUtil.supportsPSS_RSAE(pubKeyAlgID);
    }

    protected boolean supportsSLHDSA(ASN1ObjectIdentifier slhDsaAlgOid)
        throws IOException
    {
        AlgorithmIdentifier pubKeyAlgID = getSubjectPublicKeyInfo().getAlgorithm();
        return PQCUtil.supportsSLHDSA(pubKeyAlgID, slhDsaAlgOid);
    }

    protected void validateKeyUsageBit(int keyUsageBit)
        throws IOException
    {
        if (!supportsKeyUsageBit(keyUsageBit))
        {
            switch (keyUsageBit)
            {
            case KeyUsage.digitalSignature:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow digital signatures");
            case KeyUsage.keyAgreement:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow key agreement");
            case KeyUsage.keyEncipherment:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "KeyUsage does not allow key encipherment");
            default:
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }
        }
    }

    protected void validateMLDSA(ASN1ObjectIdentifier mlDsaAlgOid)
        throws IOException
    {
        if (!supportsMLDSA(mlDsaAlgOid))
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for ML-DSA signature scheme");
        }
    }

    protected void validateRSA_PKCS1()
        throws IOException
    {
        if (!supportsRSA_PKCS1())
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for rsa_pkcs1 signature schemes");
        }
    }

    protected void validateRSA_PSS_PSS(short signatureAlgorithm)
        throws IOException
    {
        if (!supportsRSA_PSS_PSS(signatureAlgorithm))
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                "No support for rsa_pss_pss signature schemes");
        }
    }

    protected void validateRSA_PSS_RSAE()
        throws IOException
    {
        if (!supportsRSA_PSS_RSAE())
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                "No support for rsa_pss_rsae signature schemes");
        }
    }

    protected void validateSLHDSA(ASN1ObjectIdentifier slhDsaAlgOid)
        throws IOException
    {
        if (!supportsSLHDSA(slhDsaAlgOid))
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "No support for SLH-DSA signature scheme");
        }
    }
}
