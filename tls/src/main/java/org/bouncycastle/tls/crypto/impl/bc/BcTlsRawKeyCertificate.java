package org.bouncycastle.tls.crypto.impl.bc;

import java.io.IOException;
import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.DHPublicKeyParameters;
import org.bouncycastle.crypto.params.DSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.PSSSigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.MessageSignerAdapter;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.HashAlgorithm;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.Tls13Verifier;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCertificateRole;
import org.bouncycastle.tls.crypto.TlsCryptoUtils;
import org.bouncycastle.tls.crypto.TlsEncryptor;
import org.bouncycastle.tls.crypto.TlsVerifier;
import org.bouncycastle.tls.crypto.impl.LegacyTls13Verifier;
import org.bouncycastle.tls.crypto.impl.PQCUtil;
import org.bouncycastle.tls.crypto.impl.RSAUtil;
import org.bouncycastle.util.Strings;

/**
 * Implementation class for a single X.509 certificate based on the BC light-weight API.
 */
public class BcTlsRawKeyCertificate
    implements TlsCertificate
{
    protected final BcTlsCrypto crypto;
    protected final SubjectPublicKeyInfo keyInfo;

    protected DHPublicKeyParameters pubKeyDH = null;
    protected ECPublicKeyParameters pubKeyEC = null;
    protected Ed25519PublicKeyParameters pubKeyEd25519 = null;
    protected Ed448PublicKeyParameters pubKeyEd448 = null;
    protected RSAKeyParameters pubKeyRSA = null;

    public BcTlsRawKeyCertificate(BcTlsCrypto crypto, byte[] keyInfo)
    {
        this(crypto, SubjectPublicKeyInfo.getInstance(keyInfo));
    }

    public BcTlsRawKeyCertificate(BcTlsCrypto crypto, SubjectPublicKeyInfo keyInfo)
    {
        this.crypto = crypto;
        this.keyInfo = keyInfo;
    }    

    public SubjectPublicKeyInfo getSubjectPublicKeyInfo()
    {
        return keyInfo;
    }

    public TlsEncryptor createEncryptor(int tlsCertificateRole) throws IOException
    {
        validateKeyUsage(KeyUsage.keyEncipherment);

        switch (tlsCertificateRole)
        {
        case TlsCertificateRole.RSA_ENCRYPTION:
        {
            this.pubKeyRSA = getPubKeyRSA();
            return new BcTlsRSAEncryptor(crypto, pubKeyRSA);
        }
        // TODO[gmssl]
//        case TlsCertificateRole.SM2_ENCRYPTION:
//        {
//            this.pubKeyEC = getPubKeyEC();
//            return new BcTlsSM2Encryptor(crypto, pubKeyEC);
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

        validateKeyUsage(KeyUsage.digitalSignature);

        switch (signatureAlgorithm)
        {
        case SignatureAlgorithm.dsa:
            return new BcTlsDSAVerifier(crypto, getPubKeyDSS());

        case SignatureAlgorithm.ecdsa:
            return new BcTlsECDSAVerifier(crypto, getPubKeyEC());

        case SignatureAlgorithm.rsa:
        {
            validateRSA_PKCS1();
            return new BcTlsRSAVerifier(crypto, getPubKeyRSA());
        }

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(signatureAlgorithm);
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();
            int signatureScheme = SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm);
            return new BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), signatureScheme);
        }

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256:
        case SignatureAlgorithm.gostr34102012_512:

        default:
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    }

    public Tls13Verifier createAltVerifier(int signatureScheme) throws IOException
    {
        return createAltVerifier(getAltKeyInfo(), signatureScheme);
    }

    private SubjectPublicKeyInfo getAltKeyInfo() throws IOException
    {
        SubjectAltPublicKeyInfo altPublicKeyInfo = SubjectAltPublicKeyInfo.getInstance(getExtension(Extension.subjectAltPublicKeyInfo));
        return new SubjectPublicKeyInfo(altPublicKeyInfo.getAlgorithm(), altPublicKeyInfo.getSubjectAltPublicKey());
    }

    public Tls13Verifier createAltVerifier(SubjectPublicKeyInfo keyInfo, int signatureScheme) throws IOException
    {
        return createAltVerifier(keyInfo, signatureScheme, KeyUsage.digitalSignature);
    }

    /**
     * X9.146 chain checks: a verifier for an alternate (altSignatureValue) certificate signature made by
     * {@code altKeyInfo}, this certificate's alternate key, with this certificate acting as the issuer.
     * As for {@link #createCertificateVerifier(int)}, a keyUsage extension must assert keyCertSign.
     */
    public Tls13Verifier createCertificateAltVerifier(SubjectPublicKeyInfo altKeyInfo, int signatureScheme)
        throws IOException
    {
        return createAltVerifier(altKeyInfo, signatureScheme, KeyUsage.keyCertSign);
    }

    private Tls13Verifier createAltVerifier(SubjectPublicKeyInfo keyInfo, int signatureScheme, int keyUsageBit)
        throws IOException
    {
        validateKeyUsage(keyUsageBit);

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
                Digest digest = crypto.createDigest(cryptoHashAlgorithm);

                Signer verifier = new DSADigestSigner(new ECDSASigner(), digest);
                verifier.init(false, getPubKeyEC(keyInfo));

                return new BcTls13Verifier(verifier);
            }

            case SignatureScheme.ed25519:
            {
                Ed25519Signer verifier = new Ed25519Signer();
                verifier.init(false, getPubKeyEd25519(keyInfo));

                return new BcTls13Verifier(verifier);
            }

            case SignatureScheme.ed448:
            {
                Ed448Signer verifier = new Ed448Signer(TlsUtils.EMPTY_BYTES);
                verifier.init(false, getPubKeyEd448(keyInfo));

                return new BcTls13Verifier(verifier);
            }

            case SignatureScheme.rsa_pkcs1_sha1:
            case SignatureScheme.rsa_pkcs1_sha256:
            case SignatureScheme.rsa_pkcs1_sha384:
            case SignatureScheme.rsa_pkcs1_sha512:
            {
                validateRSA_PKCS1();

                int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
                Digest digest = crypto.createDigest(cryptoHashAlgorithm);

                RSADigestSigner verifier = new RSADigestSigner(digest, TlsCryptoUtils.getOIDForHash(cryptoHashAlgorithm));
                verifier.init(false, getPubKeyRSA(keyInfo));

                return new BcTls13Verifier(verifier);
            }

            case SignatureScheme.rsa_pss_pss_sha256:
            case SignatureScheme.rsa_pss_pss_sha384:
            case SignatureScheme.rsa_pss_pss_sha512:
            {
                validateRSA_PSS_PSS(SignatureScheme.getSignatureAlgorithm(signatureScheme));

                int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
                Digest digest = crypto.createDigest(cryptoHashAlgorithm);

                PSSSigner verifier = new PSSSigner(new RSAEngine(), digest, digest.getDigestSize());
                verifier.init(false, getPubKeyRSA(keyInfo));

                return new BcTls13Verifier(verifier);
            }

            case SignatureScheme.rsa_pss_rsae_sha256:
            case SignatureScheme.rsa_pss_rsae_sha384:
            case SignatureScheme.rsa_pss_rsae_sha512:
            {
                validateRSA_PSS_RSAE();

                int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
                Digest digest = crypto.createDigest(cryptoHashAlgorithm);

                PSSSigner verifier = new PSSSigner(new RSAEngine(), digest, digest.getDigestSize());
                verifier.init(false, getPubKeyRSA(keyInfo));

                return new BcTls13Verifier(verifier);
            }
            case SignatureScheme.DRAFT_mldsa44:
            case SignatureScheme.DRAFT_mldsa65:
            case SignatureScheme.DRAFT_mldsa87:
            {
                MLDSASigner verifier = new MLDSASigner();
                MLDSAPublicKeyParameters pubKey = getPubKeyMLDSA(keyInfo);
                verifier.init(false, getPubKeyMLDSA(keyInfo));

                return new BcTls13PQVerifier(verifier);
            }
            case SignatureScheme.OQS_CODEPOINT_P256_MLDSA44:
            case SignatureScheme.OQS_CODEPOINT_RSA3072_MLDSA44:
            case SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2:
            case SignatureScheme.WOLFSSL_HYBRID_RSA3072_MLDSA_LEVEL2:
            case SignatureScheme.mldsa44_ecdsa_secp256r1_sha256:
            case SignatureScheme.mldsa65_ecdsa_secp384r1_sha384:
            case SignatureScheme.mldsa44_ed25519:
            case SignatureScheme.mldsa44_rsa2048_pkcs1_sha256:
            case SignatureScheme.mldsa44_rsa2048_pss_pss_sha256:
                return createAltVerifier(getAltKeyInfo(), SignatureScheme.DRAFT_mldsa44, keyUsageBit);
            case SignatureScheme.mldsa65_ed25519:
            case SignatureScheme.WOLFSSL_HYBRID_P384_MLDSA_LEVEL3:
            case SignatureScheme.OQS_CODEPOINT_P384_MLDSA65:
                return createAltVerifier(getAltKeyInfo(), SignatureScheme.DRAFT_mldsa65, keyUsageBit);
            case SignatureScheme.OQS_CODEPOINT_P521_MLDSA87:
            case SignatureScheme.WOLFSSL_HYBRID_P521_MLDSA_LEVEL5:
            case SignatureScheme.mldsa87_ecdsa_secp521r1_sha51:
            case SignatureScheme.mldsa87_ed448:
                return createAltVerifier(getAltKeyInfo(), SignatureScheme.DRAFT_mldsa87, keyUsageBit);

            // RFC 8998
            case SignatureScheme.sm2sig_sm3:
            {
                byte[] identifier = Strings.toByteArray("TLSv1.3+GM+Cipher+Suite");
                ParametersWithID parametersWithID = new ParametersWithID(getPubKeyEC(), identifier);

                SM2Signer verifier = new SM2Signer();
                verifier.init(false, parametersWithID);

                return new BcTls13Verifier(verifier);
            }
            default:
                throw new TlsFatalAlert(AlertDescription.certificate_unknown);
        }
    }


    public Tls13Verifier createVerifier(int signatureScheme) throws IOException
    {
        return createVerifier(signatureScheme, KeyUsage.digitalSignature);
    }

    /**
     * X9.146 chain checks: a verifier for a certificate signature made by this certificate's key, i.e.
     * with this certificate acting as the issuer. If a keyUsage extension is present it must assert
     * keyCertSign (RFC 5280 sec. 4.2.1.3) - not digitalSignature, which is what a CertificateVerify needs
     * and which a CA certificate normally does not assert.
     */
    public Tls13Verifier createCertificateVerifier(int signatureScheme) throws IOException
    {
        return createVerifier(signatureScheme, KeyUsage.keyCertSign);
    }

    private Tls13Verifier createVerifier(int signatureScheme, int keyUsageBit) throws IOException
    {
        validateKeyUsage(keyUsageBit);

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
            Digest digest = crypto.createDigest(cryptoHashAlgorithm);

            Signer verifier = new DSADigestSigner(new ECDSASigner(), digest);
            verifier.init(false, getPubKeyEC());

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.ed25519:
        {
            Ed25519Signer verifier = new Ed25519Signer();
            verifier.init(false, getPubKeyEd25519());

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.ed448:
        {
            Ed448Signer verifier = new Ed448Signer(TlsUtils.EMPTY_BYTES);
            verifier.init(false, getPubKeyEd448());

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.rsa_pkcs1_sha1:
        case SignatureScheme.rsa_pkcs1_sha256:
        case SignatureScheme.rsa_pkcs1_sha384:
        case SignatureScheme.rsa_pkcs1_sha512:
        {
            validateRSA_PKCS1();

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            Digest digest = crypto.createDigest(cryptoHashAlgorithm);

            RSADigestSigner verifier = new RSADigestSigner(digest, TlsCryptoUtils.getOIDForHash(cryptoHashAlgorithm));
            verifier.init(false, getPubKeyRSA());

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.rsa_pss_pss_sha256:
        case SignatureScheme.rsa_pss_pss_sha384:
        case SignatureScheme.rsa_pss_pss_sha512:
        {
            validateRSA_PSS_PSS(SignatureScheme.getSignatureAlgorithm(signatureScheme));

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            Digest digest = crypto.createDigest(cryptoHashAlgorithm);

            PSSSigner verifier = new PSSSigner(new RSAEngine(), digest, digest.getDigestSize());
            verifier.init(false, getPubKeyRSA());

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.rsa_pss_rsae_sha256:
        case SignatureScheme.rsa_pss_rsae_sha384:
        case SignatureScheme.rsa_pss_rsae_sha512:
        {
            validateRSA_PSS_RSAE();

            int cryptoHashAlgorithm = SignatureScheme.getCryptoHashAlgorithm(signatureScheme);
            Digest digest = crypto.createDigest(cryptoHashAlgorithm);

            PSSSigner verifier = new PSSSigner(new RSAEngine(), digest, digest.getDigestSize());
            verifier.init(false, getPubKeyRSA());

            return new BcTls13Verifier(verifier);
        }

        // RFC 8998
        case SignatureScheme.sm2sig_sm3:
        {
            byte[] identifier = Strings.toByteArray("TLSv1.3+GM+Cipher+Suite");
            ParametersWithID parametersWithID = new ParametersWithID(getPubKeyEC(), identifier);

            SM2Signer verifier = new SM2Signer();
            verifier.init(false, parametersWithID);

            return new BcTls13Verifier(verifier);
        }

        case SignatureScheme.mldsa44:
        case SignatureScheme.mldsa65:
        case SignatureScheme.mldsa87:
        {
            ASN1ObjectIdentifier mlDsaAlgOid = PQCUtil.getMLDSAObjectidentifier(signatureScheme);
            validateMLDSA(mlDsaAlgOid);

            MLDSAPublicKeyParameters publicKey = getPubKeyMLDSA();

            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, publicKey);

            return new BcTls13Verifier(verifier);
        }

        //Hybrid part
        case SignatureScheme.OQS_CODEPOINT_P256_MLDSA44:
        case SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2:
            return createVerifier(SignatureScheme.ecdsa_secp256r1_sha256, keyUsageBit);
        case SignatureScheme.OQS_CODEPOINT_P384_MLDSA65:
        case SignatureScheme.WOLFSSL_HYBRID_P384_MLDSA_LEVEL3:
            return createVerifier(SignatureScheme.ecdsa_secp384r1_sha384, keyUsageBit);
        case SignatureScheme.OQS_CODEPOINT_P521_MLDSA87:
        case SignatureScheme.WOLFSSL_HYBRID_P521_MLDSA_LEVEL5:
            return createVerifier(SignatureScheme.ecdsa_secp521r1_sha512, keyUsageBit);
        case SignatureScheme.OQS_CODEPOINT_RSA3072_MLDSA44:
        case SignatureScheme.WOLFSSL_HYBRID_RSA3072_MLDSA_LEVEL2:
            return createVerifier(SignatureScheme.rsa_pss_rsae_sha256, keyUsageBit);

        case SignatureScheme.mldsa44_ecdsa_secp256r1_sha256:
            return createVerifier(SignatureScheme.ecdsa_secp256r1_sha256, keyUsageBit);
        case SignatureScheme.mldsa65_ecdsa_secp384r1_sha384:
            return createVerifier(SignatureScheme.ecdsa_secp384r1_sha384, keyUsageBit);
        case SignatureScheme.mldsa87_ecdsa_secp521r1_sha51:
            return createVerifier(SignatureScheme.ecdsa_secp521r1_sha512, keyUsageBit);
        case SignatureScheme.mldsa44_ed25519:
        case SignatureScheme.mldsa65_ed25519:
            return createVerifier(SignatureScheme.ed25519, keyUsageBit);
        case SignatureScheme.mldsa87_ed448:
            return createVerifier(SignatureScheme.ed448, keyUsageBit);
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

            SLHDSAPublicKeyParameters publicKey = getPubKeySLHDSA();

            SLHDSASigner verifier = new SLHDSASigner();
            verifier.init(false, publicKey);

            return new BcTls13Verifier(new MessageSignerAdapter(verifier));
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

    public String getAltSigAlgOID()
    {
        return null;
    }

    public ASN1Encodable getSigAlgParams()
    {
        return null;
    }

    public ASN1Encodable getAltSigAlgParams() throws IOException
    {
        return null;
    }

    public short getLegacySignatureAlgorithm() throws IOException
    {
        AsymmetricKeyParameter publicKey = getPublicKey();
        if (publicKey.isPrivate())
        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }

        if (!supportsKeyUsage(KeyUsage.digitalSignature))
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
        if (publicKey instanceof RSAKeyParameters)
        {
            return SignatureAlgorithm.rsa;
        }

        /*
         * DSA public key; the certificate MUST allow the key to be used for signing with the
         * hash algorithm that will be employed in the certificate verify message.
         */
        if (publicKey instanceof DSAPublicKeyParameters)
        {
            return SignatureAlgorithm.dsa;
        }

        /*
         * ECDSA-capable public key; the certificate MUST allow the key to be used for signing
         * with the hash algorithm that will be employed in the certificate verify message; the
         * public key MUST use a curve and point format supported by the server.
         */
        if (publicKey instanceof ECPublicKeyParameters)
        {
            // TODO Check the curve and point format
            return SignatureAlgorithm.ecdsa;
        }

        return -1;
    }

    public DHPublicKeyParameters getPubKeyDH(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (DHPublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DH", e);
        }
    }
    public DHPublicKeyParameters getPubKeyDH() throws IOException
    {
        return getPubKeyDH(this.keyInfo);
    }

    public DSAPublicKeyParameters getPubKeyDSS(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (DSAPublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not DSS", e);
        }
    }
    public DSAPublicKeyParameters getPubKeyDSS() throws IOException
    {
        return getPubKeyDSS(this.keyInfo);
    }

    private ECPublicKeyParameters getPubKeyEC(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (ECPublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not EC", e);
        }
    }
    public ECPublicKeyParameters getPubKeyEC() throws IOException
    {
        return getPubKeyEC(this.keyInfo);
    }

    private Ed25519PublicKeyParameters getPubKeyEd25519(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (Ed25519PublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed25519", e);
        }
    }

    public Ed25519PublicKeyParameters getPubKeyEd25519() throws IOException
    {
        return getPubKeyEd25519(this.keyInfo);
    }

    private Ed448PublicKeyParameters getPubKeyEd448(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (Ed448PublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not Ed448", e);
        }
    }

    public Ed448PublicKeyParameters getPubKeyEd448() throws IOException
    {
        return getPubKeyEd448(this.keyInfo);
    }

    public MLDSAPublicKeyParameters getPubKeyMLDSA(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (MLDSAPublicKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not ML-DSA", e);
        }
    }
    public MLDSAPublicKeyParameters getPubKeyMLDSA() throws IOException
    {
        return getPubKeyMLDSA(this.keyInfo);
    }

    public SLHDSAPublicKeyParameters getPubKeySLHDSA() throws IOException
    {
        try
        {
            return (SLHDSAPublicKeyParameters)getPublicKey();
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not SLH-DSA", e);
        }
    }

    private RSAKeyParameters getPubKeyRSA(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return (RSAKeyParameters)getPublicKey(keyInfo);
        }
        catch (ClassCastException e)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Public key not RSA", e);
        }
    }


    public RSAKeyParameters getPubKeyRSA() throws IOException
    {
        return getPubKeyRSA(this.keyInfo);
    }

    public boolean supportsSignatureAlgorithm(short signatureAlgorithm) throws IOException
    {
        return supportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.digitalSignature);
    }

    public boolean supportsSignatureAlgorithmCA(short signatureAlgorithm) throws IOException
    {
        return supportsSignatureAlgorithm(signatureAlgorithm, KeyUsage.keyCertSign);
    }

    public TlsCertificate checkUsageInRole(int tlsCertificateRole) throws IOException
    {
        switch (tlsCertificateRole)
        {
        case TlsCertificateRole.DH:
        {
            validateKeyUsage(KeyUsage.keyAgreement);
            this.pubKeyDH = getPubKeyDH();
            return this;
        }

        case TlsCertificateRole.ECDH:
        {
            validateKeyUsage(KeyUsage.keyAgreement);
            this.pubKeyEC = getPubKeyEC();
            return this;
        }
        }

        throw new TlsFatalAlert(AlertDescription.internal_error);
    }

    protected AsymmetricKeyParameter getPublicKey(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return PublicKeyFactory.createKey(keyInfo);
        }
        catch (RuntimeException e)
        {
            throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
        }
    }
    protected AsymmetricKeyParameter getPublicKey() throws IOException
    {
        return getPublicKey(this.keyInfo);
    }
    protected AsymmetricKeyParameter getPQCPublicKey(SubjectPublicKeyInfo keyInfo) throws IOException
    {
        try
        {
            return org.bouncycastle.pqc.crypto.util.PublicKeyFactory.createKey(keyInfo);
        }
        catch (RuntimeException e)
        {
            throw new TlsFatalAlert(AlertDescription.unsupported_certificate, e);
        }
    }
    protected AsymmetricKeyParameter getPQCPublicKey() throws IOException
    {
        return getPublicKey(this.keyInfo);
    }

    protected boolean supportsKeyUsage(int keyUsageBit)
    {
        return true;
    }

    protected boolean supportsMLDSA(ASN1ObjectIdentifier mlDsaAlgOid)
    {
        AlgorithmIdentifier pubKeyAlgID = keyInfo.getAlgorithm();
        return PQCUtil.supportsMLDSA(pubKeyAlgID, mlDsaAlgOid);
    }

    protected boolean supportsRSA_PKCS1()
    {
        AlgorithmIdentifier pubKeyAlgID = keyInfo.getAlgorithm();
        return RSAUtil.supportsPKCS1(pubKeyAlgID);
    }

    protected boolean supportsRSA_PSS_PSS(short signatureAlgorithm)
    {
        AlgorithmIdentifier pubKeyAlgID = keyInfo.getAlgorithm();
        return RSAUtil.supportsPSS_PSS(signatureAlgorithm, pubKeyAlgID);
    }

    protected boolean supportsRSA_PSS_RSAE()
    {
        AlgorithmIdentifier pubKeyAlgID = keyInfo.getAlgorithm();
        return RSAUtil.supportsPSS_RSAE(pubKeyAlgID);
    }

    protected boolean supportsSLHDSA(ASN1ObjectIdentifier slhDsaAlgOid)
    {
        AlgorithmIdentifier pubKeyAlgID = keyInfo.getAlgorithm();
        return PQCUtil.supportsSLHDSA(pubKeyAlgID, slhDsaAlgOid);
    }

    protected boolean supportsSignatureAlgorithm(short signatureAlgorithm, int keyUsage) throws IOException
    {
        if (!supportsKeyUsage(keyUsage))
        {
            return false;
        }

        AsymmetricKeyParameter publicKey = getPublicKey();

        switch (signatureAlgorithm)
        {
        case SignatureAlgorithm.rsa:
            return supportsRSA_PKCS1()
                && publicKey instanceof RSAKeyParameters;

        case SignatureAlgorithm.dsa:
            return publicKey instanceof DSAPublicKeyParameters;

        case SignatureAlgorithm.ecdsa:
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
            return publicKey instanceof ECPublicKeyParameters;

        case SignatureAlgorithm.ed25519:
            return publicKey instanceof Ed25519PublicKeyParameters;

        case SignatureAlgorithm.ed448:
            return publicKey instanceof Ed448PublicKeyParameters;

        case SignatureAlgorithm.rsa_pss_rsae_sha256:
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
            return supportsRSA_PSS_RSAE()
                && publicKey instanceof RSAKeyParameters;

        case SignatureAlgorithm.rsa_pss_pss_sha256:
        case SignatureAlgorithm.rsa_pss_pss_sha384:
        case SignatureAlgorithm.rsa_pss_pss_sha512:
            return supportsRSA_PSS_PSS(signatureAlgorithm)
                && publicKey instanceof RSAKeyParameters;

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256:
        case SignatureAlgorithm.gostr34102012_512:

        default:
            return false;
        }
    }

    public void validateKeyUsage(int keyUsageBit)
        throws IOException
    {
        if (!supportsKeyUsage(keyUsageBit))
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
