package org.bouncycastle.tls.crypto.impl.jcajce;

import java.security.PrivateKey;
import java.security.interfaces.DSAPrivateKey;
import java.security.interfaces.RSAPrivateKey;

import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.DefaultTlsCredentialedSigner;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.TlsSigner;

/**
 * Credentialed class for generating signatures based on the use of primitives from the JCA.
 */
public class JcaDefaultTlsCredentialedSigner
    extends DefaultTlsCredentialedSigner
{
    private static TlsSigner makeSigner(JcaTlsCrypto crypto, PrivateKey privateKey, Certificate certificate,
        SignatureAndHashAlgorithm signatureAndHashAlgorithm)
    {
        String algorithm = privateKey.getAlgorithm();

        // X9.146 QTLS CKS 4: a composite credential signs one composite signature with its composite key.
        // Detect it by the negotiated scheme (the composite private key's getAlgorithm() is a composite name
        // that does not match the per-algorithm dispatch below).
        if (signatureAndHashAlgorithm != null
            && SignatureScheme.isComposite(SignatureScheme.from(signatureAndHashAlgorithm)))
        {
            return new JcaTlsCompositeSigner(crypto, privateKey, SignatureScheme.from(signatureAndHashAlgorithm));
        }

        TlsSigner signer;

        // TODO We probably want better distinction b/w the rsa_pss_pss and rsa_pss_rsae cases here
        if (privateKey instanceof RSAPrivateKey
            || "RSA".equalsIgnoreCase(algorithm)
            || "RSASSA-PSS".equalsIgnoreCase(algorithm))
        {
            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);
                if (SignatureScheme.isRSAPSS(signatureScheme))
                {
                    return new JcaTlsRSAPSSSigner(crypto, privateKey, signatureScheme);
                }
            }

            signer = new JcaTlsRSASigner(crypto, privateKey);
        }
        else if (privateKey instanceof DSAPrivateKey
            || "DSA".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsDSASigner(crypto, privateKey);
        }
        else if (ECUtil.isECPrivateKey(privateKey))
        {
            if (signatureAndHashAlgorithm != null)
            {
                int signatureScheme = SignatureScheme.from(signatureAndHashAlgorithm);
                if (signatureScheme == SignatureScheme.sm2sig_sm3)
                {
                    return new JcaTlsSM2Signer(crypto, privateKey, signatureScheme);
                }
                if (SignatureScheme.isECDSA(signatureScheme))
                {
                    return new JcaTlsECDSA13Signer(crypto, privateKey, signatureScheme);
                }
            }

            signer = new JcaTlsECDSASigner(crypto, privateKey);
        }
        else if ("Ed25519".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsEd25519Signer(crypto, privateKey);
        }
        else if ("Ed448".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsEd448Signer(crypto, privateKey);
        }
        else if ("ML-DSA-44".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa44);
        }
        else if ("ML-DSA-65".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa65);
        }
        else if ("ML-DSA-87".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsMLDSASigner(crypto, privateKey, SignatureScheme.mldsa87);
        }
        else if ("SLH-DSA-SHA2-128S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_128s);
        }
        else if ("SLH-DSA-SHA2-128F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_128f);
        }
        else if ("SLH-DSA-SHA2-192S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_192s);
        }
        else if ("SLH-DSA-SHA2-192F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_192f);
        }
        else if ("SLH-DSA-SHA2-256S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_256s);
        }
        else if ("SLH-DSA-SHA2-256F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_sha2_256f);
        }
        else if ("SLH-DSA-SHAKE-128S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_128s);
        }
        else if ("SLH-DSA-SHAKE-128F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_128f);
        }
        else if ("SLH-DSA-SHAKE-192S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_192s);
        }
        else if ("SLH-DSA-SHAKE-192F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_192f);
        }
        else if ("SLH-DSA-SHAKE-256S".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_256s);
        }
        else if ("SLH-DSA-SHAKE-256F".equalsIgnoreCase(algorithm))
        {
            signer = new JcaTlsSLHDSASigner(crypto, privateKey, SignatureScheme.DRAFT_slhdsa_shake_256f);
        }
        else
        {
            throw new IllegalArgumentException("'privateKey' type not supported: " + privateKey.getClass().getName());
        }

        return signer;
    }

    public JcaDefaultTlsCredentialedSigner(TlsCryptoParameters cryptoParams, JcaTlsCrypto crypto, PrivateKey privateKey,
        Certificate certificate, SignatureAndHashAlgorithm signatureAndHashAlgorithm)
    {
        super(cryptoParams, makeSigner(crypto, privateKey, certificate, signatureAndHashAlgorithm), certificate,
            signatureAndHashAlgorithm);
    }

    /**
     * X9.146 chimera credential: the certificate's native (subjectPublicKeyInfo) private key together
     * with the private key for its alternate (subjectAltPublicKeyInfo) public key, so the credential
     * can produce the CertificateVerify signature of cks_chimera_alternative(2) and both signatures of
     * cks_chimera_hybrid(3).
     *
     * @param privateKey the private key for the certificate's subjectPublicKeyInfo.
     * @param altPrivateKey the private key for the certificate's subjectAltPublicKeyInfo.
     * @param signatureAndHashAlgorithm the signature scheme used with privateKey.
     * @param altSignatureAndHashAlgorithm the signature scheme used with altPrivateKey.
     */
    public JcaDefaultTlsCredentialedSigner(TlsCryptoParameters cryptoParams, JcaTlsCrypto crypto, PrivateKey privateKey,
        PrivateKey altPrivateKey, Certificate certificate, SignatureAndHashAlgorithm signatureAndHashAlgorithm,
        SignatureAndHashAlgorithm altSignatureAndHashAlgorithm)
    {
        super(cryptoParams, makeSigner(crypto, privateKey, certificate, signatureAndHashAlgorithm),
            makeSigner(crypto, altPrivateKey, certificate, altSignatureAndHashAlgorithm), certificate,
            signatureAndHashAlgorithm, altSignatureAndHashAlgorithm);
    }
}
