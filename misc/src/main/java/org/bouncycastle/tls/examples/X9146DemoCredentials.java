package org.bouncycastle.tls.examples;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.io.Streams;

/**
 * Certificate, key and trust material for the X9.146 QTLS demo, loaded from files.
 * <p>
 * The file conventions follow the x9pki-sdk certificate bundle written by {@code bin/gen-cert.sh issue}
 * into its {@code newcerts/} directory, for a use case {@code U} (e.g. {@code generic-server}):
 * <ul>
 * <li>{@code U.key} - the native private key (PKCS#8 PEM);</li>
 * <li>{@code U-alt.key} - the alternate (ML-DSA) private key, chimera chains only (some SDK profiles
 * name it {@code <prefix>-alt-<suffix>.key}, e.g. {@code generic-alt-server.key}; both are tried);</li>
 * <li>{@code U.cer} - the end-entity certificate;</li>
 * <li>{@code U.chain} - the end-entity certificate followed by its issuing CA;</li>
 * <li>{@code root.cer} - the root CA, used as the trust anchor.</li>
 * </ul>
 * Every file may be PEM or DER. Explicit paths override the bundle-derived ones, so the 2-level fixtures
 * under {@code tls/src/test/resources/org/bouncycastle/tls/test/x9146/} can be used as well.
 */
public class X9146DemoCredentials
{
    private final List<byte[]> chain;              // DER, end-entity first
    private final PrivateKeyInfo key;
    private final PrivateKeyInfo altKey;            // null for a single-key credential
    private final SignatureAndHashAlgorithm nativeAlg;
    private final SignatureAndHashAlgorithm altAlg;  // null when the EE certificate has no alternate key

    X9146DemoCredentials(List<byte[]> chain, PrivateKeyInfo key, PrivateKeyInfo altKey)
            throws IOException
    {
        if (chain.isEmpty())
        {
            throw new IOException("no certificates in the credential chain");
        }

        this.chain = chain;
        this.key = key;
        this.altKey = altKey;

        Certificate ee = Certificate.getInstance(chain.get(0));
        this.nativeAlg = signatureAlgorithmFor(ee.getSubjectPublicKeyInfo().getAlgorithm());
        if (nativeAlg == null)
        {
            throw new IOException("unsupported end-entity key algorithm: "
                    + ee.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());
        }

        SubjectAltPublicKeyInfo altInfo = SubjectAltPublicKeyInfo.fromExtensions(
                ee.getTBSCertificate().getExtensions());
        this.altAlg = (altInfo == null) ? null : signatureAlgorithmFor(altInfo.getAlgorithm());
        if (altKey != null && altAlg == null)
        {
            throw new IOException("an alternate key was supplied but the end-entity certificate carries no"
                    + " supported subjectAltPublicKeyInfo (2.5.29.72)");
        }
    }

    /**
     * @return the TLS 1.3 SignatureScheme the native (SubjectPublicKeyInfo) key signs with.
     */
    public SignatureAndHashAlgorithm getNativeAlgorithm()
    {
        return nativeAlg;
    }

    /**
     * @return the SignatureScheme of the alternate key, or null when there is no usable alternate key.
     */
    public SignatureAndHashAlgorithm getAltAlgorithm()
    {
        return (altKey == null) ? null : altAlg;
    }

    public boolean hasAltKey()
    {
        return altKey != null;
    }

    public int getChainLength()
    {
        return chain.size();
    }

    /**
     * Build the credential for one connection.
     *
     * @param dual true to include the alternate key (an X9.146 chimera credential, so CKS 1/2/3 can be
     *             selected); false for a classic single-key credential.
     */
    TlsCredentialedSigner createSigner(TlsContext context, boolean dual)
            throws IOException
    {
        TlsCrypto crypto = context.getCrypto();
        TlsCryptoParameters cryptoParams = new TlsCryptoParameters(context);

        CertificateEntry[] entries = new CertificateEntry[chain.size()];
        for (int i = 0; i < entries.length; ++i)
        {
            entries[i] = new CertificateEntry(crypto.createCertificate((byte[]) chain.get(i)), null);
        }
        org.bouncycastle.tls.Certificate certificate =
                new org.bouncycastle.tls.Certificate(TlsUtils.EMPTY_BYTES, entries);

        boolean useAlt = dual && altKey != null;

        if (crypto instanceof BcTlsCrypto)
        {
            BcTlsCrypto bcCrypto = (BcTlsCrypto) crypto;
            AsymmetricKeyParameter nativeKey = PrivateKeyFactory.createKey(key);
            if (useAlt)
            {
                return new BcDefaultTlsCredentialedSigner(cryptoParams, bcCrypto, nativeKey,
                        PrivateKeyFactory.createKey(altKey), certificate, nativeAlg, altAlg);
            }
            return new BcDefaultTlsCredentialedSigner(cryptoParams, bcCrypto, nativeKey, certificate, nativeAlg);
        }

        if (useAlt)
        {
            // The JCA crypto layer has no X9.146 dual-key credential yet (see X9146QtlsDemo).
            throw new IOException("X9.146 dual-key credentials need --crypto bc");
        }

        PrivateKey privateKey = new JcaPEMKeyConverter().setProvider(new BouncyCastleProvider()).getPrivateKey(key);
        return new JcaDefaultTlsCredentialedSigner(cryptoParams, (JcaTlsCrypto) crypto, privateKey, certificate,
                nativeAlg);
    }

    /**
     * Map a public key algorithm to the TLS 1.3 SignatureScheme a key of that type signs a
     * CertificateVerify with.
     *
     * @return the scheme, or null if the algorithm is not supported by the demo.
     */
    static SignatureAndHashAlgorithm signatureAlgorithmFor(AlgorithmIdentifier keyAlg)
    {
        ASN1ObjectIdentifier oid = keyAlg.getAlgorithm();
        int scheme = -1;

        if (X9ObjectIdentifiers.id_ecPublicKey.equals(oid))
        {
            ASN1Primitive params = (keyAlg.getParameters() == null) ? null : keyAlg.getParameters().toASN1Primitive();
            if (SECObjectIdentifiers.secp256r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_secp256r1_sha256;
            }
            else if (SECObjectIdentifiers.secp384r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_secp384r1_sha384;
            }
            else if (SECObjectIdentifiers.secp521r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_secp521r1_sha512;
            }
            else if (TeleTrusTObjectIdentifiers.brainpoolP256r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256;
            }
            else if (TeleTrusTObjectIdentifiers.brainpoolP384r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384;
            }
            else if (TeleTrusTObjectIdentifiers.brainpoolP512r1.equals(params))
            {
                scheme = SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512;
            }
        }
        else if (PKCSObjectIdentifiers.rsaEncryption.equals(oid))
        {
            scheme = SignatureScheme.rsa_pss_rsae_sha256;
        }
        else if (PKCSObjectIdentifiers.id_RSASSA_PSS.equals(oid))
        {
            scheme = SignatureScheme.rsa_pss_pss_sha256;
        }
        else if (EdECObjectIdentifiers.id_Ed25519.equals(oid))
        {
            scheme = SignatureScheme.ed25519;
        }
        else if (EdECObjectIdentifiers.id_Ed448.equals(oid))
        {
            scheme = SignatureScheme.ed448;
        }
        else if (NISTObjectIdentifiers.id_ml_dsa_44.equals(oid))
        {
            scheme = SignatureScheme.DRAFT_mldsa44;
        }
        else if (NISTObjectIdentifiers.id_ml_dsa_65.equals(oid))
        {
            scheme = SignatureScheme.DRAFT_mldsa65;
        }
        else if (NISTObjectIdentifiers.id_ml_dsa_87.equals(oid))
        {
            scheme = SignatureScheme.DRAFT_mldsa87;
        }

        return (scheme < 0) ? null : SignatureScheme.getSignatureAndHashAlgorithm(scheme);
    }

    /**
     * Load a credential from explicit files.
     *
     * @param certFile   the end-entity certificate (may be null if {@code chainFile} is given).
     * @param chainFile  the chain to send, end-entity first (may be null: then only {@code certFile} is sent).
     * @param keyFile    the native private key.
     * @param altKeyFile the alternate private key, or null.
     */
    static X9146DemoCredentials load(File certFile, File chainFile, File keyFile, File altKeyFile)
            throws IOException
    {
        List<byte[]> chain;
        if (chainFile != null)
        {
            chain = readCertificates(chainFile);
            if (certFile != null)
            {
                byte[] ee = (byte[]) readCertificates(certFile).get(0);
                if (chain.isEmpty() || !java.util.Arrays.equals(ee, (byte[]) chain.get(0)))
                {
                    chain.add(0, ee);
                }
            }
        }
        else if (certFile != null)
        {
            chain = readCertificates(certFile);
        }
        else
        {
            throw new IOException("no certificate given (--cert / --chain / --bundle)");
        }

        if (keyFile == null)
        {
            throw new IOException("no private key given (--key / --bundle)");
        }

        return new X9146DemoCredentials(chain, readPrivateKey(keyFile),
                (altKeyFile == null) ? null : readPrivateKey(altKeyFile));
    }

    /**
     * Resolve a bundle file name, returning null if no candidate exists.
     */
    static File findInBundle(File bundleDir, String[] candidates)
    {
        for (int i = 0; i < candidates.length; ++i)
        {
            File f = new File(bundleDir, candidates[i]);
            if (f.isFile())
            {
                return f;
            }
        }
        return null;
    }

    /**
     * @return the candidate alternate key names for a use case: {@code U-alt.key} and, for a hyphenated
     * use case {@code P-S}, {@code P-alt-S.key}.
     */
    static String[] altKeyCandidates(String useCase)
    {
        int dash = useCase.lastIndexOf('-');
        if (dash < 0)
        {
            return new String[]{useCase + "-alt.key"};
        }
        return new String[]{useCase + "-alt.key",
                useCase.substring(0, dash) + "-alt" + useCase.substring(dash) + ".key"};
    }

    /**
     * Read every certificate in a PEM bundle, or a single DER certificate.
     *
     * @return DER encodings, in file order.
     */
    static List<byte[]> readCertificates(File file)
            throws IOException
    {
        byte[] data = readFile(file);
        List<byte[]> certs = new ArrayList<byte[]>();

        if (!isPem(data))
        {
            certs.add(Certificate.getInstance(data).getEncoded());
            return certs;
        }

        PEMParser parser = new PEMParser(pemReader(data));
        try
        {
            Object o;
            while ((o = parser.readObject()) != null)
            {
                if (o instanceof X509CertificateHolder)
                {
                    certs.add(((X509CertificateHolder) o).getEncoded());
                }
            }
        }
        finally
        {
            parser.close();
        }

        if (certs.isEmpty())
        {
            throw new IOException("no certificates found in " + file);
        }
        return certs;
    }

    /**
     * Read an unencrypted private key: PKCS#8 PEM ({@code PRIVATE KEY}), a traditional OpenSSL PEM key
     * ({@code EC PRIVATE KEY} / {@code RSA PRIVATE KEY}), or DER PKCS#8.
     */
    static PrivateKeyInfo readPrivateKey(File file)
            throws IOException
    {
        byte[] data = readFile(file);

        if (!isPem(data))
        {
            return PrivateKeyInfo.getInstance(data);
        }

        PEMParser parser = new PEMParser(pemReader(data));
        try
        {
            Object o;
            while ((o = parser.readObject()) != null)
            {
                if (o instanceof PrivateKeyInfo)
                {
                    return (PrivateKeyInfo) o;
                }
                if (o instanceof PEMKeyPair)
                {
                    return ((PEMKeyPair) o).getPrivateKeyInfo();
                }
                if (o instanceof PEMEncryptedKeyPair || o instanceof PKCS8EncryptedPrivateKeyInfo)
                {
                    throw new IOException("encrypted private keys are not supported by the demo: " + file);
                }
            }
        }
        finally
        {
            parser.close();
        }

        throw new IOException("no private key found in " + file);
    }

    private static boolean isPem(byte[] data)
    {
        return Strings.fromByteArray(data).indexOf("-----BEGIN ") >= 0;
    }

    private static Reader pemReader(byte[] data)
    {
        return new InputStreamReader(new ByteArrayInputStream(data));
    }

    private static byte[] readFile(File file)
            throws IOException
    {
        InputStream in = new FileInputStream(file);
        try
        {
            return Streams.readAll(in);
        }
        finally
        {
            in.close();
        }
    }
}
