package org.bouncycastle.tls.test;

import java.io.OutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

import junit.framework.TestCase;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.crypto.Tls13Verifier;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsRawKeyCertificate;
import org.bouncycastle.util.Strings;

/**
 * Direct coverage of the X9.146 alternate-key verifier on the JCA crypto backend
 * ({@code JcaTlsRawKeyCertificate.createAltVerifier}) for each alternate key type it accepts. The
 * protocol tests ({@link JcaTlsX9146ProtocolTest}) only ever put an ML-DSA key in the alternate slot.
 */
public class JcaTlsAltVerifierTest
    extends TestCase
{
    private static final Provider BC = new BouncyCastleProvider();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] MESSAGE = Strings.toByteArray("X9.146 alternate-key verification");

    private final JcaTlsCrypto crypto = (JcaTlsCrypto)new JcaTlsCryptoProvider().setProvider(BC).create(RANDOM);

    public void testECDSA() throws Exception
    {
        checkAlt(ec("P-256"), "SHA256withECDSA", null, SignatureScheme.ecdsa_secp256r1_sha256);
        checkAlt(ec("P-384"), "SHA384withECDSA", null, SignatureScheme.ecdsa_secp384r1_sha384);
        checkAlt(ec("P-521"), "SHA512withECDSA", null, SignatureScheme.ecdsa_secp521r1_sha512);
        checkAlt(ec("brainpoolP256r1"), "SHA256withECDSA", null,
            SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256);
    }

    public void testEdDSA() throws Exception
    {
        checkAlt(generate("Ed25519"), "Ed25519", null, SignatureScheme.ed25519);
        checkAlt(generate("Ed448"), "Ed448", null, SignatureScheme.ed448);
    }

    public void testRSA() throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BC);
        kpg.initialize(2048, RANDOM);
        KeyPair rsa = kpg.generateKeyPair();

        checkAlt(rsa, "SHA256withRSA", null, SignatureScheme.rsa_pkcs1_sha256);
        checkAlt(rsa, "SHA256withRSAandMGF1",
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1),
            SignatureScheme.rsa_pss_rsae_sha256);

        // An rsaEncryption key is not an RSASSA-PSS key.
        checkRejected(rsa, SignatureScheme.rsa_pss_pss_sha256);
    }

    public void testMLDSA() throws Exception
    {
        checkAlt(generate("ML-DSA-44"), "ML-DSA", null, SignatureScheme.mldsa44);
        checkAlt(generate("ML-DSA-65"), "ML-DSA", null, SignatureScheme.mldsa65);
        checkAlt(generate("ML-DSA-87"), "ML-DSA", null, SignatureScheme.mldsa87);

        // The legacy hybrid codepoints select the ML-DSA half when used for a chimera certificate.
        checkAlt(generate("ML-DSA-44"), "ML-DSA", null, SignatureScheme.WOLFSSL_HYBRID_P256_MLDSA_LEVEL2);
    }

    public void testKeyMustMatchScheme() throws Exception
    {
        // The scheme names the ML-DSA parameter set: another set's key must not be accepted.
        checkRejected(generate("ML-DSA-65"), SignatureScheme.mldsa44);
        checkRejected(generate("ML-DSA-44"), SignatureScheme.ecdsa_secp256r1_sha256);
        checkRejected(ec("P-256"), SignatureScheme.mldsa44);
        checkRejected(ec("P-256"), SignatureScheme.ed25519);
        checkRejected(generate("Ed25519"), SignatureScheme.ed448);
        checkRejected(ec("P-256"), SignatureScheme.rsa_pkcs1_sha256);
    }

    public void testNoAlternateKey() throws Exception
    {
        // A raw public key has no subjectAltPublicKeyInfo extension to take the alternate key from.
        try
        {
            nativeCertificate().createAltVerifier(SignatureScheme.mldsa44);
            fail("no alternate key");
        }
        catch (TlsFatalAlert e)
        {
            assertEquals(AlertDescription.certificate_unknown, e.getAlertDescription());
        }
    }

    private void checkAlt(KeyPair altKeyPair, String sigName, PSSParameterSpec pssSpec, int signatureScheme)
        throws Exception
    {
        Signature signer = Signature.getInstance(sigName, BC);
        if (pssSpec != null)
        {
            signer.setParameter(pssSpec);
        }
        signer.initSign(altKeyPair.getPrivate(), RANDOM);
        signer.update(MESSAGE);
        byte[] signature = signer.sign();

        SubjectPublicKeyInfo altKeyInfo = SubjectPublicKeyInfo.getInstance(altKeyPair.getPublic().getEncoded());

        assertTrue(SignatureScheme.getText(signatureScheme),
            verify(altKeyInfo, signatureScheme, MESSAGE, signature));

        byte[] otherMessage = Strings.toByteArray("X9.146 alternate-key verification!");
        assertFalse(SignatureScheme.getText(signatureScheme),
            verify(altKeyInfo, signatureScheme, otherMessage, signature));
    }

    private void checkRejected(KeyPair altKeyPair, int signatureScheme) throws Exception
    {
        try
        {
            nativeCertificate().createAltVerifier(
                SubjectPublicKeyInfo.getInstance(altKeyPair.getPublic().getEncoded()), signatureScheme);
            fail("accepted " + altKeyPair.getPublic().getAlgorithm() + " key for "
                + SignatureScheme.getText(signatureScheme));
        }
        catch (TlsFatalAlert e)
        {
            assertEquals(AlertDescription.certificate_unknown, e.getAlertDescription());
        }
    }

    private boolean verify(SubjectPublicKeyInfo altKeyInfo, int signatureScheme, byte[] message, byte[] signature)
        throws Exception
    {
        Tls13Verifier verifier = nativeCertificate().createAltVerifier(altKeyInfo, signatureScheme);
        OutputStream output = verifier.getOutputStream();
        output.write(message, 0, message.length);
        return verifier.verifySignature(signature);
    }

    // The certificate's own (native) key is unrelated to, and of a different type than, the alternate key.
    private JcaTlsRawKeyCertificate nativeCertificate() throws Exception
    {
        return new JcaTlsRawKeyCertificate(crypto,
            SubjectPublicKeyInfo.getInstance(ec("P-256").getPublic().getEncoded()));
    }

    private static KeyPair ec(String curve) throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec(curve), RANDOM);
        return kpg.generateKeyPair();
    }

    private static KeyPair generate(String algorithm) throws Exception
    {
        return KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
    }
}
