package org.bouncycastle.tls.examples;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.Provider;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.x509.AltSignatureValue;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.util.Arrays;

/**
 * Peer certificate-path validation for the X9.146 QTLS demo.
 * <p>
 * Two passes, both mandatory:
 * <ol>
 * <li><b>Native</b> - a PKIX path validation ({@link CertPathValidator}, revocation checking off) of the
 * received chain to one of the configured trust anchors. This always runs, whatever CKS value was
 * negotiated, and covers the native signatures, validity periods, basic constraints and key usage.</li>
 * <li><b>X9.146</b> - {@link TlsUtils#checkPeerSigAlgs}, which checks every link's signature algorithm
 * against what this side advertised and, governed by the negotiated CKS value, verifies the chimera
 * alternate signatures (draft-truskovsky-lamps-pq-hybrid-x509 sec. 4.2) for {@code cks_chimera_alternative(2)}
 * and {@code cks_chimera_hybrid(3)}. The demo additionally insists that each link of such a chain
 * actually carries an alternate signature by an issuer with an alternate key: the library skips a link
 * that lacks one, which is right for a mixed chain but would leave a CKS 2/3 peer with no alternate
 * assurance at all.</li>
 * </ol>
 * The host name is not checked: the demo authenticates the certificate, not the address it was reached at.
 */
class X9146DemoPeerValidator
{
    private static final Provider BC = new BouncyCastleProvider();

    private final List<X509Certificate> trustAnchors;

    X9146DemoPeerValidator(List<byte[]> trustCertificates)
            throws IOException
    {
        this.trustAnchors = new ArrayList<X509Certificate>();
        for (int i = 0; i != trustCertificates.size(); ++i)
        {
            trustAnchors.add(toX509((byte[]) trustCertificates.get(i)));
        }
    }

    /**
     * Validate a received chain (end-entity first) for the given negotiated CKS value.
     *
     * @throws TlsFatalAlert with {@code bad_certificate} / {@code unknown_ca} on failure.
     */
    void validate(TlsContext context, TlsCertificate[] received, short cksCode, X9146DemoSession session)
            throws IOException
    {
        if (received.length == 0)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate, "empty certificate chain");
        }

        /*
         * The chain sent may or may not include the root. Stop at the first certificate that is itself a
         * trust anchor; everything before it is the path to validate.
         */
        List<X509Certificate> path = new ArrayList<X509Certificate>();
        for (int i = 0; i != received.length; ++i)
        {
            byte[] encoding = received[i].getEncoded();
            if (findAnchor(encoding) != null)
            {
                break;
            }
            path.add(toX509(encoding));
        }

        // A self-signed root the peer sent but we do not trust adds nothing: drop it so the path is
        // anchored by our trust store (or fails as unknown_ca) rather than by the peer's own root.
        while (path.size() > 1)
        {
            X509Certificate last = (X509Certificate) path.get(path.size() - 1);
            if (!last.getSubjectX500Principal().equals(last.getIssuerX500Principal()))
            {
                break;
            }
            path.remove(path.size() - 1);
        }

        X509Certificate anchor;
        if (path.isEmpty())
        {
            // The end-entity certificate is itself configured as trusted (a pinned certificate).
            anchor = findAnchor(received[0].getEncoded());
        }
        else
        {
            anchor = validatePkix(path);
        }
        session.log("peer chain: " + received.length + " certificate(s) received, path of " + path.size()
                + " validated to trust anchor " + anchor.getSubjectX500Principal().getName());

        boolean usesAlt = cksCode == CertificateKeySelectionType.cks_chimera_alternative
                || cksCode == CertificateKeySelectionType.cks_chimera_hybrid;
        if (usesAlt)
        {
            for (int i = 0; i != path.size(); ++i)
            {
                X509Certificate issuer = (i + 1 < path.size()) ? (X509Certificate) path.get(i + 1) : anchor;
                requireAlternateLink((X509Certificate) path.get(i), issuer, i);
            }
        }

        TlsCertificate[] tlsPath = new TlsCertificate[path.size() + 1];
        for (int i = 0; i != path.size(); ++i)
        {
            tlsPath[i] = received[i];
        }
        try
        {
            tlsPath[path.size()] = context.getCrypto().createCertificate(anchor.getEncoded());
        }
        catch (java.security.cert.CertificateEncodingException e)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }

        TlsUtils.checkPeerSigAlgs(context, tlsPath);

        session.log("peer chain: X9.146 checks passed for CKS " + cksCode
                + (usesAlt ? " (native + alternate chain signatures)" : " (native chain signatures)"));
    }

    private X509Certificate validatePkix(List<X509Certificate> path)
            throws IOException
    {
        Set<TrustAnchor> anchors = new HashSet<TrustAnchor>();
        for (int i = 0; i != trustAnchors.size(); ++i)
        {
            anchors.add(new TrustAnchor((X509Certificate) trustAnchors.get(i), null));
        }

        try
        {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", BC);
            CertPath certPath = cf.generateCertPath(path);

            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);
            params.addCertPathChecker(new AlternateExtensionsChecker());

            CertPathValidator validator = CertPathValidator.getInstance("PKIX", BC);
            PKIXCertPathValidatorResult result = (PKIXCertPathValidatorResult) validator.validate(certPath, params);
            return result.getTrustAnchor().getTrustedCert();
        }
        catch (CertPathValidatorException e)
        {
            String msg = String.valueOf(e.getMessage());
            short alert = (msg.indexOf("rust anchor") >= 0) ? AlertDescription.unknown_ca
                    : AlertDescription.bad_certificate;
            throw new TlsFatalAlert(alert, "certificate path validation failed: " + msg, e);
        }
        catch (Exception e)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate,
                    "certificate path validation failed: " + e.getMessage(), e);
        }
    }

    private static void requireAlternateLink(X509Certificate subject, X509Certificate issuer, int depth)
            throws IOException
    {
        Certificate subjectCert = Certificate.getInstance(encoded(subject));
        Certificate issuerCert = Certificate.getInstance(encoded(issuer));

        if (AltSignatureValue.fromExtensions(subjectCert.getTBSCertificate().getExtensions()) == null)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate,
                    "negotiated CKS uses the alternate key but the certificate at depth " + depth
                            + " has no altSignatureValue");
        }
        if (SubjectAltPublicKeyInfo.fromExtensions(issuerCert.getTBSCertificate().getExtensions()) == null)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate,
                    "negotiated CKS uses the alternate key but the issuer of the certificate at depth " + depth
                            + " has no subjectAltPublicKeyInfo");
        }
    }

    private X509Certificate findAnchor(byte[] encoding)
            throws IOException
    {
        for (int i = 0; i != trustAnchors.size(); ++i)
        {
            X509Certificate anchor = (X509Certificate) trustAnchors.get(i);
            if (Arrays.areEqual(encoding, encoded(anchor)))
            {
                return anchor;
            }
        }
        return null;
    }

    private static byte[] encoded(X509Certificate cert)
            throws IOException
    {
        try
        {
            return cert.getEncoded();
        }
        catch (java.security.cert.CertificateEncodingException e)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    private static X509Certificate toX509(byte[] encoding)
            throws IOException
    {
        try
        {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", BC);
            return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(encoding));
        }
        catch (Exception e)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate, "unparseable certificate: " + e.getMessage(), e);
        }
    }

    /**
     * Marks the X.509 (2019) alternate-key extensions as handled, so a CA that marks them critical does not
     * fail the native PKIX pass: they are checked by {@link TlsUtils#checkPeerSigAlgs} instead.
     */
    private static class AlternateExtensionsChecker
            extends PKIXCertPathChecker
    {
        private static final Set<String> HANDLED;

        static
        {
            Set<String> s = new HashSet<String>();
            s.add(Extension.subjectAltPublicKeyInfo.getId());
            s.add(Extension.altSignatureAlgorithm.getId());
            s.add(Extension.altSignatureValue.getId());
            HANDLED = Collections.unmodifiableSet(s);
        }

        public void init(boolean forward)
        {
        }

        public boolean isForwardCheckingSupported()
        {
            return true;
        }

        public Set<String> getSupportedExtensions()
        {
            return HANDLED;
        }

        public void check(java.security.cert.Certificate cert, Collection<String> unresolvedCritExts)
        {
            unresolvedCritExts.removeAll(HANDLED);
        }
    }
}
