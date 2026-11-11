package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.util.Hashtable;
import java.util.Vector;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCrypto;

/**
 * The X9.146 QTLS demo server: TLS 1.3 only. When both it and the client offer the
 * {@code certificate_key_selection} extension, the library's X9.146 selection picks the CKS value from
 * the two ordered lists, the client's {@code signature_algorithms} and the credential (classic, or
 * chimera when an alternate key is configured), and signals it in the Certificate message.
 */
class X9146DemoTlsServer
        extends DefaultTlsServer
{
    private final X9146DemoConfig cfg;
    private final X9146DemoCredentials credentials;
    private final X9146DemoPeerValidator validator;   // null unless --client-auth
    private final X9146DemoSession session;

    private TlsCredentialedSigner signer = null;

    X9146DemoTlsServer(TlsCrypto crypto, X9146DemoConfig cfg, X9146DemoCredentials credentials,
                       X9146DemoPeerValidator validator, X9146DemoSession session)
    {
        super(crypto);
        this.cfg = cfg;
        this.credentials = credentials;
        this.validator = validator;
        this.session = session;
    }

    public int getCertificateKeySelectionDialect()
    {
        return cfg.dialect.getTlsDialect();
    }

    protected ProtocolVersion[] getSupportedVersions()
    {
        return ProtocolVersion.TLSv13.only();
    }

    public void processClientExtensions(Hashtable clientExtensions)
            throws IOException
    {
        session.traceCks("ClientHello (received)", clientExtensions);
        super.processClientExtensions(clientExtensions);
    }

    public Hashtable getServerExtensions()
            throws IOException
    {
        /*
         * The server's supported list is handed to the library here, but as local-policy input to the
         * CKS selection only: TlsServerProtocol removes it from EncryptedExtensions again, because
         * X9.146 sec. 6.1 has the server signal the single used value in its Certificate message. (With
         * --dialect wolfssl the library instead answers in EncryptedExtensions with the selected value.)
         */
        Hashtable extensions = super.getServerExtensions();
        if (cfg.cksList != null)
        {
            extensions = TlsExtensionsUtils.ensureExtensionsInitialised(extensions);
            cfg.dialect.addCertificateKeySelectionList(extensions, cfg.cksList);
        }
        session.traceCks(cfg.dialect == X9146WireDialect.DRAFT
                ? "server CKS policy list (selection input, not sent in EncryptedExtensions)"
                : "server CKS policy list (selection input; the selected value is sent in EncryptedExtensions)",
                extensions);
        return extensions;
    }

    public TlsCredentials getCredentials()
            throws IOException
    {
        if (!TlsUtils.isTLSv13(context))
        {
            throw new TlsFatalAlert(AlertDescription.protocol_version);
        }
        // A chimera (dual-key) credential only when this side does X9.146 at all.
        this.signer = credentials.createSigner(context, cfg.cksList != null);
        return signer;
    }

    public CertificateRequest getCertificateRequest()
            throws IOException
    {
        if (!cfg.clientAuth)
        {
            return null;
        }
        Vector sigAlgs = X9146QtlsDemo.supportedSignatureAlgorithms(context);
        session.trace("sending CertificateRequest, CKS list: " + X9146DemoConfig.cksListText(cfg.cksList));
        return new CertificateRequest(TlsUtils.EMPTY_BYTES, sigAlgs, sigAlgs, null, cfg.cksList);
    }

    public void notifyClientCertificate(Certificate clientCertificate)
            throws IOException
    {
        if (clientCertificate == null || clientCertificate.isEmpty())
        {
            throw new TlsFatalAlert(AlertDescription.certificate_required, "client sent no certificate");
        }
        session.traceCks("client Certificate entry[0] (received)",
                clientCertificate.getCertificateEntryAt(0).getExtensions());

        short cks = context.getSecurityParametersHandshake().getClientCertificateKeySelectionCode();
        validator.validate(context, clientCertificate.getCertificateList(), cks, session);
    }

    public void notifyAlertRaised(short alertLevel, short alertDescription, String message, Throwable cause)
    {
        session.alertRaised(alertLevel, alertDescription, message, cause);
    }

    public void notifyAlertReceived(short alertLevel, short alertDescription)
    {
        session.alertReceived(alertLevel, alertDescription);
    }

    public void notifyHandshakeComplete()
            throws IOException
    {
        super.notifyHandshakeComplete();
        session.handshakeComplete(context.getSecurityParametersConnection(), signer.getSignatureAndHashAlgorithm(),
                signer.getAltSignatureAndHashAlgorithm());
    }
}
