package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.util.Hashtable;
import java.util.Vector;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.crypto.TlsCrypto;

/**
 * The X9.146 QTLS demo client: TLS 1.3 only, advertising this side's ordered CKS list (if any) in the
 * ClientHello, validating the server's chain against the configured trust anchors, and answering a
 * CertificateRequest with its own credential when it has one.
 */
class X9146DemoTlsClient
        extends DefaultTlsClient
{
    private final X9146DemoConfig cfg;
    private final X9146DemoCredentials credentials;   // null: no client certificate
    private final X9146DemoPeerValidator validator;
    private final X9146DemoSession session;

    X9146DemoTlsClient(TlsCrypto crypto, X9146DemoConfig cfg, X9146DemoCredentials credentials,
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

    protected Vector getSupportedSignatureAlgorithms()
    {
        return X9146QtlsDemo.supportedSignatureAlgorithms(context);
    }

    protected Vector getSupportedSignatureAlgorithmsCert()
    {
        return X9146QtlsDemo.supportedSignatureAlgorithms(context);
    }

    public Hashtable getClientExtensions()
            throws IOException
    {
        Hashtable extensions = TlsExtensionsUtils.ensureExtensionsInitialised(super.getClientExtensions());
        if (cfg.cksList != null)
        {
            cfg.dialect.addCertificateKeySelectionList(extensions, cfg.cksList);
        }
        session.traceCks("ClientHello (sent)", extensions, cfg.dialect);
        return extensions;
    }

    public void processServerExtensions(Hashtable serverExtensions)
            throws IOException
    {
        session.traceCks("EncryptedExtensions (received)", serverExtensions);
        super.processServerExtensions(serverExtensions);
    }

    public TlsAuthentication getAuthentication()
            throws IOException
    {
        return new TlsAuthentication()
        {
            public void notifyServerCertificate(TlsServerCertificate serverCertificate)
                    throws IOException
            {
                org.bouncycastle.tls.Certificate certificate = serverCertificate.getCertificate();
                if (certificate == null || certificate.isEmpty())
                {
                    throw new TlsFatalAlert(AlertDescription.bad_certificate, "server sent no certificate");
                }
                session.traceCks("server Certificate entry[0] (received)",
                        certificate.getCertificateEntryAt(0).getExtensions());

                short cks = context.getSecurityParametersHandshake().getCertificateKeySelectionCode();
                validator.validate(context, certificate.getCertificateList(), cks, session);
            }

            public TlsCredentials getClientCredentials(CertificateRequest certificateRequest)
                    throws IOException
            {
                int[] requested = certificateRequest.getCertificateKeySelection();
                session.setClientAuthRequested();
                session.trace("CertificateRequest received, server CKS list: "
                        + X9146DemoConfig.cksListText(requested));
                if (credentials == null)
                {
                    session.log("server requested a client certificate but none is configured; sending none");
                    return null;
                }
                // Offer the alternate key only when both sides are doing X9.146 for client authentication. In
                // the wolfSSL dialect the CertificateRequest carries no list: the server-auth value applies.
                short serverCks = context.getSecurityParametersHandshake().getCertificateKeySelectionCode();
                boolean dual = cfg.cksList != null && (requested != null
                        || (cfg.dialect == X9146WireDialect.WOLFSSL && serverCks != 0));
                return credentials.createSigner(context, dual);
            }
        };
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
        session.handshakeComplete(context.getSecurityParametersConnection(), (SignatureAndHashAlgorithm) null,
                (SignatureAndHashAlgorithm) null);
    }
}
