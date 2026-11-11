package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.io.PrintStream;
import java.util.Hashtable;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.AlertLevel;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SecurityParameters;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.util.encoders.Hex;

/**
 * Per-connection state shared by the demo client/server peers: the human-readable trace and what the
 * final {@code RESULT} line reports.
 */
class X9146DemoSession
{
    private final String role;
    private final PrintStream log;
    private final boolean verbose;

    // First fatal alert seen on this connection, and which side raised it.
    private short alert = -1;
    private String alertSide = null;

    private boolean complete = false;
    private boolean clientAuthRequested = false;
    private String version = "-";
    private String cipher = "-";
    private short cks = -1;
    private short clientCks = -1;
    private String sigAlg = "-";
    private String altSigAlg = "-";

    X9146DemoSession(String role, PrintStream log, boolean verbose)
    {
        this.role = role;
        this.log = log;
        this.verbose = verbose;
    }

    void log(String msg)
    {
        log.println("[" + role + "] " + msg);
    }

    void trace(String msg)
    {
        if (verbose)
        {
            log(msg);
        }
    }

    /**
     * Trace the raw {@code certificate_key_selection} (0xff92) extension in an extension table, if present.
     */
    /**
     * Trace an extension table the application built, as the dialect will put it on the wire.
     */
    void traceCks(String where, Hashtable extensions, X9146WireDialect dialect)
    {
        if (!verbose || extensions == null || dialect == X9146WireDialect.DRAFT)
        {
            traceCks(where, extensions);
            return;
        }
        try
        {
            int[] list = TlsExtensionsUtils.getCertificateKeySelectionList(extensions);
            if (list == null)
            {
                traceCks(where, extensions);
                return;
            }
            log(where + ": certificate_key_selection (0xff92) = " + Hex.toHexString(dialect.encodeForWire(list))
                    + " (" + dialect.getName() + " dialect)");
        }
        catch (IOException e)
        {
            log(where + ": certificate_key_selection (0xff92) not encodable: " + e.getMessage());
        }
    }

    void traceCks(String where, Hashtable extensions)
    {
        if (!verbose || extensions == null)
        {
            return;
        }
        byte[] data = TlsUtils.getExtensionData(extensions, TlsExtensionsUtils.EXT_certificate_key_selection);
        if (data == null)
        {
            log(where + ": no certificate_key_selection (0xff92) extension");
        }
        else
        {
            log(where + ": certificate_key_selection (0xff92) = " + Hex.toHexString(data));
        }
    }

    void alertRaised(short alertLevel, short alertDescription, String message, Throwable cause)
    {
        log("raised alert: " + AlertLevel.getText(alertLevel) + ", " + AlertDescription.getText(alertDescription)
                + (message == null ? "" : " - " + message));
        if (cause != null)
        {
            log("  cause: " + cause);
            if (verbose)
            {
                cause.printStackTrace(log);
            }
        }
        if (alertLevel == AlertLevel.fatal && alert < 0)
        {
            alert = alertDescription;
            alertSide = "local";
        }
    }

    void alertReceived(short alertLevel, short alertDescription)
    {
        log("received alert: " + AlertLevel.getText(alertLevel) + ", " + AlertDescription.getText(alertDescription));
        if (alertLevel == AlertLevel.fatal && alert < 0)
        {
            alert = alertDescription;
            alertSide = "peer";
        }
    }

    /**
     * Record the outcome of a completed handshake.
     *
     * @param serverAuthNative the server-authentication native scheme when known locally (server side),
     *                         else null to take it from the peer's verified CertificateVerify.
     * @param serverAuthAlt    likewise for the alternate scheme.
     */
    void handshakeComplete(SecurityParameters sp, SignatureAndHashAlgorithm serverAuthNative,
                           SignatureAndHashAlgorithm serverAuthAlt)
    {
        this.complete = true;
        this.version = versionName(sp.getNegotiatedVersion());
        this.cipher = cipherName(sp.getCipherSuite());
        this.cks = sp.getCertificateKeySelectionCode();
        this.clientCks = sp.getClientCertificateKeySelectionCode();

        if (serverAuthNative != null || serverAuthAlt != null)
        {
            // Server side: report the credential's schemes that the negotiated CKS actually signs with.
            boolean nativeUsed = cks != CertificateKeySelectionType.cks_chimera_alternative;
            boolean altUsed = cks == CertificateKeySelectionType.cks_chimera_alternative
                    || cks == CertificateKeySelectionType.cks_chimera_hybrid;
            this.sigAlg = (nativeUsed && serverAuthNative != null)
                    ? schemeName(SignatureScheme.from(serverAuthNative)) : "-";
            this.altSigAlg = (altUsed && serverAuthAlt != null) ? schemeName(SignatureScheme.from(serverAuthAlt)) : "-";
        }
        else
        {
            // Client side: what the server's (Extended)CertificateVerify carried, as verified.
            int first = sp.getPeerSignatureScheme();
            int second = sp.getPeerAltSignatureScheme();
            if (cks == CertificateKeySelectionType.cks_chimera_alternative)
            {
                this.altSigAlg = schemeName(first);
            }
            else
            {
                this.sigAlg = schemeName(first);
                this.altSigAlg = schemeName(second);
            }
        }

        log("handshake complete: " + version + ", " + cipher + ", server-auth CKS " + cks
                + (clientCks > 0 ? ", client-auth CKS " + clientCks : "")
                + ", sigalg " + sigAlg + ", alt_sigalg " + altSigAlg);
    }

    void setClientAuthRequested()
    {
        this.clientAuthRequested = true;
    }

    boolean isClientAuthRequested()
    {
        return clientAuthRequested;
    }

    boolean isComplete()
    {
        return complete;
    }

    /**
     * @return the machine-readable result line for a successful connection.
     */
    String okLine(boolean clientAuth)
    {
        return "RESULT role=" + role + " status=ok negotiated_cks=" + cks
                + (clientAuth ? " client_cks=" + clientCks : "")
                + " version=" + version + " cipher=" + cipher + " sigalg=" + sigAlg + " alt_sigalg=" + altSigAlg;
    }

    /**
     * @return the machine-readable result line for a failed connection.
     */
    String failLine(Throwable error)
    {
        StringBuffer sb = new StringBuffer("RESULT role=" + role + " status=fail");
        if (alert >= 0)
        {
            sb.append(" alert=").append(AlertDescription.getName(alert)).append('(').append(alert).append(')');
            sb.append(" side=").append(alertSide);
        }
        else
        {
            sb.append(" alert=none");
            if (error != null)
            {
                sb.append(" error=").append(error.getClass().getName());
            }
        }
        if (complete)
        {
            sb.append(" negotiated_cks=").append(cks);
        }
        return sb.toString();
    }

    static String schemeName(int scheme)
    {
        if (scheme < 0)
        {
            return "-";
        }
        String name = SignatureScheme.getName(scheme);
        return (name == null || name.startsWith("UNKNOWN")) ? "0x" + Integer.toHexString(scheme) : name;
    }

    static String versionName(ProtocolVersion version)
    {
        if (version == null)
        {
            return "-";
        }
        if (version.isTLS() && version.getMajorVersion() == 3 && version.getMinorVersion() >= 1)
        {
            return "TLSv1." + (version.getMinorVersion() - 1);
        }
        return version.getName().replace(' ', '_');
    }

    static String cipherName(int cipherSuite)
    {
        switch (cipherSuite)
        {
            case CipherSuite.TLS_AES_128_GCM_SHA256:
                return "TLS_AES_128_GCM_SHA256";
            case CipherSuite.TLS_AES_256_GCM_SHA384:
                return "TLS_AES_256_GCM_SHA384";
            case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
                return "TLS_CHACHA20_POLY1305_SHA256";
            case CipherSuite.TLS_AES_128_CCM_SHA256:
                return "TLS_AES_128_CCM_SHA256";
            case CipherSuite.TLS_AES_128_CCM_8_SHA256:
                return "TLS_AES_128_CCM_8_SHA256";
            default:
                return "0x" + Integer.toHexString(cipherSuite);
        }
    }
}
