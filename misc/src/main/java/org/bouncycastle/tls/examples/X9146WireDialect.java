package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.util.Hashtable;

import org.bouncycastle.tls.CertificateKeySelectionDialect;
import org.bouncycastle.tls.TlsExtensionsUtils;

/**
 * The X9.146 CKS wire form the QTLS demo speaks, chosen with {@code --dialect}: a CLI-facing name
 * for a {@link CertificateKeySelectionDialect} value, which the demo's TlsClient / TlsServer return
 * from {@code getCertificateKeySelectionDialect()}.
 */
public enum X9146WireDialect
{
    /**
     * The X9.146 draft encoding Bouncy Castle implements by default.
     */
    DRAFT("draft", CertificateKeySelectionDialect.draft),

    /**
     * The encoding wolfSSL 5.9.4 ships - see {@link CertificateKeySelectionDialect#wolfssl} and
     * {@code misc/x9146-interop/WOLFSSL-DIVERGENCES.md}. Only CKS 1, 2 and 3 can be offered.
     */
    WOLFSSL("wolfssl", CertificateKeySelectionDialect.wolfssl);

    private final String name;
    private final int tlsDialect;

    X9146WireDialect(String name, int tlsDialect)
    {
        this.name = name;
        this.tlsDialect = tlsDialect;
    }

    public String getName()
    {
        return name;
    }

    /**
     * @return the {@link CertificateKeySelectionDialect} value.
     */
    public int getTlsDialect()
    {
        return tlsDialect;
    }

    /**
     * Add this side's ordered KeySelection list to a ClientHello / EncryptedExtensions extension table.
     * The table always takes the API (draft) encoding; the TLS protocol re-encodes it on the wire for
     * the dialect in force.
     *
     * @param extensions the extension table being built.
     * @param cksList    the KeySelection values, most preferred first.
     */
    public void addCertificateKeySelectionList(Hashtable extensions, int[] cksList)
        throws IOException
    {
        TlsExtensionsUtils.addCertificateKeySelectionList(extensions, cksList);
    }

    /**
     * @return the extension body this dialect puts on the wire for {@code cksList}.
     */
    public byte[] encodeForWire(int[] cksList)
        throws IOException
    {
        return TlsExtensionsUtils.createCertificateKeySelectionList(cksList, tlsDialect);
    }

    /**
     * @return true if this dialect can carry the CKS value {@code cks}.
     */
    public boolean canCarry(int cks)
    {
        return this == DRAFT || (cks >= 1 && cks <= 3);
    }

    /**
     * @return the dialect called {@code name}, or {@code null} if there is none.
     */
    public static X9146WireDialect forName(String name)
    {
        X9146WireDialect[] values = values();
        for (int i = 0; i < values.length; ++i)
        {
            if (values[i].name.equalsIgnoreCase(name))
            {
                return values[i];
            }
        }
        return null;
    }
}
