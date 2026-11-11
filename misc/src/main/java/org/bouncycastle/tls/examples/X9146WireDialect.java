package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.util.Hashtable;

import org.bouncycastle.tls.TlsExtensionsUtils;

/**
 * The on-the-wire encoding the X9.146 QTLS demo uses for the {@code certificate_key_selection}
 * extension (ExtensionType {@code 0xff92}).
 * <p>
 * This is the seam the {@code --dialect} option of {@link X9146QtlsDemo} selects through. Only
 * {@link #DRAFT} - the encoding in the X9.146 draft that the Bouncy Castle TLS API implements - exists
 * today. A {@code wolfssl} dialect, speaking the encoding wolfSSL currently ships, is planned as a
 * separate piece of work; {@link #forName(String)} recognises the name so the CLI can say so rather
 * than reject it as a typo.
 */
public enum X9146WireDialect
{
    /**
     * The X9.146 draft encoding, as produced and parsed by {@link TlsExtensionsUtils}.
     */
    DRAFT("draft");

    /**
     * Dialect names the CLI recognises but this demo cannot speak yet.
     */
    static final String[] PLANNED = {"wolfssl"};

    private final String name;

    X9146WireDialect(String name)
    {
        this.name = name;
    }

    public String getName()
    {
        return name;
    }

    /**
     * Add this side's ordered KeySelection list to a ClientHello / EncryptedExtensions extension table.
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
     * @return the dialect called {@code name}, or {@code null} if there is none (see {@link #isPlanned}).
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

    /**
     * @return true if {@code name} is a dialect that is planned but not yet implemented.
     */
    public static boolean isPlanned(String name)
    {
        for (int i = 0; i < PLANNED.length; ++i)
        {
            if (PLANNED[i].equalsIgnoreCase(name))
            {
                return true;
            }
        }
        return false;
    }
}
