package org.bouncycastle.tls.examples;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.util.Strings;

/**
 * Parsed command line of {@link X9146QtlsDemo}.
 */
class X9146DemoConfig
{
    /**
     * A usage error (exit code 2) or an unsupported request (exit code 3).
     */
    static class ConfigException
            extends Exception
    {
        final int exitCode;

        ConfigException(String message, int exitCode)
        {
            super(message);
            this.exitCode = exitCode;
        }
    }

    static final int EXIT_OK = 0;
    static final int EXIT_FAIL = 1;
    static final int EXIT_USAGE = 2;
    static final int EXIT_UNSUPPORTED = 3;

    boolean server;
    boolean help;
    String host = null;
    int port = 4433;
    int[] cksList = null;                    // null = no certificate_key_selection extension
    X9146WireDialect dialect = X9146WireDialect.DRAFT;
    boolean clientAuth = false;
    boolean jca = false;
    boolean verbose = false;
    boolean once = false;
    String message = "hello from the bc-qtls client";
    int timeoutMillis = 30000;

    File bundle = null;
    String useCase = null;
    File cert = null;
    File chain = null;
    File key = null;
    File altKey = null;
    final List<File> trust = new ArrayList<File>();

    static X9146DemoConfig parse(String[] args)
            throws ConfigException
    {
        X9146DemoConfig cfg = new X9146DemoConfig();

        if (args.length == 0)
        {
            cfg.help = true;
            return cfg;
        }

        String mode = args[0];
        if ("server".equals(mode))
        {
            cfg.server = true;
        }
        else if ("client".equals(mode))
        {
            cfg.server = false;
        }
        else if ("--help".equals(mode) || "-h".equals(mode) || "help".equals(mode))
        {
            cfg.help = true;
            return cfg;
        }
        else
        {
            throw new ConfigException("first argument must be 'client' or 'server', not '" + mode + "'", EXIT_USAGE);
        }

        for (int i = 1; i < args.length; ++i)
        {
            String opt = args[i];
            String value = null;
            int eq = opt.indexOf('=');
            if (opt.startsWith("--") && eq > 0)
            {
                value = opt.substring(eq + 1);
                opt = opt.substring(0, eq);
            }

            if ("--help".equals(opt) || "-h".equals(opt))
            {
                cfg.help = true;
            }
            else if ("--client-auth".equals(opt))
            {
                cfg.clientAuth = true;
            }
            else if ("--verbose".equals(opt) || "-v".equals(opt))
            {
                cfg.verbose = true;
            }
            else if ("--once".equals(opt))
            {
                cfg.once = true;
            }
            else
            {
                if (value == null)
                {
                    if (i + 1 >= args.length)
                    {
                        throw new ConfigException("option " + opt + " needs a value", EXIT_USAGE);
                    }
                    value = args[++i];
                }

                if ("--host".equals(opt))
                {
                    cfg.host = value;
                }
                else if ("--port".equals(opt))
                {
                    cfg.port = parseInt(opt, value);
                }
                else if ("--cks".equals(opt))
                {
                    cfg.cksList = parseCksList(value);
                }
                else if ("--dialect".equals(opt))
                {
                    cfg.dialect = X9146WireDialect.forName(value);
                    if (cfg.dialect == null)
                    {
                        throw new ConfigException("unknown --dialect '" + value + "' (expected 'draft' or 'wolfssl')",
                                EXIT_USAGE);
                    }
                }
                else if ("--crypto".equals(opt))
                {
                    if ("jca".equalsIgnoreCase(value))
                    {
                        cfg.jca = true;
                    }
                    else if ("bc".equalsIgnoreCase(value))
                    {
                        cfg.jca = false;
                    }
                    else
                    {
                        throw new ConfigException("--crypto must be 'bc' or 'jca'", EXIT_USAGE);
                    }
                }
                else if ("--bundle".equals(opt))
                {
                    cfg.bundle = new File(value);
                }
                else if ("--use-case".equals(opt))
                {
                    cfg.useCase = value;
                }
                else if ("--cert".equals(opt))
                {
                    cfg.cert = new File(value);
                }
                else if ("--chain".equals(opt))
                {
                    cfg.chain = new File(value);
                }
                else if ("--key".equals(opt))
                {
                    cfg.key = new File(value);
                }
                else if ("--alt-key".equals(opt))
                {
                    cfg.altKey = new File(value);
                }
                else if ("--trust".equals(opt))
                {
                    cfg.trust.add(new File(value));
                }
                else if ("--message".equals(opt))
                {
                    cfg.message = value;
                }
                else if ("--timeout".equals(opt))
                {
                    cfg.timeoutMillis = parseInt(opt, value) * 1000;
                }
                else
                {
                    throw new ConfigException("unknown option " + opt, EXIT_USAGE);
                }
            }
        }

        if (cfg.help)
        {
            return cfg;
        }

        cfg.resolveBundle();

        if (cfg.cksList != null)
        {
            for (int i = 0; i != cfg.cksList.length; ++i)
            {
                if (!cfg.dialect.canCarry(cfg.cksList[i]))
                {
                    throw new ConfigException("--dialect " + cfg.dialect.getName() + " cannot carry CKS "
                            + cfg.cksList[i] + " (wolfSSL accepts only 1, 2 and 3)", EXIT_UNSUPPORTED);
                }
            }
        }
        if (cfg.jca && cfg.cksList != null)
        {
            throw new ConfigException("--crypto jca with --cks is not supported by this demo: the JCA TLS crypto"
                    + " layer has no X9.146 alternate-key signing/verification yet; use --crypto bc", EXIT_UNSUPPORTED);
        }
        if (cfg.server && cfg.key == null)
        {
            throw new ConfigException("the server needs a credential: --bundle/--use-case or --cert/--key", EXIT_USAGE);
        }
        if (cfg.server && cfg.clientAuth && cfg.trust.isEmpty())
        {
            throw new ConfigException("--client-auth needs --trust (or a bundle with root.cer)", EXIT_USAGE);
        }
        if (!cfg.server && cfg.trust.isEmpty())
        {
            throw new ConfigException("the client needs trust anchors: --trust or a bundle with root.cer", EXIT_USAGE);
        }
        if (cfg.altKey != null && cfg.key == null)
        {
            throw new ConfigException("--alt-key needs --key", EXIT_USAGE);
        }

        return cfg;
    }

    /**
     * Fill in any file not given explicitly from the x9pki-sdk bundle directory.
     */
    private void resolveBundle()
            throws ConfigException
    {
        if (bundle == null)
        {
            if (useCase != null)
            {
                throw new ConfigException("--use-case needs --bundle", EXIT_USAGE);
            }
            return;
        }
        if (!bundle.isDirectory())
        {
            throw new ConfigException("--bundle " + bundle + " is not a directory", EXIT_USAGE);
        }

        if (trust.isEmpty())
        {
            File root = X9146DemoCredentials.findInBundle(bundle, new String[]{"root.cer", "root.pem"});
            if (root != null)
            {
                trust.add(root);
            }
        }

        if (useCase == null)
        {
            if (server)
            {
                useCase = "generic-server";
            }
            else
            {
                // A client bundle is only needed for client authentication; trust alone is fine.
                if (X9146DemoCredentials.findInBundle(bundle, new String[]{"generic-client.key"}) == null)
                {
                    return;
                }
                useCase = "generic-client";
            }
        }

        if (key == null)
        {
            key = X9146DemoCredentials.findInBundle(bundle, new String[]{useCase + ".key"});
            if (key == null)
            {
                throw new ConfigException("bundle " + bundle + " has no " + useCase + ".key", EXIT_USAGE);
            }
        }
        if (chain == null && cert == null)
        {
            chain = X9146DemoCredentials.findInBundle(bundle, new String[]{useCase + ".chain"});
            if (chain == null)
            {
                cert = X9146DemoCredentials.findInBundle(bundle, new String[]{useCase + ".cer", useCase + ".pem"});
            }
            if (chain == null && cert == null)
            {
                throw new ConfigException("bundle " + bundle + " has neither " + useCase + ".chain nor "
                        + useCase + ".cer", EXIT_USAGE);
            }
        }
        if (altKey == null)
        {
            altKey = X9146DemoCredentials.findInBundle(bundle, X9146DemoCredentials.altKeyCandidates(useCase));
        }
    }

    X9146DemoCredentials loadCredentials()
            throws IOException
    {
        if (key == null)
        {
            return null;
        }
        return X9146DemoCredentials.load(cert, chain, key, altKey);
    }

    List<byte[]> loadTrust()
            throws IOException
    {
        List<byte[]> certs = new ArrayList<byte[]>();
        for (int i = 0; i != trust.size(); ++i)
        {
            certs.addAll(X9146DemoCredentials.readCertificates((File) trust.get(i)));
        }
        return certs;
    }

    private static int parseInt(String opt, String value)
            throws ConfigException
    {
        try
        {
            return Integer.parseInt(value);
        }
        catch (NumberFormatException e)
        {
            throw new ConfigException(opt + " needs a number, not '" + value + "'", EXIT_USAGE);
        }
    }

    /**
     * Parse an ordered CKS list such as {@code 3,2,1} or {@code hybrid,alternative,native}.
     */
    static int[] parseCksList(String value)
            throws ConfigException
    {
        String[] parts = value.split(",");
        int[] list = new int[parts.length];
        for (int i = 0; i != parts.length; ++i)
        {
            String p = Strings.toLowerCase(parts[i].trim());
            int cks = cksValue(p);
            if (cks < 0)
            {
                throw new ConfigException("unknown CKS value '" + parts[i] + "'", EXIT_USAGE);
            }
            if (cks > CertificateKeySelectionType.cks_chimera_hybrid)
            {
                throw new ConfigException("CKS " + cks + " (" + cksName(cks)
                        + ") is not supported by this demo: it covers classic (no --cks) and chimera CKS 1, 2 and 3",
                        EXIT_UNSUPPORTED);
            }
            for (int j = 0; j < i; ++j)
            {
                if (list[j] == cks)
                {
                    throw new ConfigException("CKS " + cks + " listed twice", EXIT_USAGE);
                }
            }
            list[i] = cks;
        }
        return list;
    }

    private static final String[][] CKS_NAMES = {
            {"0", "default", "cks_default"},
            {"1", "native", "chimera_native", "cks_chimera_native"},
            {"2", "alternative", "alt", "chimera_alternative", "cks_chimera_alternative"},
            {"3", "hybrid", "both", "chimera_hybrid", "cks_chimera_hybrid"},
            {"4", "composite", "composite_hybrid", "cks_composite_hybrid"},
            {"5", "related", "related_certs_hybrid", "cks_related_certs_hybrid"},
            {"6", "addpsk_with_default", "cks_addpsk_with_default"},
            {"7", "addpsk_with_chimera_native", "cks_addpsk_with_chimera_native"},
            {"8", "addpsk_with_chimera_alternative", "cks_addpsk_with_chimera_alternative"},
            {"9", "addpsk_with_composite", "cks_addpsk_with_composite"},
            {"10", "addpsk_with_related_related", "cks_addpsk_with_related_related"},
            {"11", "addpsk_with_related_main", "cks_addpsk_with_related_main"}
    };

    private static int cksValue(String token)
    {
        for (int i = 0; i != CKS_NAMES.length; ++i)
        {
            for (int j = 0; j != CKS_NAMES[i].length; ++j)
            {
                if (CKS_NAMES[i][j].equals(token))
                {
                    return i;
                }
            }
        }
        return -1;
    }

    static String cksName(int cks)
    {
        return (cks >= 0 && cks < CKS_NAMES.length) ? CKS_NAMES[cks][CKS_NAMES[cks].length - 1] : "unknown";
    }

    static String cksListText(int[] list)
    {
        if (list == null)
        {
            return "none (classic handshake, no certificate_key_selection extension)";
        }
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i != list.length; ++i)
        {
            if (i > 0)
            {
                sb.append(", ");
            }
            sb.append(list[i]).append(' ').append(cksName(list[i]));
        }
        return sb.toString();
    }
}
