package org.bouncycastle.tls.examples.test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import junit.framework.TestCase;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.tls.examples.X9146QtlsDemo;
import org.bouncycastle.util.Strings;

/**
 * Smoke test for the {@link X9146QtlsDemo} command-line client and server: one in-process
 * client/server round over a localhost socket per supported row (classic, CKS 1, 2, 3), plus list
 * ordering, a disjoint list, client authentication and two chain-validation failures.
 * <p>
 * The credentials are an x9pki-sdk style bundle generated here at runtime - a three-level chimera chain
 * (root -&gt; issuing CA -&gt; end entity, ECDSA P-256 native + ML-DSA-44 alternate on every certificate)
 * written as {@code generic-server.key}, {@code generic-server-alt.key}, {@code generic-server.cer},
 * {@code generic-server.chain} and {@code root.cer} - so the bundle loader is exercised too.
 */
public class X9146QtlsDemoTest
    extends TestCase
{
    private static final Provider BC = new BouncyCastleProvider();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static File bundle;
    private static File otherRoot;

    protected void setUp()
        throws Exception
    {
        if (bundle == null)
        {
            File dir = File.createTempFile("bc-qtls-bundle", "");
            dir.delete();
            dir.mkdirs();
            createBundle(dir);
            bundle = dir;
        }
    }

    public void testClassic()
        throws Exception
    {
        Round r = round(new String[0], new String[0]);
        r.assertOk(0, "ecdsa_secp256r1_sha256", "-");
    }

    public void testCksNative()
        throws Exception
    {
        Round r = round(new String[]{ "--cks", "3,2,1" }, new String[]{ "--cks", "1" });
        r.assertOk(1, "ecdsa_secp256r1_sha256", "-");
    }

    public void testCksAlternative()
        throws Exception
    {
        Round r = round(new String[]{ "--cks", "3,2,1" }, new String[]{ "--cks", "alternative" });
        r.assertOk(2, "-", "mldsa44");
    }

    public void testCksHybrid()
        throws Exception
    {
        Round r = round(new String[]{ "--cks", "hybrid,alternative,native" }, new String[]{ "--cks", "3,2,1" });
        r.assertOk(3, "ecdsa_secp256r1_sha256", "mldsa44");
    }

    public void testClientListOrderIsPreference()
        throws Exception
    {
        round(new String[]{ "--cks", "3,2,1" }, new String[]{ "--cks", "2,1" }).assertOk(2, "-", "mldsa44");
        round(new String[]{ "--cks", "3,2,1" }, new String[]{ "--cks", "1,2" }).assertOk(1, "ecdsa_secp256r1_sha256",
            "-");
    }

    public void testDisjointListFails()
        throws Exception
    {
        // A chimera credential can only be used under 3, 2 or 1; the client accepts none of them.
        Round r = round(new String[]{ "--cks", "3,2,1" }, new String[]{ "--cks", "0" });
        r.assertFail("general_error(117)", "local", "peer");
    }

    public void testDisjointLocalPolicyFails()
        throws Exception
    {
        // The client allows only native(1), the server only alternative(2): no common value, so the
        // handshake aborts rather than falling back to a classic one (see the X9 discussion notes).
        Round r = round(new String[]{ "--cks", "2" }, new String[]{ "--cks", "1" });
        r.assertFail("general_error(117)", "local", "peer");
    }

    public void testWolfSSLDialectDisjointFails()
        throws Exception
    {
        // The wolfSSL form has no general_error: a server that finds no common value fails the way
        // wolfSSL does (MATCH_SUITE_ERROR, sent as handshake_failure).
        Round r = round(new String[]{ "--dialect", "wolfssl", "--cks", "2" },
            new String[]{ "--dialect", "wolfssl", "--cks", "1" });
        r.assertFail("handshake_failure(40)", "local", "peer");
    }

    public void testServerListSteersWithinOverlap()
        throws Exception
    {
        // The lists overlap but the server's excludes hybrid(3): selection runs over the values both sides
        // listed, in the client's order, so the server's list steers a capable client down to 2 or 1.
        round(new String[]{ "--cks", "1" }, new String[]{ "--cks", "3,2,1" }).assertOk(1, "ecdsa_secp256r1_sha256",
            "-");
        round(new String[]{ "--cks", "2" }, new String[]{ "--cks", "3,2,1" }).assertOk(2, "-", "mldsa44");
        round(new String[]{ "--cks", "2,1" }, new String[]{ "--cks", "3,2,1" }).assertOk(2, "-", "mldsa44");
    }

    public void testClientListSteersClientAuthWithinOverlap()
        throws Exception
    {
        // Client-authentication leg: the server's CertificateRequest offers 3,2,1, the client's own list
        // excludes hybrid(3), so the client authenticates under the first shared value in the server's order.
        Round r = round(new String[]{ "--cks", "3,2,1", "--client-auth" },
            new String[]{ "--cks", "2,1", "--bundle", bundle.getPath(), "--use-case", "generic-client" });
        r.assertOk(2, "-", "mldsa44");
        assertTrue(r.serverResult, r.serverResult.indexOf(" client_cks=2 ") > 0);
        assertTrue(r.clientResult, r.clientResult.indexOf(" client_cks=2 ") > 0);
    }

    public void testClientAuthHybrid()
        throws Exception
    {
        Round r = round(new String[]{ "--cks", "3,2,1", "--client-auth" },
            new String[]{ "--cks", "3", "--bundle", bundle.getPath(), "--use-case", "generic-client" });
        r.assertOk(3, "ecdsa_secp256r1_sha256", "mldsa44");
        assertTrue(r.serverResult, r.serverResult.indexOf(" client_cks=3 ") > 0);
        assertTrue(r.clientResult, r.clientResult.indexOf(" client_cks=3 ") > 0);
    }

    public void testUnknownRootFails()
        throws Exception
    {
        Round r = round(new String[]{ "--cks", "3,2,1" },
            new String[]{ "--cks", "3", "--trust", otherRoot.getPath() });
        r.assertClientRejected("unknown_ca(48)");
    }

    public void testBadAlternateSignature()
        throws Exception
    {
        String[] badServer = new String[]{ "--use-case", "badalt-server", "--cks", "3,2,1" };

        // The rogue alternate signature on the end-entity certificate is caught whenever the alternate
        // chain participates...
        round(badServer, new String[]{ "--cks", "2" }).assertClientRejected("bad_certificate(42)");
        // ...and ignored, as X9.146 requires, under cks_chimera_native(1).
        round(badServer, new String[]{ "--cks", "1" }).assertOk(1, "ecdsa_secp256r1_sha256", "-");
    }

    public void testWolfSSLDialect()
        throws Exception
    {
        // wolfSSL's wire form; there the server's list order decides, as in wolfSSL itself.
        String[] w = new String[]{ "--dialect", "wolfssl" };
        round(new String[]{ "--dialect", "wolfssl", "--cks", "3,2,1" }, new String[]{ "--dialect", "wolfssl", "--cks",
            "3,2,1" }).assertOk(3, "ecdsa_secp256r1_sha256", "mldsa44");
        round(new String[]{ "--dialect", "wolfssl", "--cks", "2,1" }, new String[]{ "--dialect", "wolfssl", "--cks",
            "3,2,1" }).assertOk(2, "-", "mldsa44");
        round(new String[]{ "--dialect", "wolfssl", "--cks", "1" }, new String[]{ "--dialect", "wolfssl", "--cks",
            "3,2,1" }).assertOk(1, "ecdsa_secp256r1_sha256", "-");
        // A dialect server without --cks ignores the client's list: classic handshake.
        round(w, new String[]{ "--dialect", "wolfssl", "--cks", "3,2,1" }).assertOk(0, "ecdsa_secp256r1_sha256", "-");
    }

    public void testWolfSSLDialectClientAuth()
        throws Exception
    {
        // No list in the CertificateRequest; the value selected for the server also governs the client.
        Round r = round(new String[]{ "--dialect", "wolfssl", "--cks", "2,1", "--client-auth" },
            new String[]{ "--dialect", "wolfssl", "--cks", "3,2,1", "--bundle", bundle.getPath(), "--use-case",
                "generic-client" });
        r.assertOk(2, "-", "mldsa44");
        assertTrue(r.serverResult, r.serverResult.indexOf(" client_cks=2 ") > 0);
        assertTrue(r.clientResult, r.clientResult.indexOf(" client_cks=2 ") > 0);
    }

    public void testWolfSSLDialectCannotCarryZero()
    {
        Capture out = new Capture();
        int status = X9146QtlsDemo.run(new String[]{ "client", "--trust", "x", "--dialect", "wolfssl", "--cks", "3,0" },
            out.stream(), new PrintStream(new ByteArrayOutputStream()));
        assertEquals(3, status);
    }

    public void testRelatedPskNames()
    {
        // Post-Edits draft numbering: 10 = addpsk_with_related_related, 11 = addpsk_with_related_main.
        assertEquals("10", unsupportedCksValue("addpsk_with_related_related"));
        assertEquals("11", unsupportedCksValue("addpsk_with_related_main"));
    }

    // The demo stops at CKS 3, so a PSK value is rejected with a message naming its number and name.
    private static String unsupportedCksValue(String name)
    {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int status = X9146QtlsDemo.run(new String[]{ "client", "--trust", "x", "--cks", name },
            new Capture().stream(), new PrintStream(err));
        assertEquals(3, status);
        String text = err.toString();
        int at = text.indexOf("CKS ");
        assertTrue(text, at >= 0 && text.indexOf(" (cks_" + name + ")", at) > 0);
        return text.substring(at + 4, text.indexOf(' ', at + 4));
    }

    public void testUnsupportedCks()
    {
        Capture out = new Capture();
        int status = X9146QtlsDemo.run(new String[]{ "client", "--trust", "x", "--cks", "3,4" }, out.stream(),
            new PrintStream(new ByteArrayOutputStream()));
        assertEquals(3, status);
        assertTrue(out.text(), out.text().indexOf("not_supported_by_demo") > 0);
    }

    /**
     * One server connection and one client run, both through {@link X9146QtlsDemo#run}.
     */
    private Round round(String[] serverArgs, String[] clientArgs)
        throws Exception
    {
        final List<String> serverCmd = new ArrayList<String>();
        serverCmd.add("server");
        serverCmd.add("--port");
        serverCmd.add("0");
        serverCmd.add("--once");
        serverCmd.add("--host");
        serverCmd.add("127.0.0.1");
        serverCmd.add("--bundle");
        serverCmd.add(bundle.getPath());
        addAll(serverCmd, serverArgs);

        final Capture serverOut = new Capture();
        final ByteArrayOutputStream serverLog = new ByteArrayOutputStream();
        final int[] serverStatus = new int[]{ -1 };
        Thread serverThread = new Thread()
        {
            public void run()
            {
                serverStatus[0] = X9146QtlsDemo.run((String[])serverCmd.toArray(new String[0]), serverOut.stream(),
                    new PrintStream(serverLog, true));
            }
        };
        serverThread.start();

        String listening = serverOut.waitFor("LISTENING", 30000);
        assertNotNull("server did not start: " + Strings.fromByteArray(serverLog.toByteArray()), listening);
        String port = listening.substring(listening.indexOf("port=") + 5).trim();

        List<String> clientCmd = new ArrayList<String>();
        clientCmd.add("client");
        clientCmd.add("--host");
        clientCmd.add("127.0.0.1");
        clientCmd.add("--port");
        clientCmd.add(port);
        if (indexOf(clientArgs, "--trust") < 0 && indexOf(clientArgs, "--bundle") < 0)
        {
            clientCmd.add("--trust");
            clientCmd.add(new File(bundle, "root.cer").getPath());
        }
        addAll(clientCmd, clientArgs);

        Capture clientOut = new Capture();
        ByteArrayOutputStream clientLog = new ByteArrayOutputStream();
        int clientStatus = X9146QtlsDemo.run((String[])clientCmd.toArray(new String[0]), clientOut.stream(),
            new PrintStream(clientLog, true));

        serverThread.join(30000);
        assertFalse("server did not finish", serverThread.isAlive());

        Round r = new Round();
        r.clientStatus = clientStatus;
        r.serverStatus = serverStatus[0];
        r.clientResult = clientOut.last("RESULT");
        r.serverResult = serverOut.last("RESULT");
        r.logs = "--- client log\n" + Strings.fromByteArray(clientLog.toByteArray()) + "--- server log\n"
            + Strings.fromByteArray(serverLog.toByteArray());
        return r;
    }

    private static class Round
    {
        int clientStatus;
        int serverStatus;
        String clientResult;
        String serverResult;
        String logs;

        void assertOk(int cks, String sigAlg, String altSigAlg)
        {
            String suffix = " negotiated_cks=" + cks + " ";
            String sigs = " sigalg=" + sigAlg + " alt_sigalg=" + altSigAlg;
            assertEquals(logs, 0, clientStatus);
            assertEquals(logs, 0, serverStatus);
            assertTrue(logs + clientResult, clientResult.startsWith("RESULT role=client status=ok"));
            assertTrue(logs + serverResult, serverResult.startsWith("RESULT role=server status=ok"));
            assertTrue(logs + clientResult, clientResult.indexOf(suffix) > 0 && clientResult.endsWith(sigs));
            assertTrue(logs + serverResult, serverResult.indexOf(suffix) > 0 && serverResult.endsWith(sigs));
            assertTrue(logs + clientResult, clientResult.indexOf(" version=TLSv1.3 ") > 0);
        }

        /**
         * The client rejected the server's certificate. Only the client's verdict is deterministic: the
         * server may still be writing its flight when the client closes, and then reports the broken
         * connection rather than the alert it never got to read.
         */
        void assertClientRejected(String alert)
        {
            assertEquals(logs, 1, clientStatus);
            assertEquals(logs, 1, serverStatus);
            assertTrue(logs + clientResult, clientResult.startsWith("RESULT role=client status=fail alert=" + alert
                + " side=local"));
            assertTrue(logs + serverResult, serverResult.startsWith("RESULT role=server status=fail "));
        }

        void assertFail(String alert, String serverSide, String clientSide)
        {
            assertEquals(logs, 1, clientStatus);
            assertEquals(logs, 1, serverStatus);
            assertTrue(logs + clientResult, clientResult.startsWith("RESULT role=client status=fail alert=" + alert
                + " side=" + clientSide));
            assertTrue(logs + serverResult, serverResult.startsWith("RESULT role=server status=fail alert=" + alert
                + " side=" + serverSide));
        }
    }

    /**
     * Collects the lines written to stdout so the test can wait for LISTENING and pick the RESULT line.
     */
    private static class Capture
        extends OutputStream
    {
        private final StringBuffer buf = new StringBuffer();

        PrintStream stream()
        {
            return new PrintStream(this, true);
        }

        public synchronized void write(int b)
        {
            buf.append((char)b);
            notifyAll();
        }

        synchronized String text()
        {
            return buf.toString();
        }

        synchronized String waitFor(String prefix, long millis)
            throws InterruptedException
        {
            long end = System.currentTimeMillis() + millis;
            for (;;)
            {
                String line = last(prefix);
                if (line != null && buf.toString().endsWith("\n"))
                {
                    return line;
                }
                long left = end - System.currentTimeMillis();
                if (left <= 0)
                {
                    return null;
                }
                wait(left);
            }
        }

        synchronized String last(String prefix)
        {
            String[] lines = buf.toString().split("\n");
            for (int i = lines.length - 1; i >= 0; --i)
            {
                if (lines[i].startsWith(prefix))
                {
                    return lines[i].trim();
                }
            }
            return null;
        }
    }

    private static void addAll(List<String> list, String[] args)
    {
        for (int i = 0; i != args.length; ++i)
        {
            list.add(args[i]);
        }
    }

    private static int indexOf(String[] args, String arg)
    {
        for (int i = 0; i != args.length; ++i)
        {
            if (args[i].equals(arg))
            {
                return i;
            }
        }
        return -1;
    }

    /*
     * Bundle generation.
     */

    private static void createBundle(File dir)
        throws Exception
    {
        KeyPair rootKey = ec();
        KeyPair rootAlt = mldsa();
        KeyPair icaKey = ec();
        KeyPair icaAlt = mldsa();

        X500Name rootName = new X500Name("CN=BC QTLS demo test root");
        X500Name icaName = new X500Name("CN=BC QTLS demo test issuing CA");

        JcaX509v3CertificateBuilder rootBuilder = builder(rootName, rootName, rootKey.getPublic());
        rootBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        rootBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        rootBuilder.addExtension(Extension.subjectAltPublicKeyInfo, false, altSpki(rootAlt.getPublic()));
        X509CertificateHolder root = rootBuilder.build(signer("SHA256withECDSA", rootKey.getPrivate()), false,
            signer("ML-DSA-44", rootAlt.getPrivate()));

        JcaX509v3CertificateBuilder icaBuilder = builder(rootName, icaName, icaKey.getPublic());
        icaBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        icaBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        icaBuilder.addExtension(Extension.subjectAltPublicKeyInfo, false, altSpki(icaAlt.getPublic()));
        X509CertificateHolder ica = icaBuilder.build(signer("SHA256withECDSA", rootKey.getPrivate()), false,
            signer("ML-DSA-44", rootAlt.getPrivate()));

        writePem(new File(dir, "root.cer"), new Object[]{ root });

        ContentSigner icaSigner = signer("SHA256withECDSA", icaKey.getPrivate());
        writeEndEntity(dir, "generic-server", "generic-server-alt.key", "CN=localhost", ica, icaSigner,
            signer("ML-DSA-44", icaAlt.getPrivate()));
        // The SDK's other alternate-key naming (generic-alt-client.key) - exercises the loader's fallback.
        writeEndEntity(dir, "generic-client", "generic-alt-client.key", "CN=BC QTLS demo test client", ica,
            signer("SHA256withECDSA", icaKey.getPrivate()), signer("ML-DSA-44", icaAlt.getPrivate()));
        // altSignatureValue made by a rogue ML-DSA key rather than the issuing CA's.
        writeEndEntity(dir, "badalt-server", "badalt-server-alt.key", "CN=localhost", ica,
            signer("SHA256withECDSA", icaKey.getPrivate()), signer("ML-DSA-44", mldsa().getPrivate()));

        // An unrelated root, for the unknown-CA case.
        KeyPair otherKey = ec();
        X500Name otherName = new X500Name("CN=BC QTLS demo unrelated root");
        JcaX509v3CertificateBuilder otherBuilder = builder(otherName, otherName, otherKey.getPublic());
        otherBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        otherRoot = new File(dir, "other-root.cer");
        writePem(otherRoot, new Object[]{ otherBuilder.build(signer("SHA256withECDSA", otherKey.getPrivate())) });
    }

    private static void writeEndEntity(File dir, String useCase, String altKeyName, String subject,
        X509CertificateHolder ica, ContentSigner icaSigner, ContentSigner icaAltSigner)
        throws Exception
    {
        KeyPair key = ec();
        KeyPair alt = mldsa();

        JcaX509v3CertificateBuilder b = builder(ica.getSubject(), new X500Name(subject), key.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(Extension.subjectAltPublicKeyInfo, false, altSpki(alt.getPublic()));
        X509CertificateHolder ee = b.build(icaSigner, false, icaAltSigner);

        writePem(new File(dir, useCase + ".key"), new Object[]{ new JcaPKCS8Generator(key.getPrivate(), null) });
        writePem(new File(dir, altKeyName), new Object[]{ new JcaPKCS8Generator(alt.getPrivate(), null) });
        writePem(new File(dir, useCase + ".cer"), new Object[]{ ee });
        writePem(new File(dir, useCase + ".chain"), new Object[]{ ee, ica });
    }

    private static void writePem(File file, Object[] objects)
        throws IOException
    {
        JcaPEMWriter w = new JcaPEMWriter(new FileWriter(file));
        try
        {
            for (int i = 0; i != objects.length; ++i)
            {
                if (objects[i] instanceof JcaPKCS8Generator)
                {
                    w.writeObject(((JcaPKCS8Generator)objects[i]).generate());
                }
                else
                {
                    w.writeObject(objects[i]);
                }
            }
        }
        finally
        {
            w.close();
        }
        file.deleteOnExit();
    }

    private static JcaX509v3CertificateBuilder builder(X500Name issuer, X500Name subject, PublicKey publicKey)
    {
        long now = System.currentTimeMillis();
        return new JcaX509v3CertificateBuilder(issuer, new BigInteger(63, RANDOM),
            new Date(now - 1000L * 60 * 60), new Date(now + 1000L * 60 * 60 * 24), subject, publicKey);
    }

    private static SubjectAltPublicKeyInfo altSpki(PublicKey publicKey)
    {
        return new SubjectAltPublicKeyInfo(SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
    }

    private static ContentSigner signer(String algorithm, PrivateKey key)
        throws Exception
    {
        return new JcaContentSignerBuilder(algorithm).setProvider(BC).build(key);
    }

    private static KeyPair ec()
        throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec("P-256"), RANDOM);
        return kpg.generateKeyPair();
    }

    private static KeyPair mldsa()
        throws Exception
    {
        return KeyPairGenerator.getInstance("ML-DSA-44", BC).generateKeyPair();
    }
}
