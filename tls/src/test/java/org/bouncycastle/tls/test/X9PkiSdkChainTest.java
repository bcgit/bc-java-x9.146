package org.bouncycastle.tls.test;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AltSignatureAlgorithm;
import org.bouncycastle.asn1.x509.AltSignatureValue;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectAltPublicKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.CertificateType;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsCredentialedSigner;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.Tls13Verifier;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.TlsHash;
import org.bouncycastle.tls.crypto.TlsStreamSigner;
import org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;

import junit.framework.TestCase;

/**
 * Certificate-level consumability check of the X9 Financial PKI SDK development trust chains
 * (<a href="https://github.com/x9pki/x9pki-sdk">x9pki-sdk</a>, {@code x9pki-dev/x9pki-*-trust-chain/})
 * against BC, ahead of any X9.146 QTLS interop with the wolfSSL-based tooling that issued them.
 * <p>
 * The SDK's certificates and private keys are NOT copied into this tree. Point the test at a checkout
 * with the system property {@code x9pki.sdk.home} (or the environment variable
 * {@code X9PKI_SDK_HOME}, which is what reaches a Gradle test JVM); when neither is set the test is
 * skipped. {@link #main(String[])} runs the same probe stand-alone and prints the result table
 * (GitHub-flavoured markdown) - {@code main(sdkHome [, reportFile])}.
 * <p>
 * For every chain directory the probe fills one row of
 * <pre>
 * parse | native chain sig | alt chain sig | key load | key/cert match | TLS chain check (Bc|Jca) | TLS credential (Bc|Jca)
 * </pre>
 * where "TLS chain check" is the handshake's own per-link check
 * ({@code TlsUtils.checkHybridChainSignatures}, reached reflectively, for CKS 1, 2 and 3 on a chimera
 * chain and the native pass alone otherwise) and the two credential columns
 * build a signer credential through the loaders the mock peers use and round-trip a signature through
 * the matching {@link TlsCertificate} verifier.
 * <p>
 * Every failure is attributed to a cause where the probe can prove one from the certificates
 * themselves ({@link #CAUSE_SDK_ALT_KEY}, {@link #CAUSE_SDK_EMPTY_PRETBS}, {@link #CAUSE_BC_JCA});
 * the test fails on any failure it cannot attribute, so it stays green against both the published SDK
 * and a corrected one while still catching anything new.
 */
public class X9PkiSdkChainTest
    extends TestCase
{
    public static final String SDK_HOME_PROPERTY = "x9pki.sdk.home";
    public static final String SDK_HOME_ENV = "X9PKI_SDK_HOME";

    static final String[] COLUMNS = new String[]{
        "parse", "native chain sig", "alt chain sig", "key load", "key/cert match", "TLS chain check (Bc)",
        "TLS chain check (Jca)", "TLS credential (Bc)", "TLS credential (Jca)"
    };

    static final int PARSE = 0;
    static final int NATIVE_SIG = 1;
    static final int ALT_SIG = 2;
    static final int KEY_LOAD = 3;
    static final int KEY_MATCH = 4;
    static final int TLS_CHAIN_BC = 5;
    static final int TLS_CHAIN_JCA = 6;
    static final int TLS_CRED_BC = 7;
    static final int TLS_CRED_JCA = 8;

    /**
     * SDK/tool defect: an intermediate CA certificate's subjectAltPublicKeyInfo is a copy of the ROOT's
     * alternative public key, not the public half of the intermediate's own {@code *-ica-alt.key}.
     */
    static final String CAUSE_SDK_ALT_KEY = "SDK-1";
    /**
     * SDK/tool defect: the altSignatureValue is an ML-DSA signature over the EMPTY message rather than
     * over the PreTBSCertificate (seen for every certificate with an Ed448 subject key).
     */
    static final String CAUSE_SDK_EMPTY_PRETBS = "SDK-2";
    /**
     * Gap in this fork, not in the SDK: the JCA crypto stack has no X9.146 alternate-key verification
     * and no dual (native + alternate) signer credential; chimera CKS 2/3 run on BcTlsCrypto only.
     */
    static final String CAUSE_BC_JCA = "BC-JCA";

    private static final Provider BC = new BouncyCastleProvider();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] MESSAGE = Strings.toByteArray("X9 PKI SDK / Bouncy Castle key-certificate match probe");

    /** One table cell: how many checks ran and which of them failed. */
    static class Cell
    {
        int checks;
        /** Every failure, as "[cause] what: detail"; cause is one of the CAUSE_ constants or "?". */
        final List<String> failures = new ArrayList<String>();
        /** The failures no known cause accounts for - these are what fails the test. */
        final List<String> unexplained = new ArrayList<String>();
        final List<String> causes = new ArrayList<String>();

        void pass()
        {
            ++checks;
        }

        void fail(String what, Throwable t)
        {
            fail(null, what, t);
        }

        void fail(String what)
        {
            fail(null, what, (String)null);
        }

        void fail(String cause, String what, Throwable t)
        {
            if (cause == null && hasCause(t, UnsupportedOperationException.class))
            {
                // The only UnsupportedOperationExceptions on these paths are the fork's own
                // "not supported on the JCA crypto stack" markers.
                cause = CAUSE_BC_JCA;
            }
            fail(cause, what, describe(t));
        }

        void fail(String cause, String what, String detail)
        {
            ++checks;
            String line = "[" + (cause == null ? "?" : cause) + "] " + what + (detail == null ? "" : ": " + detail);
            failures.add(line);
            if (cause == null)
            {
                unexplained.add(line);
            }
            else if (!causes.contains(cause))
            {
                causes.add(cause);
            }
        }

        String status()
        {
            if (checks == 0)
            {
                return "n/a";
            }
            if (failures.isEmpty())
            {
                return "pass (" + checks + ")";
            }
            StringBuilder sb = new StringBuilder("FAIL " + failures.size() + "/" + checks + ":");
            for (Iterator<String> it = causes.iterator(); it.hasNext();)
            {
                sb.append(' ').append(it.next());
            }
            if (!unexplained.isEmpty())
            {
                sb.append(" ?");
            }
            return sb.toString();
        }
    }

    static class Report
    {
        final File sdkHome;
        /** chain name -> cells, in directory order. */
        final Map<String, Cell[]> rows = new LinkedHashMap<String, Cell[]>();
        final Cell trustStore = new Cell();
        final List<String> observations = new ArrayList<String>();

        Report(File sdkHome)
        {
            this.sdkHome = sdkHome;
        }

        Cell[] row(String chain)
        {
            Cell[] cells = rows.get(chain);
            if (cells == null)
            {
                cells = new Cell[COLUMNS.length];
                for (int i = 0; i < cells.length; ++i)
                {
                    cells[i] = new Cell();
                }
                rows.put(chain, cells);
            }
            return cells;
        }

        String toMarkdown()
        {
            StringWriter sw = new StringWriter();
            PrintWriter out = new PrintWriter(sw);

            out.print("| chain |");
            for (int i = 0; i < COLUMNS.length; ++i)
            {
                out.print(" " + COLUMNS[i] + " |");
            }
            out.println();
            out.print("|---|");
            for (int i = 0; i < COLUMNS.length; ++i)
            {
                out.print("---|");
            }
            out.println();
            for (Iterator<Map.Entry<String, Cell[]>> it = rows.entrySet().iterator(); it.hasNext();)
            {
                Map.Entry<String, Cell[]> e = it.next();
                out.print("| " + e.getKey() + " |");
                for (int i = 0; i < COLUMNS.length; ++i)
                {
                    out.print(" " + e.getValue()[i].status() + " |");
                }
                out.println();
            }
            out.println();
            out.println("x9pki-trust-store: " + trustStore.status());
            out.println();
            out.println("Cell = pass (checks run) | FAIL failed/run: causes | n/a. Causes:");
            out.println("- " + CAUSE_SDK_ALT_KEY + ": SDK defect - an intermediate CA certificate carries the root's "
                + "alternative public key instead of its own (its -alt.key does not match it)");
            out.println("- " + CAUSE_SDK_EMPTY_PRETBS + ": SDK defect - altSignatureValue is a signature over the "
                + "empty message, not over the PreTBSCertificate");
            out.println("- " + CAUSE_BC_JCA + ": gap in this BC fork - no chimera alternate-key verification / dual "
                + "credential on the JCA crypto stack (BcTlsCrypto only)");
            out.println("- ?: unexplained");
            out.println();
            out.println("Failures:");
            for (Iterator<Map.Entry<String, Cell[]>> it = rows.entrySet().iterator(); it.hasNext();)
            {
                Map.Entry<String, Cell[]> e = it.next();
                for (int i = 0; i < COLUMNS.length; ++i)
                {
                    for (Iterator<String> f = e.getValue()[i].failures.iterator(); f.hasNext();)
                    {
                        out.println("- " + e.getKey() + " / " + COLUMNS[i] + ": " + f.next());
                    }
                }
            }
            for (Iterator<String> f = trustStore.failures.iterator(); f.hasNext();)
            {
                out.println("- x9pki-trust-store: " + f.next());
            }
            out.println();
            out.println("Observations:");
            for (Iterator<String> o = observations.iterator(); o.hasNext();)
            {
                out.println("- " + o.next());
            }
            out.flush();
            return sw.toString();
        }
    }

    /** A loaded certificate file. */
    static class Entity
    {
        String name;    // file name minus ".cer", e.g. "root" or "generic-ica"
        File certFile;
        byte[] encoding;
        X509CertificateHolder holder;
        X509Certificate jcaCert;
        File keyFile;
        File altKeyFile;
        /** SDK-1: this (non-root) certificate's subjectAltPublicKeyInfo is byte-identical to the root's. */
        boolean carriesIssuerAltKey;
        /** SDK-2: this certificate's altSignatureValue verifies over the empty message. */
        boolean altSignatureOverNothing;

        boolean isRoot()
        {
            return "root".equals(name);
        }

        boolean isChimera()
        {
            return holder.getExtension(Extension.subjectAltPublicKeyInfo) != null;
        }

        SubjectPublicKeyInfo altPublicKeyInfo()
        {
            SubjectAltPublicKeyInfo alt = SubjectAltPublicKeyInfo.fromExtensions(holder.getExtensions());
            return alt == null ? null : new SubjectPublicKeyInfo(alt.getAlgorithm(), alt.getSubjectAltPublicKey());
        }
    }

    public static File findSdkHome()
    {
        String home = System.getProperty(SDK_HOME_PROPERTY);
        if (home == null)
        {
            try
            {
                home = System.getenv(SDK_HOME_ENV);
            }
            catch (Error e)
            {
                // "getenv no longer supported" on a 1.4 JRE
            }
        }
        if (home == null || home.length() == 0)
        {
            return null;
        }
        File dir = new File(home);
        if (!new File(dir, "x9pki-dev").isDirectory())
        {
            throw new IllegalStateException(SDK_HOME_PROPERTY + " / " + SDK_HOME_ENV + " names '" + home
                + "', which has no x9pki-dev directory");
        }
        return dir;
    }

    public void testSdkTrustChains()
        throws Exception
    {
        File sdkHome = findSdkHome();
        if (sdkHome == null)
        {
            System.out.println("X9PkiSdkChainTest skipped: set -D" + SDK_HOME_PROPERTY + " or $" + SDK_HOME_ENV
                + " to an x9pki-sdk checkout");
            return;
        }

        Report report = probe(sdkHome);
        System.out.println(report.toMarkdown());

        List<String> problems = new ArrayList<String>();
        for (Iterator<Map.Entry<String, Cell[]>> it = report.rows.entrySet().iterator(); it.hasNext();)
        {
            Map.Entry<String, Cell[]> e = it.next();
            for (int i = 0; i < COLUMNS.length; ++i)
            {
                for (Iterator<String> f = e.getValue()[i].unexplained.iterator(); f.hasNext();)
                {
                    problems.add(e.getKey() + " / " + COLUMNS[i] + ": " + f.next());
                }
            }
        }
        for (Iterator<String> f = report.trustStore.failures.iterator(); f.hasNext();)
        {
            problems.add("trust store: " + f.next());
        }
        assertTrue(report.rows.size() + " chains probed, expected at least one", report.rows.size() > 0);
        assertTrue(problems.toString(), problems.isEmpty());
    }

    public static void main(String[] args)
        throws Exception
    {
        File sdkHome = args.length > 0 ? new File(args[0]) : findSdkHome();
        if (sdkHome == null)
        {
            System.err.println("usage: X9PkiSdkChainTest <x9pki-sdk checkout> [report file]");
            return;
        }
        String markdown = probe(sdkHome).toMarkdown();
        System.out.println(markdown);
        if (args.length > 1)
        {
            FileWriter w = new FileWriter(args[1]);
            w.write(markdown);
            w.close();
        }
    }

    public static Report probe(File sdkHome)
        throws Exception
    {
        Report report = new Report(sdkHome);

        File[] chainDirs = new File(sdkHome, "x9pki-dev").listFiles();
        Arrays.sort(chainDirs);

        List<X509CertificateHolder> roots = new ArrayList<X509CertificateHolder>();
        for (int i = 0; i < chainDirs.length; ++i)
        {
            if (chainDirs[i].isDirectory() && chainDirs[i].getName().endsWith("-trust-chain"))
            {
                String chain = chainDirs[i].getName();
                chain = chain.substring("x9pki-".length(), chain.length() - "-trust-chain".length());
                X509CertificateHolder root = probeChain(report, chain, chainDirs[i]);
                if (root != null)
                {
                    roots.add(root);
                }
            }
        }

        probeTrustStore(report, sdkHome, roots);

        return report;
    }

    private static X509CertificateHolder probeChain(Report report, String chain, File dir)
    {
        Cell[] cells = report.row(chain);

        // --- parse ----------------------------------------------------------------------------
        List<Entity> entities = new ArrayList<Entity>();
        Entity root = null;

        List<File> certFiles = new ArrayList<File>();
        collect(dir, ".cer", certFiles);
        File expired = new File(dir, "expired");
        List<File> expiredCertFiles = new ArrayList<File>();
        if (expired.isDirectory())
        {
            collect(expired, ".cer", expiredCertFiles);
        }

        BcTlsCrypto bcCrypto = new BcTlsCrypto(RANDOM);
        JcaTlsCrypto jcaCrypto = new JcaTlsCryptoProvider().setProvider(BC).create(RANDOM);

        List<File> allCertFiles = new ArrayList<File>(certFiles);
        allCertFiles.addAll(expiredCertFiles);
        for (Iterator<File> it = allCertFiles.iterator(); it.hasNext();)
        {
            File f = it.next();
            boolean live = certFiles.contains(f);
            String label = live ? f.getName() : "expired/" + f.getName();
            try
            {
                Entity e = new Entity();
                e.certFile = f;
                e.name = f.getName().substring(0, f.getName().length() - ".cer".length());
                e.encoding = readSinglePem(f, "CERTIFICATE").getContent();
                e.holder = new X509CertificateHolder(e.encoding);
                e.holder.getNotBefore();
                e.holder.getNotAfter();
                e.jcaCert = (X509Certificate)CertificateFactory.getInstance("X.509", BC).generateCertificate(
                    new ByteArrayInputStream(e.encoding));
                e.jcaCert.getPublicKey();
                bcCrypto.createCertificate(e.encoding);
                jcaCrypto.createCertificate(e.encoding);
                if (e.isChimera())
                {
                    bcPublicKey(e.altPublicKeyInfo());
                }
                cells[PARSE].pass();

                if (live)
                {
                    entities.add(e);
                    if (e.isRoot())
                    {
                        root = e;
                    }
                }
            }
            catch (Throwable t)
            {
                cells[PARSE].fail(label, t);
            }
        }

        if (root == null)
        {
            cells[PARSE].fail("no usable root.cer");
            return null;
        }

        // --- key files ------------------------------------------------------------------------
        List<File> keyFiles = new ArrayList<File>();
        collect(dir, ".key", keyFiles);
        for (Iterator<File> it = keyFiles.iterator(); it.hasNext();)
        {
            File f = it.next();
            String base = f.getName().substring(0, f.getName().length() - ".key".length());
            boolean alt = base.indexOf("-alt") >= 0;
            String owner = alt ? base.replace("-alt", "") : base;
            Entity e = find(entities, owner);
            if (e == null)
            {
                cells[KEY_LOAD].fail(f.getName() + ": no matching certificate " + owner + ".cer");
                continue;
            }
            if (alt)
            {
                e.altKeyFile = f;
                if (!f.getName().equals(e.name + "-alt.key"))
                {
                    report.observations.add(chain + ": alternate key file is named " + f.getName()
                        + " where every other chain uses " + e.name + "-alt.key");
                }
            }
            else
            {
                e.keyFile = f;
            }
        }

        boolean chimeraChain = root.isChimera();

        for (Iterator<Entity> it = entities.iterator(); it.hasNext();)
        {
            Entity e = it.next();
            e.carriesIssuerAltKey = !e.isRoot() && e.isChimera() && root.isChimera()
                && e.altPublicKeyInfo().equals(root.altPublicKeyInfo());
            e.altSignatureOverNothing = verifiesOverNothing(e, root);
        }

        for (Iterator<Entity> it = entities.iterator(); it.hasNext();)
        {
            Entity e = it.next();

            // --- native chain signature (root self-signature, ICA <- root) ---------------------
            try
            {
                if (!e.holder.getIssuer().equals(root.holder.getSubject()))
                {
                    throw new IllegalStateException("issuer DN is not the root's subject DN");
                }
                if (!e.holder.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(BC).build(root.holder)))
                {
                    throw new IllegalStateException("signature does not verify under the root's public key");
                }
                e.jcaCert.verify(root.jcaCert.getPublicKey(), BC);
                if (!e.isRoot())
                {
                    validatePath(e, root);
                }
                cells[NATIVE_SIG].pass();
            }
            catch (Throwable t)
            {
                cells[NATIVE_SIG].fail(e.name + ".cer", t);
            }

            // --- alternative chain signature ---------------------------------------------------
            boolean hasAltSignature = e.holder.getExtension(Extension.altSignatureValue) != null;
            if (chimeraChain || hasAltSignature || e.isChimera())
            {
                try
                {
                    if (!hasAltSignature || e.holder.getExtension(Extension.altSignatureAlgorithm) == null)
                    {
                        throw new IllegalStateException("no altSignatureAlgorithm/altSignatureValue extension");
                    }
                    SubjectPublicKeyInfo issuerAlt = root.altPublicKeyInfo();
                    if (issuerAlt == null)
                    {
                        throw new IllegalStateException("root has no subjectAltPublicKeyInfo extension");
                    }
                    if (!e.holder.isAlternativeSignatureValid(
                        new JcaContentVerifierProviderBuilder().setProvider(BC).build(bcPublicKey(issuerAlt))))
                    {
                        throw new IllegalStateException(
                            "alternative signature does not verify under the root's subjectAltPublicKeyInfo");
                    }
                    cells[ALT_SIG].pass();
                }
                catch (Throwable t)
                {
                    cells[ALT_SIG].fail(e.altSignatureOverNothing ? CAUSE_SDK_EMPTY_PRETBS : null, e.name + ".cer", t);
                }
            }

            // --- key load + key/certificate match ---------------------------------------------
            PemObject keyPem = null, altKeyPem = null;
            if (e.keyFile == null)
            {
                cells[KEY_LOAD].fail(e.name + ".key missing");
            }
            else
            {
                keyPem = probeKey(cells, jcaCrypto, e.keyFile, e.holder.getSubjectPublicKeyInfo(), null);
            }
            if (e.isChimera())
            {
                if (e.altKeyFile == null)
                {
                    cells[KEY_LOAD].fail(e.name + "-alt.key missing");
                }
                else
                {
                    altKeyPem = probeKey(cells, jcaCrypto, e.altKeyFile, e.altPublicKeyInfo(),
                        e.carriesIssuerAltKey ? CAUSE_SDK_ALT_KEY : null);
                }
            }
            else if (e.altKeyFile != null)
            {
                cells[KEY_LOAD].fail(e.altKeyFile.getName() + " present but " + e.name
                    + ".cer has no subjectAltPublicKeyInfo");
            }

            // --- TLS layer: per-link chain check, as the handshake runs it ----------------------
            if (!e.isRoot())
            {
                probeTlsChainCheck(cells[TLS_CHAIN_BC], bcCrypto, e, root);
                probeTlsChainCheck(cells[TLS_CHAIN_JCA], jcaCrypto, e, root);
            }

            // --- TLS layer: credential build + signature round trip ------------------------------
            probeTlsCredential(cells[TLS_CRED_BC], bcCrypto, e, root, keyPem, altKeyPem);
            probeTlsCredential(cells[TLS_CRED_JCA], jcaCrypto, e, root, keyPem, altKeyPem);
        }

        return root.holder;
    }

    /**
     * Load a private key file every way BC offers (openssl PEM parser + JCA converter, the lightweight
     * factories and the JCA key factory as the TLS mocks' loaders use them), then check it against the
     * public key the certificate carries by a JCA sign/verify round trip.
     *
     * @return the PEM object when the file loaded, null otherwise.
     */
    private static PemObject probeKey(Cell[] cells, JcaTlsCrypto jcaCrypto, File keyFile, SubjectPublicKeyInfo certKey,
        String mismatchCause)
    {
        PemObject pem;
        PrivateKey privateKey;
        try
        {
            pem = readSinglePem(keyFile, null);

            PEMParser parser = new PEMParser(new FileReader(keyFile));
            Object parsed = parser.readObject();
            parser.close();
            if (!(parsed instanceof PrivateKeyInfo))
            {
                throw new IllegalStateException("PEMParser returned "
                    + (parsed == null ? "null" : parsed.getClass().getName()) + " for PEM type '" + pem.getType() + "'");
            }
            privateKey = new JcaPEMKeyConverter().setProvider(BC).getPrivateKey((PrivateKeyInfo)parsed);

            AsymmetricKeyParameter lightweight = TlsTestUtils.loadBcPrivateKey(pem);
            if (lightweight == null || !lightweight.isPrivate())
            {
                throw new IllegalStateException("lightweight loader did not return a private key");
            }
            TlsTestUtils.loadJcaPrivateKey(jcaCrypto, pem);

            cells[KEY_LOAD].pass();
        }
        catch (Throwable t)
        {
            cells[KEY_LOAD].fail(keyFile.getName(), t);
            return null;
        }

        try
        {
            PublicKey publicKey = bcPublicKey(certKey);
            String sigName = jcaSignatureName(certKey);
            Signature signer = Signature.getInstance(sigName, BC);
            signer.initSign(privateKey);
            signer.update(MESSAGE);
            byte[] sig = signer.sign();

            Signature verifier = Signature.getInstance(sigName, BC);
            verifier.initVerify(publicKey);
            verifier.update(MESSAGE);
            if (verifier.verify(sig))
            {
                cells[KEY_MATCH].pass();
            }
            else
            {
                cells[KEY_MATCH].fail(mismatchCause, keyFile.getName(), "private key does not match the public key in "
                    + (keyFile.getName().indexOf("-alt") >= 0 ? "the certificate's subjectAltPublicKeyInfo"
                        : "the certificate"));
            }
        }
        catch (Throwable t)
        {
            cells[KEY_MATCH].fail(keyFile.getName(), t);
        }
        return pem;
    }

    private static void probeTlsChainCheck(Cell cell, TlsCrypto crypto, Entity subject, Entity issuer)
    {
        short[] cksCodes = subject.isChimera()
            ? new short[]{ CertificateKeySelectionType.cks_chimera_native,
                CertificateKeySelectionType.cks_chimera_alternative, CertificateKeySelectionType.cks_chimera_hybrid }
            : new short[]{ CertificateKeySelectionType.cks_chimera_native };

        for (int i = 0; i < cksCodes.length; ++i)
        {
            String label = subject.name + ".cer <- root.cer, cks " + cksCodes[i];
            try
            {
                TlsCertificate subjectCert = crypto.createCertificate(subject.encoding);
                TlsCertificate issuerCert = crypto.createCertificate(issuer.encoding);

                Method getSigAlg = TlsUtils.class.getDeclaredMethod("getCertSigAndHashAlg",
                    new Class[]{ TlsCertificate.class, TlsCertificate.class });
                getSigAlg.setAccessible(true);
                SignatureAndHashAlgorithm sigAndHashAlg = (SignatureAndHashAlgorithm)invoke(getSigAlg,
                    new Object[]{ subjectCert, issuerCert });
                if (sigAndHashAlg == null)
                {
                    throw new IllegalStateException("certificate signatureAlgorithm " + subjectCert.getSigAlgOID()
                        + " has no TLS SignatureAndHashAlgorithm");
                }

                Method check = TlsUtils.class.getDeclaredMethod("checkHybridChainSignatures", new Class[]{
                    TlsCrypto.class, TlsCertificate.class, TlsCertificate.class, SignatureAndHashAlgorithm.class,
                    Short.TYPE });
                check.setAccessible(true);
                invoke(check, new Object[]{ crypto, subjectCert, issuerCert, sigAndHashAlg,
                    Short.valueOf(cksCodes[i]) });

                cell.pass();
            }
            catch (Throwable t)
            {
                boolean altPass = cksCodes[i] != CertificateKeySelectionType.cks_chimera_native;
                cell.fail(altPass && subject.altSignatureOverNothing && crypto instanceof BcTlsCrypto
                    ? CAUSE_SDK_EMPTY_PRETBS : null, label, t);
            }
        }
    }

    private static void probeTlsCredential(Cell cell, TlsCrypto crypto, Entity e, Entity root, PemObject keyPem,
        PemObject altKeyPem)
    {
        String label = e.name;
        try
        {
            if (keyPem == null || (e.isChimera() && altKeyPem == null))
            {
                throw new IllegalStateException("private key file(s) did not load");
            }

            int scheme = tlsSignatureScheme(e.holder.getSubjectPublicKeyInfo());
            SignatureAndHashAlgorithm sigAlg = SignatureScheme.getSignatureAndHashAlgorithm(scheme);

            TlsCertificate tlsCert = crypto.createCertificate(e.encoding);
            CertificateEntry[] entries = e.isRoot()
                ? new CertificateEntry[]{ new CertificateEntry(tlsCert, null) }
                : new CertificateEntry[]{ new CertificateEntry(tlsCert, null),
                    new CertificateEntry(crypto.createCertificate(root.encoding), null) };
            Certificate certificate = new Certificate(TlsUtils.EMPTY_BYTES, entries);

            TlsCryptoParameters cryptoParams = new TlsCryptoParameters(tls13Context(crypto));

            int altScheme = -1;
            SignatureAndHashAlgorithm altSigAlg = null;
            if (e.isChimera())
            {
                altScheme = tlsSignatureScheme(e.altPublicKeyInfo());
                altSigAlg = SignatureScheme.getSignatureAndHashAlgorithm(altScheme);
            }

            TlsCredentialedSigner credential;
            TlsCredentialedSigner altCredential = null;
            if (crypto instanceof BcTlsCrypto)
            {
                // as TlsTestUtils.loadDualSignerCredentials / loadSignerCredentials
                AsymmetricKeyParameter privateKey = TlsTestUtils.loadBcPrivateKey(keyPem);
                if (e.isChimera())
                {
                    credential = new BcDefaultTlsCredentialedSigner(cryptoParams, (BcTlsCrypto)crypto, privateKey,
                        TlsTestUtils.loadBcPrivateKey(altKeyPem), certificate, sigAlg, altSigAlg);
                    altCredential = credential;
                }
                else
                {
                    credential = new BcDefaultTlsCredentialedSigner(cryptoParams, (BcTlsCrypto)crypto, privateKey,
                        certificate, sigAlg);
                }
            }
            else
            {
                JcaTlsCrypto jcaCrypto = (JcaTlsCrypto)crypto;
                credential = new JcaDefaultTlsCredentialedSigner(cryptoParams, jcaCrypto,
                    TlsTestUtils.loadJcaPrivateKey(jcaCrypto, keyPem), certificate, sigAlg);
            }

            /*
             * The SDK commits CA certificates only, and a CA certificate (KeyUsage keyCertSign|cRLSign)
             * is rightly refused as the verifying end-entity certificate of a CertificateVerify. The
             * credential is still built from the X.509 certificate; only the verifier side falls back to
             * the certificate's bare public key, so what is proven is key loading and signing.
             */
            TlsCertificate verifyCert = tlsCert;
            KeyUsage keyUsage = KeyUsage.fromExtensions(e.holder.getExtensions());
            if (keyUsage != null && !keyUsage.hasUsages(KeyUsage.digitalSignature))
            {
                verifyCert = crypto.createCertificate(CertificateType.RawPublicKey,
                    e.holder.getSubjectPublicKeyInfo().getEncoded());
            }

            byte[] signature = sign(crypto, credential.getStreamSigner(), credential, scheme, false);
            Tls13Verifier verifier = verifyCert.createVerifier(scheme);
            verifier.getOutputStream().write(MESSAGE);
            if (!verifier.verifySignature(signature))
            {
                throw new IllegalStateException("native TLS signature (scheme 0x" + Integer.toHexString(scheme)
                    + ") does not verify");
            }

            cell.pass();

            if (e.isChimera())
            {
                label = e.name + " (alternate key)";
                if (altCredential == null)
                {
                    throw new UnsupportedOperationException(
                        "no dual (native + alternate) credential on the JCA crypto stack");
                }
                byte[] altSignature = sign(crypto, altCredential.getAltStreamSigner(), altCredential, altScheme, true);
                Tls13Verifier altVerifier = verifyCert.createAltVerifier(e.altPublicKeyInfo(), altScheme);
                altVerifier.getOutputStream().write(MESSAGE);
                if (altVerifier.verifySignature(altSignature))
                {
                    cell.pass();
                }
                else
                {
                    cell.fail(e.carriesIssuerAltKey ? CAUSE_SDK_ALT_KEY : null, label, "alternate TLS signature (scheme 0x"
                        + Integer.toHexString(altScheme) + ") does not verify under the certificate's "
                        + "subjectAltPublicKeyInfo");
                }
            }
        }
        catch (Throwable t)
        {
            cell.fail(label, t);
        }
    }

    private static byte[] sign(TlsCrypto crypto, TlsStreamSigner streamSigner, TlsCredentialedSigner credential,
        int scheme, boolean alternate)
        throws IOException
    {
        // as TlsUtils.generate13CertificateVerify
        if (streamSigner != null)
        {
            OutputStream output = streamSigner.getOutputStream();
            output.write(MESSAGE);
            return streamSigner.getSignature();
        }

        TlsHash tlsHash = crypto.createHash(SignatureScheme.getCryptoHashAlgorithm(scheme));
        tlsHash.update(MESSAGE, 0, MESSAGE.length);
        byte[] hash = tlsHash.calculateHash();
        return alternate ? credential.generateRawAltSignature(hash) : credential.generateRawSignature(hash);
    }

    private static void probeTrustStore(Report report, File sdkHome, List<X509CertificateHolder> roots)
    {
        Cell cell = report.trustStore;
        List<X509CertificateHolder> pemCerts = new ArrayList<X509CertificateHolder>();
        try
        {
            PemReader reader = new PemReader(new FileReader(new File(sdkHome, "x9pki-trust-store.pem")));
            PemObject pem;
            while ((pem = reader.readPemObject()) != null)
            {
                if (!"CERTIFICATE".equals(pem.getType()))
                {
                    throw new IllegalStateException("unexpected PEM type " + pem.getType());
                }
                X509CertificateHolder holder = new X509CertificateHolder(pem.getContent());
                CertificateFactory.getInstance("X.509", BC).generateCertificate(
                    new ByteArrayInputStream(pem.getContent()));
                pemCerts.add(holder);
            }
            reader.close();
            if (pemCerts.isEmpty())
            {
                throw new IllegalStateException("no certificates");
            }
            cell.pass();
        }
        catch (Throwable t)
        {
            cell.fail("x9pki-trust-store.pem", t);
        }

        File p7b = new File(sdkHome, "x9pki-trust-store.p7b");
        if (p7b.isFile())
        {
            try
            {
                CMSSignedData signedData = new CMSSignedData(java.nio.file.Files.readAllBytes(p7b.toPath()));
                List<Object> p7bCerts = new ArrayList<Object>(signedData.getCertificates().getMatches(null));
                if (p7bCerts.size() != pemCerts.size() || !p7bCerts.containsAll(pemCerts))
                {
                    report.observations.add("x9pki-trust-store.p7b (" + p7bCerts.size()
                        + " certificates) and x9pki-trust-store.pem (" + pemCerts.size()
                        + ") do not hold the same certificate set");
                }
                cell.pass();
            }
            catch (Throwable t)
            {
                cell.fail("x9pki-trust-store.p7b", t);
            }
        }

        // Informational: is the store what the chain directories would lead a user to expect?
        int missing = 0;
        for (Iterator<X509CertificateHolder> it = roots.iterator(); it.hasNext();)
        {
            X509CertificateHolder root = it.next();
            if (!pemCerts.contains(root))
            {
                ++missing;
                report.observations.add("x9pki-trust-store.pem does not contain the x9pki-dev root '"
                    + root.getSubject() + "' (serial " + root.getSerialNumber().toString(16) + ")");
            }
        }
        for (Iterator<X509CertificateHolder> it = pemCerts.iterator(); it.hasNext();)
        {
            X509CertificateHolder cert = it.next();
            if (!roots.contains(cert))
            {
                report.observations.add("x9pki-trust-store.pem holds '" + cert.getSubject() + "' (serial "
                    + cert.getSerialNumber().toString(16) + ", notBefore " + cert.getNotBefore()
                    + "), which is not the root.cer of any x9pki-dev chain");
            }
        }
        report.observations.add("x9pki-trust-store.pem: " + pemCerts.size() + " certificates, "
            + (roots.size() - missing) + " of the " + roots.size() + " x9pki-dev roots present");
    }

    // ---------------------------------------------------------------------------------------------

    private static void validatePath(Entity subject, Entity root)
        throws Exception
    {
        CertificateFactory cf = CertificateFactory.getInstance("X.509", BC);
        CertPath path = cf.generateCertPath(Collections.singletonList(subject.jcaCert));
        PKIXParameters params = new PKIXParameters(Collections.singleton(new TrustAnchor(root.jcaCert, null)));
        params.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX", BC).validate(path, params);
    }

    /**
     * Does the certificate's altSignatureValue verify, under the issuer's alternative key, as a
     * signature over zero bytes? (It should be over the PreTBSCertificate.)
     */
    private static boolean verifiesOverNothing(Entity subject, Entity issuer)
    {
        try
        {
            AltSignatureAlgorithm algorithm = AltSignatureAlgorithm.fromExtensions(subject.holder.getExtensions());
            AltSignatureValue value = AltSignatureValue.fromExtensions(subject.holder.getExtensions());
            SubjectPublicKeyInfo issuerAlt = issuer.altPublicKeyInfo();
            if (algorithm == null || value == null || issuerAlt == null)
            {
                return false;
            }
            Signature verifier = Signature.getInstance(algorithm.getAlgorithm().getAlgorithm().getId(), BC);
            verifier.initVerify(bcPublicKey(issuerAlt));
            return verifier.verify(value.getSignature().getOctets());
        }
        catch (Exception e)
        {
            return false;
        }
    }

    private static boolean hasCause(Throwable t, Class<?> type)
    {
        for (int depth = 0; t != null && depth < 8; ++depth, t = t.getCause())
        {
            if (type.isInstance(t))
            {
                return true;
            }
        }
        return false;
    }

    private static PublicKey bcPublicKey(SubjectPublicKeyInfo info)
        throws IOException
    {
        PublicKey key = BouncyCastleProvider.getPublicKey(info);
        if (key == null)
        {
            throw new IOException("no key factory for public key algorithm " + info.getAlgorithm().getAlgorithm());
        }
        return key;
    }

    private static String jcaSignatureName(SubjectPublicKeyInfo key)
    {
        ASN1ObjectIdentifier oid = key.getAlgorithm().getAlgorithm();
        if (X9ObjectIdentifiers.id_ecPublicKey.equals(oid))
        {
            return "SHA256withECDSA";
        }
        if (PKCSObjectIdentifiers.rsaEncryption.equals(oid))
        {
            return "SHA256withRSA";
        }
        // Ed25519, Ed448, ML-DSA: the key algorithm OID is the signature algorithm OID
        return oid.getId();
    }

    /** The TLS 1.3 signature scheme an end-entity key of this type would sign CertificateVerify with. */
    private static int tlsSignatureScheme(SubjectPublicKeyInfo key)
    {
        ASN1ObjectIdentifier oid = key.getAlgorithm().getAlgorithm();
        if (X9ObjectIdentifiers.id_ecPublicKey.equals(oid))
        {
            Object curve = key.getAlgorithm().getParameters();
            if (SECObjectIdentifiers.secp256r1.equals(curve))
            {
                return SignatureScheme.ecdsa_secp256r1_sha256;
            }
            if (SECObjectIdentifiers.secp384r1.equals(curve))
            {
                return SignatureScheme.ecdsa_secp384r1_sha384;
            }
            if (SECObjectIdentifiers.secp521r1.equals(curve))
            {
                return SignatureScheme.ecdsa_secp521r1_sha512;
            }
            if (TeleTrusTObjectIdentifiers.brainpoolP256r1.equals(curve))
            {
                return SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256;
            }
            if (TeleTrusTObjectIdentifiers.brainpoolP384r1.equals(curve))
            {
                return SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384;
            }
            if (TeleTrusTObjectIdentifiers.brainpoolP512r1.equals(curve))
            {
                return SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512;
            }
            throw new IllegalArgumentException("no TLS 1.3 signature scheme for EC curve " + curve);
        }
        if (PKCSObjectIdentifiers.rsaEncryption.equals(oid))
        {
            return SignatureScheme.rsa_pss_rsae_sha256;
        }
        if (EdECObjectIdentifiers.id_Ed25519.equals(oid))
        {
            return SignatureScheme.ed25519;
        }
        if (EdECObjectIdentifiers.id_Ed448.equals(oid))
        {
            return SignatureScheme.ed448;
        }
        if (NISTObjectIdentifiers.id_ml_dsa_44.equals(oid))
        {
            return SignatureScheme.mldsa44;
        }
        if (NISTObjectIdentifiers.id_ml_dsa_65.equals(oid))
        {
            return SignatureScheme.mldsa65;
        }
        if (NISTObjectIdentifiers.id_ml_dsa_87.equals(oid))
        {
            return SignatureScheme.mldsa87;
        }
        throw new IllegalArgumentException("no TLS 1.3 signature scheme for key algorithm " + oid);
    }

    /** Just enough of a TLS 1.3 context for a credential to be constructed and asked to sign. */
    private static TlsContext tls13Context(final TlsCrypto crypto)
    {
        return (TlsContext)Proxy.newProxyInstance(TlsContext.class.getClassLoader(), new Class[]{ TlsContext.class },
            new InvocationHandler()
            {
                public Object invoke(Object proxy, Method method, Object[] args)
                {
                    String name = method.getName();
                    if ("getCrypto".equals(name))
                    {
                        return crypto;
                    }
                    if ("getServerVersion".equals(name) || "getClientVersion".equals(name))
                    {
                        return ProtocolVersion.TLSv13;
                    }
                    if ("isServer".equals(name))
                    {
                        return Boolean.TRUE;
                    }
                    return null;
                }
            });
    }

    private static Object invoke(Method method, Object[] args)
        throws Throwable
    {
        try
        {
            return method.invoke(null, args);
        }
        catch (InvocationTargetException e)
        {
            throw e.getCause();
        }
    }

    private static PemObject readSinglePem(File file, String expectedType)
        throws IOException
    {
        PemReader reader = new PemReader(new FileReader(file));
        try
        {
            PemObject pem = reader.readPemObject();
            if (pem == null)
            {
                throw new IOException("no PEM object");
            }
            if (expectedType != null && !expectedType.equals(pem.getType()))
            {
                throw new IOException("PEM type is '" + pem.getType() + "', expected '" + expectedType + "'");
            }
            if (reader.readPemObject() != null)
            {
                throw new IOException("more than one PEM object");
            }
            return pem;
        }
        finally
        {
            reader.close();
        }
    }

    private static void collect(File dir, String suffix, List<File> into)
    {
        File[] files = dir.listFiles();
        Arrays.sort(files);
        for (int i = 0; i < files.length; ++i)
        {
            if (files[i].isFile() && files[i].getName().endsWith(suffix))
            {
                into.add(files[i]);
            }
        }
    }

    private static Entity find(List<Entity> entities, String name)
    {
        for (Iterator<Entity> it = entities.iterator(); it.hasNext();)
        {
            Entity e = it.next();
            if (e.name.equals(name))
            {
                return e;
            }
        }
        return null;
    }

    static String describe(Throwable t)
    {
        StringBuilder sb = new StringBuilder();
        int depth = 0;
        while (t != null && depth++ < 4)
        {
            if (sb.length() > 0)
            {
                sb.append(" <- ");
            }
            String name = t.getClass().getName();
            sb.append(name.substring(name.lastIndexOf('.') + 1));
            if (t.getMessage() != null)
            {
                sb.append("(").append(t.getMessage()).append(")");
            }
            t = t.getCause();
        }
        return sb.toString();
    }
}
