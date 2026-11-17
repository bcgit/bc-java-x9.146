package org.bouncycastle.tls.test;

import junit.framework.TestCase;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateKeySelection;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.KeySelection;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.io.Streams;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Vector;

public class TlsX9146ProtocolTest
    extends TestCase
{
    short[] CKS_TYPES = new short[]{
        CertificateKeySelectionType.cks_default,
        CertificateKeySelectionType.cks_chimera_native,
        CertificateKeySelectionType.cks_chimera_alternative,
        CertificateKeySelectionType.cks_chimera_hybrid
    };

    MockX9146TlsServer.HybridExample[] DEMOS = new MockX9146TlsServer.HybridExample[]{
        MockX9146TlsServer.HybridExample.mldsa44p256,
        MockX9146TlsServer.HybridExample.mldsa65p384,
        MockX9146TlsServer.HybridExample.mldsa87p521,
        MockX9146TlsServer.HybridExample.mldsa44rsa3072
    };

    public void testAll()
        throws Exception
    {
        for (MockX9146TlsServer.HybridExample demo : DEMOS)
        {
            for (short cks : CKS_TYPES)
            {
                runClientServer(cks, demo,
                    new CertificateKeySelection(new Vector<KeySelection>()
                    {{
                        add(KeySelection.Default);
                        add(KeySelection.Chimera_Native);
                        add(KeySelection.Chimera_Alternative);
                        add(KeySelection.Chimera_Hybrid);
                    }}
                    )
                );
            }
        }
    }

    // Handshake timing benchmark - not named 'test*' so it is not picked up by the AllTests suite;
    // run manually when needed.
    public void manualTest10000()
        throws Exception
    {
        double total = 0;
        int delay_amount = 100;
        short cks_code = CertificateKeySelectionType.cks_default;
        MockX9146TlsServer.HybridExample demo = MockX9146TlsServer.HybridExample.noPQC;
        CertificateKeySelection CKS = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
        }}
        );
        for (int i = 0; i < 10000 + delay_amount; i++)
        {
            PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
            PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
            PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
            PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

            TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
            TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

            ServerThread serverThread = newServerThread(serverProtocol, demo, CKS);
            serverThread.start();

            MockX9146TlsClient client = new MockX9146TlsClient(null, newCrypto());

            client.setCKS(new CertificateKeySelection(new Vector<KeySelection>()
                {{
                    add(KeySelection.Default);
                    add(KeySelection.Chimera_Native);
                    add(KeySelection.Chimera_Alternative);
                    add(KeySelection.Chimera_Hybrid);
                }}
            ));

            long startTime = System.nanoTime();
            clientProtocol.connect(client);

            // NOTE: Because we write-all before we read-any, this length can't be more than the pipe capacity
            int length = 1000;

            byte[] data = new byte[length];
            client.getCrypto().getSecureRandom().nextBytes(data);

            OutputStream output = clientProtocol.getOutputStream();
            output.write(data);

            byte[] echo = new byte[data.length];
            int count = Streams.readFully(clientProtocol.getInputStream(), echo);

            assertEquals(count, data.length);
            assertTrue(Arrays.areEqual(data, echo));

            output.close();

            long endTime = System.nanoTime();
            double durationInNanos = (endTime - startTime) / 1000000.0;
            if (i > delay_amount)
            {
                total += durationInNanos;
            }

            serverThread.join();
        }
        System.out.println(total / 10000.0);
    }

    public void testSingle()
        throws Exception
    {
        runClientServer(CertificateKeySelectionType.cks_chimera_hybrid,
            MockX9146TlsServer.HybridExample.mldsa44p256,
            new CertificateKeySelection(new Vector<KeySelection>()
            {{
                add(KeySelection.Chimera_Hybrid);
                add(KeySelection.Chimera_Alternative);
                add(KeySelection.Chimera_Native);
            }}
            )
        );
    }

    // X9.146 sec. 6.1/8.6/8.7: mutual authentication. The server requests client auth and advertises a
    // KeySelection list in the CertificateRequest; the client authenticates with a chimera credential and
    // signals its used CKS in the client Certificate. Both endpoints must agree on the client-auth CKS,
    // which for a chimera client whose native+alternate algorithms the server both accepts is cks_chimera_hybrid(3)
    // (ExtendedCertificateVerify). Regression guard for the previously-hardcoded cks_default on the verify
    // path (a BC client signing with cks 1/2/3 would otherwise fail against a BC server).
    public void testMutualAuth()
        throws Exception
    {
        // Server offers both the chimera native (ECDSA) and alternate (ML-DSA) algorithms for client auth,
        // so the client's deterministic selection is cks_chimera_hybrid(3) -> ExtendedCertificateVerify.
        runMutualAuth(null, CertificateKeySelectionType.cks_chimera_hybrid);
    }

    public void testMutualAuthAlternate()
        throws Exception
    {
        // Server offers ONLY the alternate (ML-DSA) algorithm for client auth, so the chimera client
        // downgrades to cks_chimera_alternative(2) and signs a single CertificateVerify with the alternate key. This
        // is the regression guard for the verify13CertificateVerifyClient fix: verified against the client's
        // asserted CKS (2 -> alternate key), a hardcoded cks_default(0) would check the ML-DSA signature
        // against the ECDSA native key and fail.
        Vector altOnly = new Vector();
        altOnly.add(SignatureAndHashAlgorithm.DRAFT_mldsa44);
        runMutualAuth(altOnly, CertificateKeySelectionType.cks_chimera_alternative);
    }

    // X9.146 sec. 6.1/11 / RFC 8773 (draft 2026-07-21): Chimera certificate + external PSK negotiates the
    // per-type PSK-hybrid value cks_addpsk_with_chimera_native(7) -- a plain CertificateVerify with the
    // chimera NATIVE key, with the external PSK bound via the key schedule (Figure 2: Chimera + PSK -> 7).
    public void testPskHybrid()
        throws Exception
    {
        CertificateKeySelection pskCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.AddPSK_with_Default);
            add(KeySelection.AddPSK_with_Chimera_Native);
            add(KeySelection.AddPSK_with_Chimera_Alternative);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            pskCks, pskCks).withPskHybrid());

        // The RFC 8773 extension must be negotiated on both endpoints...
        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertTrue("server did not negotiate cert+extern-PSK", result.server.isNegotiatedCertWithExternPSK());

        // ...and the server-authentication CKS must be cks_addpsk_with_chimera_native(7) on both ends.
        assertEquals("unexpected PSK-hybrid CKS (client)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_native, result.client.getNegotiatedCksCode());
        assertEquals("unexpected PSK-hybrid CKS (server)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_native, result.server.getNegotiatedCksCode());
    }

    // X9.146 Fig 3 [19]-[30]: when the client does not advertise cks_addpsk_with_chimera_native(7), the
    // server rewrites to cks_addpsk_with_chimera_alternative(8) and signs the CertificateVerify with the
    // chimera ALTERNATE key, keeping the PSK as the second hybrid component (never downgrading to a
    // certificate-only mode).
    public void testPskHybridRewriteToAlternate()
        throws Exception
    {
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.AddPSK_with_Default);
            add(KeySelection.AddPSK_with_Chimera_Alternative);
        }});
        CertificateKeySelection serverCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.AddPSK_with_Default);
            add(KeySelection.AddPSK_with_Chimera_Native);
            add(KeySelection.AddPSK_with_Chimera_Alternative);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            serverCks, clientCks).withPskHybrid());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertEquals("expected rewrite to cks_addpsk_with_chimera_alternative (client)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative, result.client.getNegotiatedCksCode());
        assertEquals("expected rewrite to cks_addpsk_with_chimera_alternative (server)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative, result.server.getNegotiatedCksCode());
    }

    // X9.146 sec. 6.1/11: Standard certificate + external PSK is the only cks_addpsk_with_default(6) case
    // under the 2026-07-21 draft (Figure 2: Standard + PSK -> 6). The credential is the chimera certificate
    // used as a classic one (native signer only), which sec. 6.1 explicitly permits.
    public void testPskStandard()
        throws Exception
    {
        CertificateKeySelection pskCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.AddPSK_with_Default);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            pskCks, pskCks).withPskHybrid().withStandardOnly());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertTrue("server did not negotiate cert+extern-PSK", result.server.isNegotiatedCertWithExternPSK());
        assertEquals("unexpected Standard+PSK CKS (client)",
            CertificateKeySelectionType.cks_addpsk_with_default, result.client.getNegotiatedCksCode());
        assertEquals("unexpected Standard+PSK CKS (server)",
            CertificateKeySelectionType.cks_addpsk_with_default, result.server.getNegotiatedCksCode());
    }

    // X9.146 selection table: Standard certificate without PSK negotiates cks_default(0), signalled
    // explicitly in the Certificate message when both endpoints advertised the extension.
    public void testStandardNoPsk()
        throws Exception
    {
        CertificateKeySelection cks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Hybrid);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            cks, cks).withStandardOnly());

        assertEquals("unexpected Standard CKS (client)",
            CertificateKeySelectionType.cks_default, result.client.getNegotiatedCksCode());
        assertEquals("unexpected Standard CKS (server)",
            CertificateKeySelectionType.cks_default, result.server.getNegotiatedCksCode());
    }

    // X9.146 Fig 2 [09]-[11] (draft 2026-07-21): PSK-hybrid enabled but the PSK is NOT successfully
    // negotiated (unknown identity) -- the endpoint retains the certificate-only CKS value (Chimera -> 3)
    // instead of the 0707 draft's fatal inappropriate_fallback.
    public void testPskHybridNotNegotiated()
        throws Exception
    {
        CertificateKeySelection cks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
            add(KeySelection.AddPSK_with_Chimera_Native);
            add(KeySelection.AddPSK_with_Chimera_Alternative);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            cks, cks).withPskHybrid().withBadPskIdentity());

        assertFalse("cert+extern-PSK unexpectedly negotiated (client)", result.client.isNegotiatedCertWithExternPSK());
        assertFalse("cert+extern-PSK unexpectedly negotiated (server)", result.server.isNegotiatedCertWithExternPSK());
        assertEquals("expected certificate-only CKS retained (client)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedCksCode());
        assertEquals("expected certificate-only CKS retained (server)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.server.getNegotiatedCksCode());
    }

    // X9.146 sec. 6.3 / 9 (RFC 9763): Related Certificates Pair (CKS 5). The server authenticates with two
    // independent end-entity certificates (Related first, Main second, the Main carrying the
    // RelatedCertificate extension binding the Related by digest) and an ExtendedCertificateVerify whose
    // primary signature is from the Related certificate's key and alternate from the Main's. The client
    // verifies the relation digest and both signatures. Both endpoints must negotiate cks 5.
    public void testRelatedPair()
        throws Exception
    {
        CertificateKeySelection relatedCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Related_Certs_Hybrid);
        }});

        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol,
            MockX9146TlsServer.HybridExample.mldsa44p256, relatedCks);
        serverThread.useRelatedPair = true;
        serverThread.start();

        MockX9146TlsClient client = new MockX9146TlsClient(null, newCrypto());
        client.setUseRelatedPair(true);
        client.setCKS(relatedCks);

        clientProtocol.connect(client);

        int length = 1000;
        byte[] data = new byte[length];
        client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);

        byte[] echo = new byte[data.length];
        int count = Streams.readFully(clientProtocol.getInputStream(), echo);
        assertEquals(count, data.length);
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        serverThread.join();

        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        assertEquals("unexpected Related-pair CKS (client)",
            CertificateKeySelectionType.cks_related_certs_hybrid, client.getNegotiatedCksCode());
        assertEquals("unexpected Related-pair CKS (server)",
            CertificateKeySelectionType.cks_related_certs_hybrid,
            serverThread.server.getNegotiatedCksCode());
    }

    // X9.146 Fig. 3 downgrade: a Chimera server credential negotiates down from cks_chimera_hybrid(3) when the client
    // supports only one of the two algorithms in its CertificateVerify signature_algorithms. Withholding the
    // ML-DSA (alternate) leaves only the native -> cks_chimera_native(1); withholding the ECDSA (native) leaves only
    // the alternate -> cks_chimera_alternative(2). signature_algorithms_cert stays full so the ECDSA-signed server
    // certificate chain still validates. These rows also exercise the WI-12 CKS-aware chain validation
    // (cks 1 skips the alternate-signature check; cks 2 skips the native).
    public void testServerAuthDowngradeToNative()
        throws Exception
    {
        runServerAuthDowngrade(SignatureScheme.DRAFT_mldsa44, CertificateKeySelectionType.cks_chimera_native);
    }

    public void testServerAuthDowngradeToAlternate()
        throws Exception
    {
        runServerAuthDowngrade(SignatureScheme.ecdsa_secp256r1_sha256, CertificateKeySelectionType.cks_chimera_alternative);
    }

    private void runServerAuthDowngrade(int omitCvScheme, short expectedCks)
        throws Exception
    {
        CertificateKeySelection allCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
        }});

        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol,
            MockX9146TlsServer.HybridExample.mldsa44p256, allCks);
        serverThread.fixedDualAlgs = true;
        serverThread.start();

        MockX9146TlsClient client = new MockX9146TlsClient(null, newCrypto());
        client.setCKS(allCks);
        client.setOmitCvScheme(omitCvScheme);

        clientProtocol.connect(client);

        int length = 1000;
        byte[] data = new byte[length];
        client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);

        byte[] echo = new byte[data.length];
        int count = Streams.readFully(clientProtocol.getInputStream(), echo);
        assertEquals(count, data.length);
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        serverThread.join();

        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        assertEquals("downgrade CKS mismatch (client)", expectedCks, client.getNegotiatedCksCode());
        assertEquals("downgrade CKS mismatch (server)", expectedCks, serverThread.server.getNegotiatedCksCode());
    }

    private void runMutualAuth(Vector clientAuthSigAlgs, short expectedClientCks)
        throws Exception
    {
        CertificateKeySelection allCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
        }});

        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol,
            MockX9146TlsServer.HybridExample.mldsa44p256, allCks);
        serverThread.clientAuthCKS = allCks;
        serverThread.clientAuthSigAlgs = clientAuthSigAlgs;
        serverThread.start();

        MockX9146TlsClient client = new MockX9146TlsClient(null, newCrypto());
        client.setCKS(new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
            add(KeySelection.Composite_Hybrid);
            add(KeySelection.Related_Certs_Hybrid);
        }}));

        clientProtocol.connect(client);

        int length = 1000;
        byte[] data = new byte[length];
        client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);

        byte[] echo = new byte[data.length];
        int count = Streams.readFully(clientProtocol.getInputStream(), echo);
        assertEquals(count, data.length);
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        serverThread.join();

        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        // Server authentication CKS is cks_chimera_hybrid(3) in both cases (client advertises + supports both algs).
        assertEquals("server-auth CKS mismatch", CertificateKeySelectionType.cks_chimera_hybrid,
            client.getNegotiatedCksCode());
        assertEquals("server-auth CKS mismatch", CertificateKeySelectionType.cks_chimera_hybrid,
            serverThread.server.getNegotiatedCksCode());

        // Client authentication CKS: both endpoints must agree on the expected value.
        short clientLegOnClient = client.getNegotiatedClientCksCode();
        short clientLegOnServer = serverThread.server.getNegotiatedClientCksCode();
        assertEquals("client and server disagree on client-auth CKS", clientLegOnServer, clientLegOnClient);
        assertEquals("unexpected client-auth CKS", expectedClientCks, clientLegOnClient);
    }

    // X9.146 sec. 9 / Fig 2 (Post-Edits draft): Related Certificates Pair + external PSK negotiates
    // cks_addpsk_with_related_related(10) -- a plain CertificateVerify signed by the RELATED certificate's
    // key (P-256, the credential's primary signer), both chains still carried in the Certificate message
    // (sec. 9.3), relation digest validated, PSK in the key schedule. (The 2026-07-21 text numbered this
    // value 11 and started at 10 = Main key.)
    public void testRelatedPairPsk()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            relatedPskCks(), relatedPskCks()).withRelatedPair().withPskHybrid());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertEquals("cks_addpsk_with_related_related must be 10", 10,
            CertificateKeySelectionType.cks_addpsk_with_related_related);
        assertEquals("unexpected Related+PSK CKS (client)",
            CertificateKeySelectionType.cks_addpsk_with_related_related, result.client.getNegotiatedCksCode());
        assertEquals("unexpected Related+PSK CKS (server)",
            CertificateKeySelectionType.cks_addpsk_with_related_related, result.server.getNegotiatedCksCode());
        assertEquals("CKS 10 must be signed by the Related (P-256) key",
            SignatureScheme.ecdsa_secp256r1_sha256, result.client.getPeerSignatureScheme());
    }

    // X9.146 Fig 3 [35]-[44]: when the peer cannot validate the Related certificate's algorithm (P-256
    // withheld from signature_algorithms), the server rewrites 10 -> cks_addpsk_with_related_main(11)
    // and the MAIN certificate's key (P-384) signs the CertificateVerify instead.
    public void testRelatedPairPskRewriteToMain()
        throws Exception
    {
        Config cfg = config(MockX9146TlsServer.HybridExample.mldsa44p256, relatedPskCks(), relatedPskCks())
            .withRelatedPair().withPskHybrid();
        cfg.omitCvScheme = SignatureScheme.ecdsa_secp256r1_sha256;

        HandshakeResult result = runX9146Handshake(cfg);

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertEquals("cks_addpsk_with_related_main must be 11", 11,
            CertificateKeySelectionType.cks_addpsk_with_related_main);
        assertEquals("expected rewrite to cks_addpsk_with_related_main (client)",
            CertificateKeySelectionType.cks_addpsk_with_related_main, result.client.getNegotiatedCksCode());
        assertEquals("expected rewrite to cks_addpsk_with_related_main (server)",
            CertificateKeySelectionType.cks_addpsk_with_related_main, result.server.getNegotiatedCksCode());
        assertEquals("CKS 11 must be signed by the Main (P-384) key",
            SignatureScheme.ecdsa_secp384r1_sha384, result.client.getPeerSignatureScheme());
    }

    // A Related pair + PSK where the client advertises only 10: withholding the Related algorithm forces the
    // rewrite to 11, which the client did not advertise -- fatal (Fig 3 [41]-[42] unsupported_cks_value,
    // sent as general_error per sec. 6.5).
    public void testRelatedPairPskRewriteNotAdvertised()
        throws Exception
    {
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.AddPSK_with_Related_Related);
        }});
        Config cfg = config(MockX9146TlsServer.HybridExample.mldsa44p256, relatedPskCks(), clientCks)
            .withRelatedPair().withPskHybrid();
        cfg.omitCvScheme = SignatureScheme.ecdsa_secp256r1_sha256;

        short alert = runX9146ExpectClientFatal(cfg);

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // X9.146 sec. 6.5 (Post-Edits draft): QTLS defines no alerts of its own and uses RFC 9846
    // general_error(117) for all its error conditions.
    public void testGeneralErrorAlert()
    {
        assertEquals(117, AlertDescription.general_error);
        assertEquals("general_error(117)", AlertDescription.getText(AlertDescription.general_error));
    }

    // X9.146 sec. 9.5 negative row: a Related pair whose RelatedCertificate digest does not match the
    // presented Related certificate is rejected by the relying party with fatal general_error (earlier
    // drafts' unrelated_certificates; X9.146 sec. 6.5 now uses RFC 9846 general_error).
    public void testRelatedPairUnrelated()
        throws Exception
    {
        CertificateKeySelection cks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Related_Certs_Hybrid);
        }});

        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            cks, cks).withRelatedPair().withCorruptRelation());

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // X9.146 Fig 3 [62]-[69] (draft 2026-07-21): when the peer supports both chimera algorithms but did
    // NOT advertise cks_chimera_hybrid(3), the downgrade follows the PEER's advertised list order --
    // whichever of {2, 1} the peer listed first wins (sec. 6.1: the order indicates preference).
    public void testChimeraDowngradePeerPrefersNative()
        throws Exception
    {
        // Client advertises 1 before 2 (and no 3): Peer_Prioritized(2,1) selects 1.
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), clientCks).withFixedDualAlgs());

        assertEquals("expected peer-preferred downgrade to native (client)",
            CertificateKeySelectionType.cks_chimera_native, result.client.getNegotiatedCksCode());
        assertEquals("expected peer-preferred downgrade to native (server)",
            CertificateKeySelectionType.cks_chimera_native, result.server.getNegotiatedCksCode());
    }

    public void testChimeraDowngradePeerPrefersAlternate()
        throws Exception
    {
        // Client advertises 2 before 1 (and no 3): Peer_Prioritized(2,1) selects 2.
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Native);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), clientCks).withFixedDualAlgs());

        assertEquals("expected peer-preferred downgrade to alternate (client)",
            CertificateKeySelectionType.cks_chimera_alternative, result.client.getNegotiatedCksCode());
        assertEquals("expected peer-preferred downgrade to alternate (server)",
            CertificateKeySelectionType.cks_chimera_alternative, result.server.getNegotiatedCksCode());
    }

    // X9.146 Fig 3 [71]: both chimera algorithms usable but the peer advertised neither 3 nor a
    // single-algorithm fallback value -- fatal unsupported_cks_value (sent as general_error).
    public void testChimeraNoUsableCksValue()
        throws Exception
    {
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
        }});

        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), clientCks).withFixedDualAlgs());

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // Disjoint lists, local-policy side: the client allows only native(1) and the SERVER's own list is
    // {2}, so no value is in both lists although both chimera algorithms are usable. BC aborts (the
    // draft's unsupported_cks_value, sent as general_error) rather than falling back to a classic handshake neither side asked for (the
    // draft is silent on fail-vs-fallback here; raised with the X9 group).
    public void testDisjointListsLocalPolicyFails()
        throws Exception
    {
        CertificateKeySelection serverCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Chimera_Alternative);
        }});
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Chimera_Native);
        }});

        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            serverCks, clientCks).withFixedDualAlgs());

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // Overlapping lists, server-authentication leg. Figures 2/3 consult only the peer's list, so a chimera
    // server whose own list excludes 3 would land on 3 against a client offering {3, 2, 1} and then have
    // to refuse it. BC runs the selection over the intersection of the two lists instead (a value missing
    // locally is treated like one the peer did not advertise), so Figure 3 takes its downgrade branch.
    public void testOverlappingListsServerNativeOnly()
        throws Exception
    {
        runOverlappingServerLeg(new short[]{ CertificateKeySelectionType.cks_chimera_native },
            CertificateKeySelectionType.cks_chimera_native);
    }

    public void testOverlappingListsServerAlternateOnly()
        throws Exception
    {
        runOverlappingServerLeg(new short[]{ CertificateKeySelectionType.cks_chimera_alternative },
            CertificateKeySelectionType.cks_chimera_alternative);
    }

    // Server list {2, 1}, client list {3, 2, 1}: the client's order decides between the two shared values.
    public void testOverlappingListsServerAlternateAndNative()
        throws Exception
    {
        runOverlappingServerLeg(new short[]{ CertificateKeySelectionType.cks_chimera_alternative,
            CertificateKeySelectionType.cks_chimera_native }, CertificateKeySelectionType.cks_chimera_alternative);
    }

    // The same three cases on the client-authentication leg: the server's CertificateRequest offers
    // {3, 2, 1}, the chimera client's own list excludes 3.
    public void testOverlappingListsClientNativeOnly()
        throws Exception
    {
        runOverlappingClientLeg(new short[]{ CertificateKeySelectionType.cks_chimera_native },
            CertificateKeySelectionType.cks_chimera_native);
    }

    public void testOverlappingListsClientAlternateOnly()
        throws Exception
    {
        runOverlappingClientLeg(new short[]{ CertificateKeySelectionType.cks_chimera_alternative },
            CertificateKeySelectionType.cks_chimera_alternative);
    }

    public void testOverlappingListsClientAlternateAndNative()
        throws Exception
    {
        runOverlappingClientLeg(new short[]{ CertificateKeySelectionType.cks_chimera_alternative,
            CertificateKeySelectionType.cks_chimera_native }, CertificateKeySelectionType.cks_chimera_alternative);
    }

    // PSK hybrid, same rule (editor item ED-9): the client offers 7 and 8, the chimera server's own list
    // has 8 but not 7, so the server rewrites 7 -> 8 exactly as if the client had not advertised 7.
    public void testPskHybridRewriteWhenLocalListExcludesNative()
        throws Exception
    {
        CertificateKeySelection clientCks = cksOf(new short[]{ CertificateKeySelectionType.cks_default,
            CertificateKeySelectionType.cks_addpsk_with_default,
            CertificateKeySelectionType.cks_addpsk_with_chimera_native,
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative });
        CertificateKeySelection serverCks = cksOf(new short[]{ CertificateKeySelectionType.cks_default,
            CertificateKeySelectionType.cks_addpsk_with_default,
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative });

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            serverCks, clientCks).withPskHybrid());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertEquals("expected rewrite to cks_addpsk_with_chimera_alternative (client)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative, result.client.getNegotiatedCksCode());
        assertEquals("expected rewrite to cks_addpsk_with_chimera_alternative (server)",
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative, result.server.getNegotiatedCksCode());
    }

    // ...and the rewritten value must itself be in both lists: the client offers 7 and 8, the server's own
    // list has neither, so there is nothing to rewrite to and the handshake aborts (a negotiated PSK
    // hybrid is never downgraded to a certificate-only mode).
    public void testPskHybridNoRewriteTargetInLocalListFails()
        throws Exception
    {
        CertificateKeySelection clientCks = cksOf(new short[]{ CertificateKeySelectionType.cks_default,
            CertificateKeySelectionType.cks_chimera_hybrid,
            CertificateKeySelectionType.cks_addpsk_with_chimera_native,
            CertificateKeySelectionType.cks_addpsk_with_chimera_alternative });
        CertificateKeySelection serverCks = cksOf(new short[]{ CertificateKeySelectionType.cks_default,
            CertificateKeySelectionType.cks_chimera_hybrid });

        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            serverCks, clientCks).withPskHybrid());

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // Related pair + PSK: the server's own list has 11 but not 10, so 10 -> 11 is taken on the local list
    // and the Main certificate's key (P-384) signs.
    public void testRelatedPairPskRewriteWhenLocalListExcludesRelated()
        throws Exception
    {
        CertificateKeySelection serverCks = cksOf(new short[]{ CertificateKeySelectionType.cks_default,
            CertificateKeySelectionType.cks_related_certs_hybrid,
            CertificateKeySelectionType.cks_addpsk_with_related_main });

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            serverCks, relatedPskCks()).withRelatedPair().withPskHybrid());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertEquals("expected rewrite to cks_addpsk_with_related_main (client)",
            CertificateKeySelectionType.cks_addpsk_with_related_main, result.client.getNegotiatedCksCode());
        assertEquals("expected rewrite to cks_addpsk_with_related_main (server)",
            CertificateKeySelectionType.cks_addpsk_with_related_main, result.server.getNegotiatedCksCode());
        assertEquals("CKS 11 must be signed by the Main (P-384) key",
            SignatureScheme.ecdsa_secp384r1_sha384, result.client.getPeerSignatureScheme());
    }

    private void runOverlappingServerLeg(short[] serverList, short expectedCks)
        throws Exception
    {
        CertificateKeySelection clientCks = cksOf(new short[]{ CertificateKeySelectionType.cks_chimera_hybrid,
            CertificateKeySelectionType.cks_chimera_alternative, CertificateKeySelectionType.cks_chimera_native });

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            cksOf(serverList), clientCks).withFixedDualAlgs());

        assertEquals("server-auth CKS (client)", expectedCks, result.client.getNegotiatedCksCode());
        assertEquals("server-auth CKS (server)", expectedCks, result.server.getNegotiatedCksCode());
    }

    private void runOverlappingClientLeg(short[] clientList, short expectedCks)
        throws Exception
    {
        CertificateKeySelection requestCks = cksOf(new short[]{ CertificateKeySelectionType.cks_chimera_hybrid,
            CertificateKeySelectionType.cks_chimera_alternative, CertificateKeySelectionType.cks_chimera_native });

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), cksOf(clientList)).withClientAuth(requestCks));

        assertEquals("client-auth CKS (client)", expectedCks, result.client.getNegotiatedClientCksCode());
        assertEquals("client-auth CKS (server)", expectedCks, result.server.getNegotiatedClientCksCode());
    }

    private static CertificateKeySelection cksOf(short[] codes)
    {
        Vector<KeySelection> list = new Vector<KeySelection>();
        for (int i = 0; i < codes.length; ++i)
        {
            KeySelection[] all = KeySelection.values();
            for (int j = 0; j < all.length; ++j)
            {
                if (all[j].getValue() == codes[i])
                {
                    list.add(all[j]);
                }
            }
        }
        return new CertificateKeySelection(list);
    }

    // X9.146 Fig 2 [37]-[39]: a setup value outside {3, 7, 10} (here cks_default(0), Standard credential)
    // MUST be advertised by the peer -- a client list without 0 is a fatal unsupported_cks_value (general_error) at setup.
    public void testStandardSetupGate()
        throws Exception
    {
        CertificateKeySelection clientCks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
        }});

        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), clientCks).withStandardOnly());

        assertEquals("expected general_error", AlertDescription.general_error, alert);
    }

    // Backward compatibility (sec. 5 Introduction): a client that sends no CKS extension gets a classic
    // RFC 8446 handshake -- no alert, no CKS extension in the Certificate message (code stays 0).
    public void testNoCksExtensionClassic()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), null));

        assertEquals("expected classic handshake (client)",
            CertificateKeySelectionType.cks_default, result.client.getNegotiatedCksCode());
        assertEquals("expected classic handshake (server)",
            CertificateKeySelectionType.cks_default, result.server.getNegotiatedCksCode());
    }

    // X9.146 sec. 10 / draft-reddy-tls-composite-mldsa: a server with a composite
    // (ML-DSA-44 + ECDSA-P256-SHA256) certificate negotiates cks_composite_hybrid(4) -- a single
    // CertificateVerify whose signature is the whole composite (both components), verified against the
    // composite SubjectPublicKeyInfo. Runs on JcaTlsCrypto: the composite sign/verify bridge is JCA-only.
    public void testComposite()
        throws Exception
    {
        CertificateKeySelection cks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Composite_Hybrid);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.composite,
            cks, cks).withComposite());

        assertEquals("unexpected Composite CKS (client)",
            CertificateKeySelectionType.cks_composite_hybrid, result.client.getNegotiatedCksCode());
        assertEquals("unexpected Composite CKS (server)",
            CertificateKeySelectionType.cks_composite_hybrid, result.server.getNegotiatedCksCode());
    }

    // X9.146 Fig 2 [17]-[19]: Composite certificate + external PSK negotiates
    // cks_addpsk_with_composite(9) -- the composite CertificateVerify plus the PSK in the early secret,
    // the draft's three-way hybrid (PSK + both composite components).
    public void testCompositePsk()
        throws Exception
    {
        CertificateKeySelection cks = new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Composite_Hybrid);
            add(KeySelection.AddPSK_with_Default);
            add(KeySelection.AddPSK_with_Composite);
        }});

        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.composite,
            cks, cks).withComposite().withPskHybrid());

        assertTrue("client did not negotiate cert+extern-PSK", result.client.isNegotiatedCertWithExternPSK());
        assertTrue("server did not negotiate cert+extern-PSK", result.server.isNegotiatedCertWithExternPSK());
        assertEquals("unexpected Composite+PSK CKS (client)",
            CertificateKeySelectionType.cks_addpsk_with_composite, result.client.getNegotiatedCksCode());
        assertEquals("unexpected Composite+PSK CKS (server)",
            CertificateKeySelectionType.cks_addpsk_with_composite, result.server.getNegotiatedCksCode());
    }

    // X9.146 sec. 8.6 / draft-truskovsky sec. 4.2: a three-certificate chimera chain (root ->
    // intermediate -> EE) with CKS 3 -- every link's native AND alternate signature is verified with the
    // issuer's corresponding key (the static fixtures only ever exercise a single EE->CA link).
    public void testChimeraChainWithIntermediate()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks()).withChimeraChain(X9146ChimeraChainUtil.Variant.FULL));

        assertEquals("unexpected chain CKS (client)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedCksCode());
        assertEquals("unexpected chain CKS (server)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.server.getNegotiatedCksCode());
    }

    // A CLASSICAL intermediate inside a hybrid chain: no link carries an alternate signature, so the
    // alternate chain pass must skip each link (per-link extension guard, the pre-2026 NPE) while the
    // end-entity's own alternate key still signs the ExtendedCertificateVerify (CKS 3).
    public void testChimeraChainClassicalIntermediate()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks())
            .withChimeraChain(X9146ChimeraChainUtil.Variant.CLASSICAL_INTERMEDIATE));

        assertEquals("unexpected chain CKS (client)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedCksCode());
        assertEquals("unexpected chain CKS (server)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.server.getNegotiatedCksCode());
    }

    // Negative row: the EE's altSignatureValue is made by a rogue key. Under CKS 3 the relying party
    // verifies the alternate chain signatures and MUST reject with fatal bad_certificate.
    public void testChimeraChainBadAltSignature()
        throws Exception
    {
        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks())
            .withChimeraChain(X9146ChimeraChainUtil.Variant.BAD_ALT_SIGNATURE));

        assertEquals("expected bad_certificate", AlertDescription.bad_certificate, alert);
    }

    // CKS-semantics row (sec. 6.1: chimera_native "alternate extensions are ignored"): the SAME rogue
    // alternate chain signature is ignored when the negotiated CKS is native-only -- withholding ML-DSA
    // from the client's CV signature_algorithms downgrades to cks_chimera_native(1) and the handshake
    // must complete.
    public void testChimeraChainBadAltIgnoredForNativeOnly()
        throws Exception
    {
        Config cfg = config(MockX9146TlsServer.HybridExample.mldsa44p256, fullChimeraCks(), fullChimeraCks())
            .withChimeraChain(X9146ChimeraChainUtil.Variant.BAD_ALT_SIGNATURE);
        cfg.omitCvScheme = SignatureScheme.DRAFT_mldsa44;

        HandshakeResult result = runX9146Handshake(cfg);

        assertEquals("expected native-only downgrade (client)",
            CertificateKeySelectionType.cks_chimera_native, result.client.getNegotiatedCksCode());
        assertEquals("expected native-only downgrade (server)",
            CertificateKeySelectionType.cks_chimera_native, result.server.getNegotiatedCksCode());
    }

    // The chain a real PKI issues (and the shape of every x9pki-sdk trust chain): the CA certificates
    // assert KeyUsage keyCertSign|cRLSign and NOT digitalSignature. The per-link checks verify
    // certificate signatures, so under CKS 3 (native AND alternate pass) the handshake must complete --
    // it used to fail with certificate_unknown "KeyUsage does not allow digital signatures", because the
    // issuer's verifiers were obtained through the end-entity CertificateVerify path.
    public void testChimeraChainCAKeyUsage()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks()).withChimeraChain(X9146ChimeraChainUtil.Variant.CA_KEY_USAGE));

        assertEquals("unexpected chain CKS (client)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedCksCode());
        assertEquals("unexpected chain CKS (server)",
            CertificateKeySelectionType.cks_chimera_hybrid, result.server.getNegotiatedCksCode());
    }

    // The same chain on the client-authentication leg, where the SERVER runs the per-link checks.
    public void testMutualAuthChimeraChainCAKeyUsage()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks())
            .withClientAuth(fullChimeraCks())
            .withClientChain(X9146ChimeraChainUtil.Variant.CA_KEY_USAGE));

        assertEquals("unexpected client-auth CKS",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedClientCksCode());
    }

    // Negative row for the above (RFC 5280 sec. 4.2.1.3): an issuer whose KeyUsage is present but does
    // not assert keyCertSign cannot have signed the certificate below it; fatal bad_certificate.
    public void testChimeraChainIssuerWithoutKeyCertSign()
        throws Exception
    {
        short alert = runX9146ExpectClientFatal(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks())
            .withChimeraChain(X9146ChimeraChainUtil.Variant.ISSUER_WITHOUT_KEY_CERT_SIGN));

        assertEquals("expected bad_certificate", AlertDescription.bad_certificate, alert);
    }

    // Symmetric (client-authentication) leg: the CLIENT authenticates with a three-certificate chimera
    // chain and the SERVER runs the same per-link chain checks, governed by the client-auth CKS. Also
    // exercises a multi-entry client Certificate message on the wire.
    public void testMutualAuthChimeraChain()
        throws Exception
    {
        HandshakeResult result = runX9146Handshake(config(MockX9146TlsServer.HybridExample.mldsa44p256,
            fullChimeraCks(), fullChimeraCks())
            .withClientAuth(fullChimeraCks())
            .withClientChain(X9146ChimeraChainUtil.Variant.FULL));

        assertEquals("client-auth CKS mismatch across peers",
            result.server.getNegotiatedClientCksCode(), result.client.getNegotiatedClientCksCode());
        assertEquals("unexpected client-auth CKS",
            CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedClientCksCode());
    }

    // Symmetric negative: a rogue alternate chain signature in the CLIENT's chain must be rejected by
    // the SERVER (fatal bad_certificate) under client-auth CKS 3. This is the regression guard for both
    // the client-side chimera chain checks and the clientCksCode-before-notifyClientCertificate
    // protocol ordering -- with either missing, the server accepts the bogus chain.
    // NOTE the TLS 1.3 flow: the client's handshake completes when it sends its own Finished, BEFORE
    // the server processes the client Certificate -- so the rejection is asserted on the server thread,
    // not on the client's connect().
    public void testMutualAuthBadClientAltChain()
        throws Exception
    {
        Config cfg = config(MockX9146TlsServer.HybridExample.mldsa44p256, fullChimeraCks(), fullChimeraCks())
            .withClientAuth(fullChimeraCks())
            .withClientChain(X9146ChimeraChainUtil.Variant.BAD_ALT_SIGNATURE);

        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol, cfg);
        serverThread.start();

        MockX9146TlsClient client = newClient(cfg);
        clientProtocol.connect(client);

        // Close BEFORE joining: if a regression makes the server accept the bogus chain, its echo loop
        // blocks on client input -- the close_notify unblocks it so the assertion below can fail
        // normally instead of deadlocking. When the server rejected (the expected case), the pipe is
        // already broken and the close is best-effort.
        try
        {
            clientProtocol.close();
        }
        catch (Exception e)
        {
            // Ignored -- see above.
        }

        serverThread.join();

        assertTrue("server should have rejected the client chain",
            serverThread.failure instanceof TlsFatalAlert);
        assertEquals("expected bad_certificate", AlertDescription.bad_certificate,
            ((TlsFatalAlert)serverThread.failure).getAlertDescription());
    }

    // ---- X9.146 handshake harness ----

    private static CertificateKeySelection fullChimeraCks()
    {
        return new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
        }});
    }

    private static CertificateKeySelection relatedPskCks()
    {
        return new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Related_Certs_Hybrid);
            add(KeySelection.AddPSK_with_Related_Related);
            add(KeySelection.AddPSK_with_Related_Main);
        }});
    }

    private static Config config(MockX9146TlsServer.HybridExample demo, CertificateKeySelection serverCks,
        CertificateKeySelection clientCks)
    {
        Config cfg = new Config();
        cfg.demo = demo;
        cfg.serverCks = serverCks;
        cfg.clientCks = clientCks;
        return cfg;
    }

    private static final class Config
    {
        MockX9146TlsServer.HybridExample demo;
        CertificateKeySelection serverCks;
        // null = the client sends no certificate_key_selection extension.
        CertificateKeySelection clientCks;
        boolean pskHybrid;
        boolean badPskIdentity;
        boolean relatedPair;
        boolean corruptRelation;
        boolean standardOnly;
        boolean fixedDualAlgs;
        // Composite server credential: runs both endpoints on JcaTlsCrypto (the composite sign/verify
        // bridge is JCA-only) and has the client advertise + trust the composite scheme/fixture.
        boolean composite;
        // Non-null: the server authenticates with a runtime three-certificate chimera chain of this
        // variant, and the client validates the received chain directly.
        X9146ChimeraChainUtil.Variant chimeraChain;
        // Non-null: the server requests client authentication advertising this KeySelection list.
        CertificateKeySelection clientAuthCks;
        // Non-null: the client authenticates with a runtime three-certificate chimera chain of this
        // variant, and the server validates the received client chain directly.
        X9146ChimeraChainUtil.Variant clientChain;
        int omitCvScheme = -1;

        Config withPskHybrid()
        {
            this.pskHybrid = true;
            return this;
        }

        Config withComposite()
        {
            this.composite = true;
            return this;
        }

        Config withChimeraChain(X9146ChimeraChainUtil.Variant variant)
        {
            this.chimeraChain = variant;
            return this;
        }

        Config withClientAuth(CertificateKeySelection cks)
        {
            this.clientAuthCks = cks;
            return this;
        }

        Config withClientChain(X9146ChimeraChainUtil.Variant variant)
        {
            this.clientChain = variant;
            return this;
        }

        Config withBadPskIdentity()
        {
            this.badPskIdentity = true;
            return this;
        }

        Config withRelatedPair()
        {
            this.relatedPair = true;
            return this;
        }

        Config withCorruptRelation()
        {
            this.corruptRelation = true;
            return this;
        }

        Config withStandardOnly()
        {
            this.standardOnly = true;
            return this;
        }

        Config withFixedDualAlgs()
        {
            this.fixedDualAlgs = true;
            return this;
        }
    }

    private static final class HandshakeResult
    {
        MockX9146TlsClient client;
        MockX9146TlsServer server;
    }

    private HandshakeResult runX9146Handshake(Config cfg)
        throws Exception
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol, cfg);
        serverThread.start();

        MockX9146TlsClient client = newClient(cfg);

        clientProtocol.connect(client);

        int length = 1000;
        byte[] data = new byte[length];
        client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);

        byte[] echo = new byte[data.length];
        int count = Streams.readFully(clientProtocol.getInputStream(), echo);
        assertEquals(count, data.length);
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        serverThread.join();

        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        HandshakeResult result = new HandshakeResult();
        result.client = client;
        result.server = serverThread.server;
        return result;
    }

    /**
     * Run a handshake that must FAIL with a fatal alert observed on the client side -- either received
     * from the server ({@link TlsFatalAlertReceived}) or raised locally by the client's own validation
     * ({@link TlsFatalAlert}). Returns the alert description for the caller to assert on.
     */
    private short runX9146ExpectClientFatal(Config cfg)
        throws Exception
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol, cfg);
        serverThread.start();

        MockX9146TlsClient client = newClient(cfg);

        short alertDescription;
        try
        {
            clientProtocol.connect(client);
            // Close before failing: the server thread is now in its echo loop and the join in the
            // finally block would otherwise wait forever, hanging the suite instead of failing it.
            clientProtocol.close();
            fail("handshake unexpectedly completed");
            return -1;    // unreachable
        }
        catch (TlsFatalAlertReceived e)
        {
            alertDescription = e.getAlertDescription();
        }
        catch (TlsFatalAlert e)
        {
            alertDescription = e.getAlertDescription();
        }
        catch (IOException e)
        {
            // The server aborted and closed its end of the pipe while the client was still writing
            // (e.g. its ChangeCipherSpec), so the client sees "Pipe closed" before it reads the alert.
            // The alert is then the one the server raised.
            serverThread.join();
            if (!(serverThread.failure instanceof TlsFatalAlert))
            {
                throw e;
            }
            alertDescription = ((TlsFatalAlert)serverThread.failure).getAlertDescription();
        }
        finally
        {
            serverThread.join();
        }
        return alertDescription;
    }

    private ServerThread newServerThread(TlsServerProtocol serverProtocol,
        MockX9146TlsServer.HybridExample hybridExample, CertificateKeySelection cks)
    {
        ServerThread serverThread = new ServerThread(serverProtocol, hybridExample, cks);
        serverThread.crypto = newCrypto();
        return serverThread;
    }

    private ServerThread newServerThread(TlsServerProtocol serverProtocol, Config cfg)
    {
        ServerThread serverThread = newServerThread(serverProtocol, cfg.demo, cfg.serverCks);
        serverThread.usePskHybrid = cfg.pskHybrid;
        serverThread.useRelatedPair = cfg.relatedPair;
        serverThread.corruptRelation = cfg.corruptRelation;
        serverThread.standardOnly = cfg.standardOnly;
        serverThread.fixedDualAlgs = cfg.fixedDualAlgs;
        serverThread.chimeraChainVariant = cfg.chimeraChain;
        serverThread.clientAuthCKS = cfg.clientAuthCks;
        serverThread.trustReceivedClientChain = (cfg.clientChain != null);
        if (cfg.composite)
        {
            serverThread.crypto = newJcaCrypto();
        }
        return serverThread;
    }

    private MockX9146TlsClient newClient(Config cfg)
    {
        MockX9146TlsClient client = cfg.composite
            ? new MockX9146TlsClient(null, newJcaCrypto())
            : new MockX9146TlsClient(null, newCrypto());
        client.setCKS(cfg.clientCks);
        if (cfg.composite)
        {
            client.setUseComposite(true);
        }
        if (cfg.pskHybrid)
        {
            client.setUsePskHybrid(true);
        }
        if (cfg.badPskIdentity)
        {
            client.setBadPskIdentity(true);
        }
        if (cfg.relatedPair)
        {
            client.setUseRelatedPair(true);
        }
        if (cfg.omitCvScheme >= 0)
        {
            client.setOmitCvScheme(cfg.omitCvScheme);
        }
        if (cfg.chimeraChain != null)
        {
            client.setTrustReceivedChain(true);
        }
        if (cfg.clientChain != null)
        {
            client.setClientChainVariant(cfg.clientChain);
        }
        return client;
    }

    /**
     * The crypto backend both endpoints run on: the lightweight {@link BcTlsCrypto} here, the JCA one in
     * {@link JcaTlsX9146ProtocolTest}. (The composite rows always run on the JCA backend.)
     */
    protected TlsCrypto newCrypto()
    {
        return new BcTlsCrypto();
    }

    static TlsCrypto newJcaCrypto()
    {
        // BC's composite-signature SPI resolves its component algorithms by the "BC" provider name, so
        // the provider must be registered (not merely passed as an instance).
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
        return new JcaTlsCryptoProvider().setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .create(new SecureRandom());
    }

    public void runClientServer(short cks_code, MockX9146TlsServer.HybridExample demo, CertificateKeySelection serverCKS)
        throws Exception
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        TlsClientProtocol clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new TlsServerProtocol(serverRead, serverWrite);

        ServerThread serverThread = newServerThread(serverProtocol, demo, serverCKS);
        serverThread.start();

        MockX9146TlsClient client = new MockX9146TlsClient(null, newCrypto());

        client.setCKS(new CertificateKeySelection(new Vector<KeySelection>()
        {{
            add(KeySelection.Default);
            add(KeySelection.Chimera_Native);
            add(KeySelection.Chimera_Alternative);
            add(KeySelection.Chimera_Hybrid);
            add(KeySelection.Composite_Hybrid);
            add(KeySelection.Related_Certs_Hybrid);
        }}
        ));

        clientProtocol.connect(client);

        // NOTE: Because we write-all before we read-any, this length can't be more than the pipe capacity
        int length = 1000;

        byte[] data = new byte[length];
        client.getCrypto().getSecureRandom().nextBytes(data);

        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);

        byte[] echo = new byte[data.length];
        int count = Streams.readFully(clientProtocol.getInputStream(), echo);

        assertEquals(count, data.length);
        assertTrue(Arrays.areEqual(data, echo));

        output.close();

        serverThread.join();

        // Surface a server-side handshake failure (the thread otherwise swallows it) so fatal-alert
        // regressions are assertable rather than silently passing.
        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        /*
         * X9.146: both endpoints must agree on the negotiated CKS value, and for these chimera
         * credentials with a client that advertises all KeySelection values and supports both the
         * native and alternate signature algorithms the deterministic selection (draft Figure 3) is
         * cks_chimera_hybrid(3) -> ExtendedCertificateVerify. Asserting the value locks in the selection so a
         * regression in the CKS negotiation is caught rather than passing silently.
         */
        short clientCks = client.getNegotiatedCksCode();
        short serverCks = serverThread.server.getNegotiatedCksCode();
        assertEquals("client and server negotiated different CKS values", serverCks, clientCks);
        assertEquals("unexpected negotiated CKS", CertificateKeySelectionType.cks_chimera_hybrid, clientCks);
    }

    static class ServerThread
        extends Thread
    {
        private final TlsServerProtocol serverProtocol;
        private final MockX9146TlsServer.HybridExample hybridExample;
        private final CertificateKeySelection CKS;
        // When non-null, the server requests client authentication advertising this KeySelection list.
        CertificateKeySelection clientAuthCKS;
        // Optional override of the signature algorithms the server offers for client authentication.
        Vector clientAuthSigAlgs;
        // When true, the server accepts an external PSK (RFC 8773 / X9.146 addpsk cert+PSK hybrids).
        boolean usePskHybrid;
        // When true, the server authenticates with a Related Certificates Pair credential (X9.146 CKS 5/10/11).
        boolean useRelatedPair;
        // When true, the Related pair's RelatedCertificate digest is corrupted (sec. 9.5 negative row).
        boolean corruptRelation;
        // When true, the server's chimera credential loads with fixed native/alternate schemes (downgrade tests).
        boolean fixedDualAlgs;
        // When true, the server authenticates with a Standard (single-signer) credential (CKS 0 / 6 rows).
        boolean standardOnly;
        // Non-null: the server authenticates with a runtime three-certificate chimera chain.
        X9146ChimeraChainUtil.Variant chimeraChainVariant;
        // When true, the server validates the received client chain directly (runtime client chains).
        boolean trustReceivedClientChain;
        // Non-null: construct the server on this crypto instead of the default BcTlsCrypto.
        TlsCrypto crypto;
        volatile MockX9146TlsServer server;
        volatile Exception failure;

        ServerThread(TlsServerProtocol serverProtocol, MockX9146TlsServer.HybridExample hybridExample, CertificateKeySelection CKS)
        {
            this.serverProtocol = serverProtocol;
            this.hybridExample = hybridExample;
            this.CKS = CKS;
        }

        public void run()
        {
            try
            {
                MockX9146TlsServer server =
                    (crypto != null) ? new MockX9146TlsServer(crypto) : new MockX9146TlsServer();
                this.server = server;
                server.setSelectedHybridTest(hybridExample);
                server.setCKS(CKS);
                if (usePskHybrid)
                {
                    server.setUsePskHybrid(true);
                }
                if (useRelatedPair)
                {
                    server.setUseRelatedPair(true);
                }
                if (corruptRelation)
                {
                    server.setCorruptRelation(true);
                }
                if (fixedDualAlgs)
                {
                    server.setFixedDualAlgs(true);
                }
                if (standardOnly)
                {
                    server.setStandardOnly(true);
                }
                if (chimeraChainVariant != null)
                {
                    server.setChimeraChainVariant(chimeraChainVariant);
                }
                if (trustReceivedClientChain)
                {
                    server.setTrustReceivedClientChain(true);
                }
                if (clientAuthCKS != null)
                {
                    server.setRequestClientAuth(clientAuthCKS);
                    if (clientAuthSigAlgs != null)
                    {
                        server.setClientAuthSigAlgs(clientAuthSigAlgs);
                    }
                }
                serverProtocol.accept(server);
            }
            catch (Exception e)
            {
                // A genuine server-side handshake failure -- surface it (runClientServer rethrows).
                this.failure = e;
                return;
            }

            try
            {
                Streams.pipeAll(serverProtocol.getInputStream(), serverProtocol.getOutputStream());
                serverProtocol.close();
            }
            catch (Exception e)
            {
                // Post-handshake echo/teardown over the PipedStream harness races the client's close()
                // (e.g. "Pipe closed" when writing the close_notify); this is a benign teardown artifact,
                // not a handshake failure, and is ignored here as in the other TLS protocol tests.
            }
        }
    }
}
