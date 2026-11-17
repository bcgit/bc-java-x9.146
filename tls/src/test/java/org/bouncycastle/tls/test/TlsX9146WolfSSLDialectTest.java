package org.bouncycastle.tls.test;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.util.Vector;

import junit.framework.TestCase;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateKeySelection;
import org.bouncycastle.tls.CertificateKeySelectionDialect;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.ExtendedCertificateVerify;
import org.bouncycastle.tls.KeySelection;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientContext;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Properties;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

/**
 * The opt-in wolfSSL dialect of X9.146 Certificate Key Selection ({@link CertificateKeySelectionDialect#wolfssl}).
 * <p>
 * Wire vectors come from wolfSSL v5.9.4-stable (examples/server/server and examples/client/client
 * built by misc/x9146-interop/toolchain, x9pki-sdk chimera bundles), captured on 2026-11-11; see
 * misc/x9146-interop/WOLFSSL-DIVERGENCES.md. The handshakes run BC against BC with both ends in the
 * dialect, asserting the bytes each side puts on the wire, so no wolfSSL is needed here; interop with
 * wolfSSL itself is exercised by the scripts in misc/x9146-interop.
 */
public class TlsX9146WolfSSLDialectTest
    extends TestCase
{
    private static final int WOLFSSL = CertificateKeySelectionDialect.wolfssl;
    private static final int DRAFT = CertificateKeySelectionDialect.draft;

    // --- extension codec ---------------------------------------------------------------------------

    public void testListCodec()
        throws Exception
    {
        // wolfSSL's example client always offers BOTH, ALTERNATIVE, NATIVE: captured ClientHello body.
        byte[] wolfClientHello = Hex.decode("030201");
        int[] list = new int[]{ 3, 2, 1 };

        assertTrue(Arrays.areEqual(wolfClientHello, TlsExtensionsUtils.createCertificateKeySelectionList(list, WOLFSSL)));
        assertTrue(Arrays.areEqual(list, TlsExtensionsUtils.readCertificateKeySelectionList(wolfClientHello, WOLFSSL)));

        // The draft form is unchanged, whichever overload writes it.
        byte[] draft = Hex.decode("0003030201");
        assertTrue(Arrays.areEqual(draft, TlsExtensionsUtils.createCertificateKeySelectionList(list)));
        assertTrue(Arrays.areEqual(draft, TlsExtensionsUtils.createCertificateKeySelectionList(list, DRAFT)));
        assertTrue(Arrays.areEqual(list, TlsExtensionsUtils.readCertificateKeySelectionList(draft, DRAFT)));

        // wolfSSL server's EncryptedExtensions answer: the single selected value.
        assertTrue(Arrays.areEqual(new int[]{ 3 }, TlsExtensionsUtils.readCertificateKeySelectionList(Hex.decode("03"), WOLFSSL)));
    }

    public void testListCodecRejectsWhatWolfSSLRejects()
        throws Exception
    {
        // TLSX_CKS_Parse: length 0 or > 3 -> BUFFER_ERROR; any value but 1/2/3 -> BAD_FUNC_ARG.
        assertReadAlert(Hex.decode(""), AlertDescription.decode_error);
        assertReadAlert(Hex.decode("03020103"), AlertDescription.decode_error);
        assertReadAlert(Hex.decode("0003030201"), AlertDescription.decode_error);    // a draft body
        assertReadAlert(Hex.decode("00"), AlertDescription.illegal_parameter);
        assertReadAlert(Hex.decode("0304"), AlertDescription.illegal_parameter);

        assertCreateFails(new int[0]);
        assertCreateFails(new int[]{ 3, 2, 1, 3 });
        assertCreateFails(new int[]{ 0 });
        assertCreateFails(new int[]{ 3, 4 });
    }

    public void testDraftReadOfWolfSSLBodyIsDecodeError()
        throws Exception
    {
        // A draft endpoint receiving wolfSSL's ClientHello: 0x0302 is read as the length. This used to escape
        // as an EOFException (internal_error) rather than a decode_error.
        try
        {
            TlsExtensionsUtils.readCertificateKeySelectionList(Hex.decode("030201"));
            fail("expected decode_error");
        }
        catch (TlsFatalAlert e)
        {
            assertEquals(AlertDescription.decode_error, e.getAlertDescription());
        }
    }

    // --- hybrid CertificateVerify -------------------------------------------------------------------

    public void testHybridSchemeMapping()
    {
        assertEquals(0xFEA1, ExtendedCertificateVerify.getWolfSSLHybridScheme(SignatureScheme.ecdsa_secp256r1_sha256,
            SignatureScheme.mldsa44));
        assertEquals(0xFEA2, ExtendedCertificateVerify.getWolfSSLHybridScheme(SignatureScheme.rsa_pss_rsae_sha256,
            SignatureScheme.mldsa44));
        assertEquals(0xFEA4, ExtendedCertificateVerify.getWolfSSLHybridScheme(SignatureScheme.ecdsa_secp384r1_sha384,
            SignatureScheme.mldsa65));
        assertEquals(0xFEA6, ExtendedCertificateVerify.getWolfSSLHybridScheme(SignatureScheme.ecdsa_secp521r1_sha512,
            SignatureScheme.mldsa87));
        // wolfSSL sends 0xFEA1 for a brainpool P-256 native key too.
        assertEquals(0xFEA1, ExtendedCertificateVerify.getWolfSSLHybridScheme(
            SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256, SignatureScheme.mldsa44));
        // No wolfSSL code point for Ed25519 + ML-DSA (wolfSSL fails it with ALGO_ID_E as well).
        assertEquals(-1, ExtendedCertificateVerify.getWolfSSLHybridScheme(SignatureScheme.ed25519,
            SignatureScheme.mldsa44));

        int[] components = ExtendedCertificateVerify.getWolfSSLHybridComponents(0xFEA1);
        assertEquals(SignatureScheme.ecdsa_secp256r1_sha256, components[0]);
        assertEquals(SignatureScheme.mldsa44, components[1]);
        assertNull(ExtendedCertificateVerify.getWolfSSLHybridComponents(0xFED1));
    }

    public void testParseCapturedWolfSSLCertificateVerify()
        throws Exception
    {
        TlsClientContext context = runHandshake(new Setup()).client.getClientContext();

        checkCapturedCertificateVerify(context, "cks3-p256-mldsa44-certificateverify.hex",
            SignatureScheme.ecdsa_secp256r1_sha256, -1);
        checkCapturedCertificateVerify(context, "cks3-rsa2048-mldsa44-certificateverify.hex",
            SignatureScheme.rsa_pss_rsae_sha256, 256);
    }

    private void checkCapturedCertificateVerify(TlsClientContext context, String name, int primaryScheme,
        int primaryLength)
        throws Exception
    {
        byte[] encoding = loadHexResource("x9146/wolfssl/" + name);

        ExtendedCertificateVerify cv = ExtendedCertificateVerify.parse(context, new ByteArrayInputStream(encoding),
            WOLFSSL);
        assertEquals(primaryScheme, cv.getPrimaryAlgorithm());
        assertEquals(SignatureScheme.mldsa44, cv.getAltAlgorithm());
        assertEquals(2420, cv.getAltSignature().length);    // ML-DSA-44
        if (primaryLength >= 0)
        {
            assertEquals(primaryLength, cv.getPrimarySignature().length);
        }

        // Re-encoding reproduces wolfSSL's bytes exactly.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cv.encode(out, WOLFSSL);
        assertTrue(Arrays.areEqual(encoding, out.toByteArray()));

        // Trailing data inside the signatures field, or a truncated one, is a decode_error.
        assertParseAlert(context, appendInsideSignatures(encoding), AlertDescription.decode_error);
        assertParseAlert(context, Arrays.copyOf(encoding, encoding.length - 1), -1);
    }

    // --- handshakes, BC <-> BC in the wolfSSL dialect -----------------------------------------------

    public void testHybrid()
        throws Exception
    {
        Result result = runHandshake(new Setup());

        assertNegotiated(result, CertificateKeySelectionType.cks_chimera_hybrid);
        assertEquals("030201", Hex.toHexString(result.server.receivedClientHelloCks));
        assertEquals("03", Hex.toHexString(result.client.receivedEncryptedExtensionsCks));
        // Server Certificate carries no CKS; CertificateVerify is the combined 0xFEA1 form.
        assertEquals("fea1", Hex.toHexString(result.certificateVerify, 0, 2));
    }

    public void testServerOrderDecides()
        throws Exception
    {
        // wolfSSL picks the first value of the SERVER's list the client offered; with the example client's
        // fixed 3,2,1 a client-ordered selection could never reach 2 or 1.
        Setup setup = new Setup();
        setup.serverCks = cks(new int[]{ 2, 1 });
        Result result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_chimera_alternative);
        assertEquals("02", Hex.toHexString(result.client.receivedEncryptedExtensionsCks));
        assertEquals("0904", Hex.toHexString(result.certificateVerify, 0, 2));

        setup.serverCks = cks(new int[]{ 1 });
        result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_chimera_native);
        assertEquals("01", Hex.toHexString(result.client.receivedEncryptedExtensionsCks));
        assertEquals("0403", Hex.toHexString(result.certificateVerify, 0, 2));
    }

    public void testRsaHybrid()
        throws Exception
    {
        Setup setup = new Setup();
        setup.demo = MockX9146TlsServer.HybridExample.mldsa44rsa3072;
        Result result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_chimera_hybrid);
        assertEquals("fea2", Hex.toHexString(result.certificateVerify, 0, 2));
    }

    public void testClientWithoutCksGetsClassic()
        throws Exception
    {
        Setup setup = new Setup();
        setup.clientCks = null;
        Result result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_default);
        assertNull(result.client.receivedEncryptedExtensionsCks);
    }

    public void testServerWithoutCksIgnoresList()
        throws Exception
    {
        // A wolfSSL client always offers CKS; a dialect server with no list of its own (wolfSSL: no alt
        // key) does not answer, and the handshake is classic.
        Setup setup = new Setup();
        setup.serverCks = null;
        Result result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_default);
        assertNull(result.client.receivedEncryptedExtensionsCks);
    }

    public void testMutualAuthUsesServerValue()
        throws Exception
    {
        // No CKS in the CertificateRequest; the value negotiated in EncryptedExtensions also governs the
        // client's CertificateVerify.
        Setup setup = new Setup();
        setup.clientAuth = true;
        Result result = runHandshake(setup);
        assertNegotiated(result, CertificateKeySelectionType.cks_chimera_hybrid);
        assertEquals(CertificateKeySelectionType.cks_chimera_hybrid, result.client.getNegotiatedClientCksCode());
        assertEquals(CertificateKeySelectionType.cks_chimera_hybrid, result.server.getNegotiatedClientCksCode());
    }

    public void testCorruptAlternativeSignatureRejected()
        throws Exception
    {
        // Last byte of the CertificateVerify is inside the ML-DSA signature.
        Setup setup = new Setup();
        setup.corruptOffsetFromEnd = 1;
        assertEquals(AlertDescription.decrypt_error, runExpectFailure(setup));
    }

    public void testCorruptNativeSignatureRejected()
        throws Exception
    {
        // Byte 6 is the first byte of the native (ECDSA) signature: scheme(2) total(2) len(2).
        Setup setup = new Setup();
        setup.corruptOffsetFromStart = 6;
        assertEquals(AlertDescription.decrypt_error, runExpectFailure(setup));
    }

    public void testCorruptAlternativeSignatureRejectedForCks2()
        throws Exception
    {
        Setup setup = new Setup();
        setup.serverCks = cks(new int[]{ 2 });
        setup.corruptOffsetFromEnd = 1;
        assertEquals(AlertDescription.decrypt_error, runExpectFailure(setup));
    }

    public void testDialectMismatchFails()
        throws Exception
    {
        // Both ends must speak the same dialect: a draft server cannot read a wolfSSL ClientHello list.
        Setup setup = new Setup();
        setup.serverDialect = DRAFT;
        assertEquals(AlertDescription.decode_error, runExpectFailure(setup));
    }

    public void testDefaultIsDraftAndPropertySelectsWolfSSL()
    {
        DefaultTlsClient client = new DefaultTlsClient(new BcTlsCrypto())
        {
            public TlsAuthentication getAuthentication()
            {
                return null;
            }
        };
        assertEquals(DRAFT, client.getCertificateKeySelectionDialect());

        System.setProperty(Properties.TLS_X9146_WOLFSSL_DIALECT, "true");
        try
        {
            assertEquals(WOLFSSL, client.getCertificateKeySelectionDialect());
        }
        finally
        {
            System.getProperties().remove(Properties.TLS_X9146_WOLFSSL_DIALECT);
        }
        assertEquals(DRAFT, client.getCertificateKeySelectionDialect());
    }

    // --- harness ------------------------------------------------------------------------------------

    private static final class Setup
    {
        MockX9146TlsServer.HybridExample demo = MockX9146TlsServer.HybridExample.mldsa44p256;
        CertificateKeySelection serverCks = cks(new int[]{ 3, 2, 1 });
        CertificateKeySelection clientCks = cks(new int[]{ 3, 2, 1 });
        int clientDialect = WOLFSSL;
        int serverDialect = WOLFSSL;
        boolean clientAuth;
        int corruptOffsetFromStart = -1;
        int corruptOffsetFromEnd = -1;
    }

    private static final class Result
    {
        MockX9146TlsClient client;
        MockX9146TlsServer server;
        byte[] certificateVerify;
    }

    private static CertificateKeySelection cks(int[] values)
    {
        Vector<KeySelection> ids = new Vector<KeySelection>();
        KeySelection[] all = KeySelection.values();
        for (int i = 0; i < values.length; ++i)
        {
            for (int j = 0; j < all.length; ++j)
            {
                if (all[j].getValue() == values[i])
                {
                    ids.add(all[j]);
                }
            }
        }
        return new CertificateKeySelection(ids);
    }

    /**
     * Client protocol that records (and optionally corrupts) the server's CertificateVerify body.
     */
    private static final class CapturingClientProtocol
        extends TlsClientProtocol
    {
        private final Setup setup;
        byte[] certificateVerify;

        CapturingClientProtocol(InputStream input, OutputStream output, Setup setup)
        {
            super(input, output);
            this.setup = setup;
        }

        protected void receive13ServerCertificateVerify(ByteArrayInputStream buf)
            throws IOException
        {
            byte[] body = Streams.readAll(buf);
            this.certificateVerify = Arrays.clone(body);
            if (setup.corruptOffsetFromStart >= 0)
            {
                body[setup.corruptOffsetFromStart] ^= 0x01;
            }
            if (setup.corruptOffsetFromEnd > 0)
            {
                body[body.length - setup.corruptOffsetFromEnd] ^= 0x01;
            }
            super.receive13ServerCertificateVerify(new ByteArrayInputStream(body));
        }
    }

    private Result runHandshake(Setup setup)
        throws Exception
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        CapturingClientProtocol clientProtocol = new CapturingClientProtocol(clientRead, clientWrite, setup);
        ServerThread serverThread = new ServerThread(new TlsServerProtocol(serverRead, serverWrite), setup);
        serverThread.start();

        MockX9146TlsClient client = newClient(setup);
        clientProtocol.connect(client);

        byte[] data = new byte[100];
        client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = clientProtocol.getOutputStream();
        output.write(data);
        byte[] echo = new byte[data.length];
        assertEquals(data.length, Streams.readFully(clientProtocol.getInputStream(), echo));
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        serverThread.join();
        if (serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", serverThread.failure);
        }

        Result result = new Result();
        result.client = client;
        result.server = serverThread.server;
        result.certificateVerify = clientProtocol.certificateVerify;
        return result;
    }

    private short runExpectFailure(Setup setup)
        throws Exception
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream clientWrite = new PipedOutputStream(serverRead);
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        CapturingClientProtocol clientProtocol = new CapturingClientProtocol(clientRead, clientWrite, setup);
        ServerThread serverThread = new ServerThread(new TlsServerProtocol(serverRead, serverWrite), setup);
        serverThread.start();

        try
        {
            clientProtocol.connect(newClient(setup));
            clientProtocol.close();
            fail("handshake unexpectedly completed");
            return -1;
        }
        catch (TlsFatalAlertReceived e)
        {
            return e.getAlertDescription();
        }
        catch (TlsFatalAlert e)
        {
            return e.getAlertDescription();
        }
        finally
        {
            serverThread.join();
        }
    }

    private static MockX9146TlsClient newClient(Setup setup)
    {
        MockX9146TlsClient client = new MockX9146TlsClient(null);
        client.DEBUG = false;
        client.setCKS(setup.clientCks);
        client.setCertificateKeySelectionDialect(setup.clientDialect);
        return client;
    }

    private static final class ServerThread
        extends Thread
    {
        private final TlsServerProtocol protocol;
        private final Setup setup;
        volatile MockX9146TlsServer server;
        volatile Exception failure;

        ServerThread(TlsServerProtocol protocol, Setup setup)
        {
            this.protocol = protocol;
            this.setup = setup;
        }

        public void run()
        {
            try
            {
                MockX9146TlsServer server = new MockX9146TlsServer();
                this.server = server;
                server.DEBUG = false;
                server.setSelectedHybridTest(setup.demo);
                server.setFixedDualAlgs(true);
                server.setCKS(setup.serverCks);
                server.setCertificateKeySelectionDialect(setup.serverDialect);
                if (setup.clientAuth)
                {
                    server.setRequestClientAuth(cks(new int[]{ 3, 2, 1 }));
                }
                protocol.accept(server);
            }
            catch (Exception e)
            {
                this.failure = e;
                return;
            }

            try
            {
                Streams.pipeAll(protocol.getInputStream(), protocol.getOutputStream());
                protocol.close();
            }
            catch (Exception e)
            {
                // benign PipedStream teardown race, as in TlsX9146ProtocolTest
            }
        }
    }

    // --- helpers ------------------------------------------------------------------------------------

    private static void assertNegotiated(Result result, short expected)
    {
        assertEquals("client", expected, result.client.getNegotiatedCksCode());
        assertEquals("server", expected, result.server.getNegotiatedCksCode());
    }

    private static void assertReadAlert(byte[] body, short alert)
        throws IOException
    {
        try
        {
            TlsExtensionsUtils.readCertificateKeySelectionList(body, WOLFSSL);
            fail("expected alert " + alert + " for " + Hex.toHexString(body));
        }
        catch (TlsFatalAlert e)
        {
            assertEquals(alert, e.getAlertDescription());
        }
    }

    private static void assertCreateFails(int[] list)
        throws IOException
    {
        try
        {
            TlsExtensionsUtils.createCertificateKeySelectionList(list, WOLFSSL);
            fail("expected failure for " + list.length + " values");
        }
        catch (TlsFatalAlert e)
        {
            assertEquals(AlertDescription.internal_error, e.getAlertDescription());
        }
    }

    /**
     * @param alert expected alert, or -1 for "any IOException" (a truncated stream ends in EOF).
     */
    private static void assertParseAlert(TlsClientContext context, byte[] encoding, int alert)
    {
        try
        {
            ExtendedCertificateVerify.parse(context, new ByteArrayInputStream(encoding), WOLFSSL);
            fail("expected parse failure");
        }
        catch (TlsFatalAlert e)
        {
            if (alert >= 0)
            {
                assertEquals(alert, e.getAlertDescription());
            }
        }
        catch (IOException e)
        {
            assertEquals("expected TlsFatalAlert", -1, alert);
        }
    }

    // Grow the outer opaque16 "signatures" field by one byte, so both signatures parse and one byte is left.
    private static byte[] appendInsideSignatures(byte[] encoding)
    {
        byte[] result = Arrays.append(encoding, (byte)0);
        int total = ((encoding[2] & 0xFF) << 8 | (encoding[3] & 0xFF)) + 1;
        result[2] = (byte)(total >>> 8);
        result[3] = (byte)total;
        return result;
    }

    private byte[] loadHexResource(String name)
        throws IOException
    {
        InputStream in = getClass().getResourceAsStream(name);
        assertNotNull("missing resource " + name, in);
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, "US-ASCII"));
        StringBuffer hex = new StringBuffer();
        String line;
        while ((line = reader.readLine()) != null)
        {
            hex.append(line.trim());
        }
        reader.close();
        return Hex.decode(hex.toString());
    }
}
