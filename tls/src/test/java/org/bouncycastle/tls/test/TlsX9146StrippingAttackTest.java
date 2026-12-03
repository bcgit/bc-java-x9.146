package org.bouncycastle.tls.test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.util.Hashtable;
import java.util.Vector;

import junit.framework.TestCase;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.CertificateKeySelection;
import org.bouncycastle.tls.CertificateKeySelectionType;
import org.bouncycastle.tls.DigitallySigned;
import org.bouncycastle.tls.ExtendedCertificateVerify;
import org.bouncycastle.tls.KeySelection;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsExtensionsUtils;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.io.Streams;

/**
 * X9.146 ballot comment #10 (X9F5/26 LB #3): the concatenation combiner behind
 * {@code chimera_hybrid(3)} / {@code related_certs_hybrid(5)} is separable -- each half of an
 * ExtendedCertificateVerify is an ordinary signature over the same TLS 1.3 CertificateVerify content
 * ({@code 0x20 * 64 || context || 0x00 || Transcript-Hash}) a single-signature CertificateVerify uses.
 * These tests play the attacker against a BC client whose policy excludes classical-only
 * authentication, and check whether stripping, splicing or relabelling a component gets a session
 * established.
 * <p>
 * Attacker models:
 * <ul>
 * <li><b>On-path, no key-exchange break</b>: can rewrite only the cleartext ClientHello / ServerHello.
 * Modelled by a proxy that rewrites the client's CKS list in the ClientHello.</li>
 * <li><b>Hostile endpoint</b>: knows the transcript and whatever keys it holds, and can send any
 * Certificate / CertificateVerify bytes. Modelled by a {@link TlsServerProtocol} subclass that tampers
 * with what the honest code would send. With both keys this is just the server; the case that matters
 * is an attacker holding only the classical key (a CRQC against the native component), modelled by the
 * Standard-only credential: the chimera certificate with its native key and no alternate key.</li>
 * </ul>
 * The analysis these tests back is in {@code misc/x9146-interop/X9146-STRIPPING-ANALYSIS.md}.
 */
public class TlsX9146StrippingAttackTest
    extends TestCase
{
    /** Send what the honest code produced (records the alternate signature for the splice test). */
    static final int ATTACK_NONE = 0;
    /** ECV with the alternate signature removed (zero-length, which the ECV syntax permits). */
    static final int ATTACK_STRIP_ALT = 1;
    /** ECV with the primary (native) signature removed. */
    static final int ATTACK_STRIP_PRIMARY = 2;
    /** Certificate still says chimera_hybrid(3), but a plain CertificateVerify with only the native half. */
    static final int ATTACK_NATIVE_ONLY_CV = 3;
    /** ECV whose alternate signature is the (valid) alternate half captured from an earlier session. */
    static final int ATTACK_SPLICE_ALT = 4;
    /** ECV with the two halves (and their schemes) swapped. */
    static final int ATTACK_SWAP = 5;
    /** Certificate message sent without the certificate_key_selection extension (no CKS label at all). */
    static final int ATTACK_OMIT_CKS = 6;
    /** Certificate labelled addpsk_with_chimera_native(7) although no external PSK was negotiated. */
    static final int ATTACK_LABEL_PSK_WITHOUT_PSK = 7;

    /** runExpectClientFatal: the client failed with an IOException that carried no alert. */
    static final short CLIENT_ABORTED_WITHOUT_ALERT = -2;

    private static volatile byte[] capturedAltSignature;

    // ---- Baseline -------------------------------------------------------------------------------------

    // The honest hybrid handshake the attacks below start from succeeds and negotiates 3.
    public void testHonestHybrid()
        throws Exception
    {
        MockX9146TlsClient client = runExpectSuccess(hybridScenario(ATTACK_NONE));
        assertEquals(CertificateKeySelectionType.cks_chimera_hybrid, client.getNegotiatedCksCode());
    }

    // ---- Stripping / splicing a component of the ExtendedCertificateVerify ------------------------------

    public void testStripAlternateSignature()
        throws Exception
    {
        assertEquals(AlertDescription.decrypt_error, runExpectClientFatal(hybridScenario(ATTACK_STRIP_ALT)));
    }

    public void testStripPrimarySignature()
        throws Exception
    {
        assertEquals(AlertDescription.decrypt_error, runExpectClientFatal(hybridScenario(ATTACK_STRIP_PRIMARY)));
    }

    // The CKS label in the (transcript-hashed) Certificate message fixes the CertificateVerify format:
    // under 3 the client parses an ECV, so one native signature cannot stand in for both.
    public void testNativeOnlyCertificateVerifyUnderHybridLabel()
        throws Exception
    {
        // The ECV parser runs out of input inside the native signature's bytes and the client aborts
        // (an EOFException rather than a decode_error alert, but the session is not established).
        short alert = runExpectClientFatal(hybridScenario(ATTACK_NATIVE_ONLY_CV));
        assertTrue("expected decode_error or an aborted read, got " + alert,
            alert == AlertDescription.decode_error || alert == CLIENT_ABORTED_WITHOUT_ALERT);
    }

    // A genuine alternate signature from another session is a valid ML-DSA signature by the right key,
    // but over another transcript: splicing it next to a fresh native signature fails.
    public void testSpliceAlternateSignatureFromAnotherSession()
        throws Exception
    {
        capturedAltSignature = null;
        runExpectSuccess(hybridScenario(ATTACK_NONE));
        assertNotNull("honest session did not capture an alternate signature", capturedAltSignature);

        assertEquals(AlertDescription.decrypt_error, runExpectClientFatal(hybridScenario(ATTACK_SPLICE_ALT)));
    }

    public void testSwapComponents()
        throws Exception
    {
        // The primary scheme is now ML-DSA, which the certificate's native (ECDSA) key cannot verify:
        // certificate_unknown from the verifier lookup, before any signature is checked.
        assertEquals(AlertDescription.certificate_unknown, runExpectClientFatal(hybridScenario(ATTACK_SWAP)));
    }

    // ---- On-path downgrade of the advertised list ------------------------------------------------------

    /*
     * The client offers {3, 1}; an on-path attacker rewrites the 3 to 0 in the cleartext ClientHello so
     * the server's Figure 3 selection lands on a single native signature. The ClientHello is in the
     * transcript the key schedule hashes, so client and server derive different handshake traffic keys
     * and the client cannot decrypt EncryptedExtensions -- it never gets as far as the signature.
     */
    public void testOnPathClientHelloCksRewrite()
        throws Exception
    {
        Scenario s = hybridScenario(ATTACK_NONE);
        s.clientCks = cks(new KeySelection[]{ KeySelection.Chimera_Hybrid, KeySelection.Chimera_Native });
        s.chFind = cksExtension(new byte[]{ 3, 1 });
        s.chReplace = cksExtension(new byte[]{ 0, 1 });

        assertEquals(AlertDescription.bad_record_mac, runExpectClientFatal(s));
    }

    // Control for the test above: the same rewrite that leaves the bytes unchanged completes, so the
    // failure above is the rewrite, not the proxy.
    public void testOnPathProxyPassThrough()
        throws Exception
    {
        Scenario s = hybridScenario(ATTACK_NONE);
        s.clientCks = cks(new KeySelection[]{ KeySelection.Chimera_Hybrid, KeySelection.Chimera_Native });
        s.chFind = cksExtension(new byte[]{ 3, 1 });
        s.chReplace = s.chFind;

        assertEquals(CertificateKeySelectionType.cks_chimera_hybrid, runExpectSuccess(s).getNegotiatedCksCode());
    }

    // ---- Hostile endpoint holding only the classical key (CRQC against the native component) ----------

    /*
     * The client advertises only chimera_hybrid(3). The attacker can make native (classical) signatures
     * but not alternate (ML-DSA) ones, so it presents the chimera certificate with no CKS label at all
     * and a plain CertificateVerify -- what a server unaware of X9.146 would send.
     */
    public void testClassicalOnlyAttackerOmitsCksExtension()
        throws Exception
    {
        Scenario s = classicalOnlyScenario(ATTACK_OMIT_CKS);
        s.clientCks = cks(new KeySelection[]{ KeySelection.Chimera_Hybrid });

        assertEquals(AlertDescription.general_error, runExpectClientFatal(s));
    }

    /*
     * A client whose policy is "certificate + external PSK" (the PSK supplies the quantum resistance)
     * advertises only addpsk_with_chimera_native(7). An attacker without the PSK cannot negotiate it,
     * but can still label its Certificate 7 and sign with the native key.
     */
    public void testAddPskLabelWithoutPsk()
        throws Exception
    {
        Scenario s = classicalOnlyScenario(ATTACK_LABEL_PSK_WITHOUT_PSK);
        s.clientCks = cks(new KeySelection[]{ KeySelection.AddPSK_with_Chimera_Native });
        s.clientPsk = true;

        assertEquals(AlertDescription.general_error, runExpectClientFatal(s));
    }

    /*
     * Same downgrade on the client-authentication leg: the server requests client authentication
     * advertising chimera_hybrid(3) only, and the client answers with its chimera certificate, no CKS
     * label and a single native signature. (In TLS 1.3 the client's connect() returns before the server
     * has read the client's flight, so the verdict is read from the server thread.)
     */
    public void testClientAuthOmitsCksExtension()
        throws Exception
    {
        Scenario s = hybridScenario(ATTACK_NONE);
        s.clientCks = null;
        s.clientAuthCks = cks(new KeySelection[]{ KeySelection.Chimera_Hybrid });

        Run run = start(s);
        try
        {
            run.clientProtocol.connect(run.client);
            run.clientProtocol.close();
        }
        catch (IOException e)
        {
            // The server may already have rejected the client's flight and closed the pipe.
        }
        run.join();

        assertTrue("ATTACK SUCCEEDED: server accepted the unlabelled client certificate",
            run.serverThread.failure instanceof TlsFatalAlert);
        assertEquals(AlertDescription.general_error,
            ((TlsFatalAlert)run.serverThread.failure).getAlertDescription());
    }

    // ---- Scenarios ------------------------------------------------------------------------------------

    private static final class Scenario
    {
        int attack;
        CertificateKeySelection serverCks;
        CertificateKeySelection clientCks;
        // The server holds only the native key (Standard-only credential over the chimera certificate).
        boolean classicalOnly;
        boolean clientPsk;
        // Non-null: the server requests client authentication advertising this list.
        CertificateKeySelection clientAuthCks;
        // Non-null: an on-path proxy replaces chFind with chReplace (same length) in the first client record.
        byte[] chFind;
        byte[] chReplace;
    }

    /** Both keys at the server; a client that advertises chimera_hybrid(3) only. */
    private static Scenario hybridScenario(int attack)
    {
        Scenario s = new Scenario();
        s.attack = attack;
        s.serverCks = cks(new KeySelection[]{ KeySelection.Default, KeySelection.Chimera_Native,
            KeySelection.Chimera_Alternative, KeySelection.Chimera_Hybrid });
        s.clientCks = cks(new KeySelection[]{ KeySelection.Chimera_Hybrid });
        return s;
    }

    /** The native key only, and no CKS list at the server (the tampering adds or drops the label). */
    private static Scenario classicalOnlyScenario(int attack)
    {
        Scenario s = new Scenario();
        s.attack = attack;
        s.classicalOnly = true;
        return s;
    }

    private static CertificateKeySelection cks(KeySelection[] values)
    {
        Vector<KeySelection> v = new Vector<KeySelection>();
        for (int i = 0; i < values.length; ++i)
        {
            v.add(values[i]);
        }
        return new CertificateKeySelection(v);
    }

    private static byte[] cksExtension(byte[] values)
    {
        // extension_type(0xff92) || extension_data<2> = opaque16(values)
        byte[] ext = new byte[6 + values.length];
        ext[0] = (byte)0xff;
        ext[1] = (byte)0x92;
        ext[3] = (byte)(2 + values.length);
        ext[5] = (byte)values.length;
        System.arraycopy(values, 0, ext, 6, values.length);
        return ext;
    }

    // ---- Harness ----------------------------------------------------------------------------------------

    private static final class Run
    {
        TlsClientProtocol clientProtocol;
        MockX9146TlsClient client;
        TlsX9146ProtocolTest.ServerThread serverThread;
        Thread proxy;

        void join()
            throws InterruptedException
        {
            serverThread.join();
            if (proxy != null)
            {
                proxy.join();
            }
        }
    }

    private static Run start(Scenario s)
        throws IOException
    {
        PipedInputStream clientRead = TlsTestUtils.createPipedInputStream();
        PipedInputStream serverRead = TlsTestUtils.createPipedInputStream();
        PipedOutputStream serverWrite = new PipedOutputStream(clientRead);

        Run run = new Run();

        PipedOutputStream clientWrite;
        if (s.chFind == null)
        {
            clientWrite = new PipedOutputStream(serverRead);
        }
        else
        {
            PipedInputStream proxyRead = TlsTestUtils.createPipedInputStream();
            clientWrite = new PipedOutputStream(proxyRead);
            run.proxy = new ClientHelloRewriter(proxyRead, new PipedOutputStream(serverRead), s.chFind,
                s.chReplace);
            run.proxy.start();
        }

        run.clientProtocol = new TlsClientProtocol(clientRead, clientWrite);
        TlsServerProtocol serverProtocol = new AttackingServerProtocol(serverRead, serverWrite, s.attack);

        run.serverThread = new TlsX9146ProtocolTest.ServerThread(serverProtocol,
            MockX9146TlsServer.HybridExample.mldsa44p256, s.serverCks);
        run.serverThread.crypto = new BcTlsCrypto();
        run.serverThread.standardOnly = s.classicalOnly;
        run.serverThread.clientAuthCKS = s.clientAuthCks;
        run.serverThread.start();

        run.client = new MockX9146TlsClient(null, new BcTlsCrypto());
        run.client.setCKS(s.clientCks);
        if (s.clientPsk)
        {
            run.client.setUsePskHybrid(true);
        }
        return run;
    }

    private static MockX9146TlsClient runExpectSuccess(Scenario s)
        throws Exception
    {
        Run run = start(s);
        run.clientProtocol.connect(run.client);

        byte[] data = new byte[100];
        run.client.getCrypto().getSecureRandom().nextBytes(data);
        OutputStream output = run.clientProtocol.getOutputStream();
        output.write(data);
        byte[] echo = new byte[data.length];
        assertEquals(data.length, Streams.readFully(run.clientProtocol.getInputStream(), echo));
        assertTrue(Arrays.areEqual(data, echo));
        output.close();

        run.join();
        if (run.serverThread.failure != null)
        {
            throw new RuntimeException("server handshake failed", run.serverThread.failure);
        }
        return run.client;
    }

    /**
     * Run a handshake that must FAIL on the client side; returns the alert description the client
     * raised or received. A completed handshake is the attack succeeding and fails the test, with the
     * CKS value and server signature scheme the client accepted.
     */
    private static short runExpectClientFatal(Scenario s)
        throws Exception
    {
        Run run = start(s);
        try
        {
            run.clientProtocol.connect(run.client);
            // Close before failing, or the server's echo loop keeps the join below waiting forever.
            run.clientProtocol.close();
            fail("ATTACK SUCCEEDED: client completed the handshake with negotiated CKS "
                + run.client.getNegotiatedCksCode() + ", server signature scheme 0x"
                + Integer.toHexString(run.client.getPeerSignatureScheme()));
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
        catch (IOException e)
        {
            // Either the server aborted first and closed the pipe under the client (report the server's
            // alert), or the client itself failed without an alert.
            run.join();
            if (run.serverThread.failure instanceof TlsFatalAlert)
            {
                return ((TlsFatalAlert)run.serverThread.failure).getAlertDescription();
            }
            return CLIENT_ABORTED_WITHOUT_ALERT;
        }
        finally
        {
            run.join();
        }
    }

    /**
     * The hostile endpoint: the honest server code computes the CKS selection and the signatures, and
     * this subclass tampers with the Certificate / CertificateVerify on the way out. Whatever it sends
     * is what goes into its own transcript, exactly as for a real attacker who writes its own messages.
     */
    static final class AttackingServerProtocol
        extends TlsServerProtocol
    {
        private final int attack;

        AttackingServerProtocol(InputStream input, OutputStream output, int attack)
        {
            super(input, output);
            this.attack = attack;
        }

        protected void send13CertificateMessage(Certificate certificate)
            throws IOException
        {
            if (attack == ATTACK_OMIT_CKS || attack == ATTACK_LABEL_PSK_WITHOUT_PSK)
            {
                CertificateEntry[] entries = certificate.getCertificateEntryList();
                Hashtable extensions = (null == entries[0].getExtensions())
                    ? new Hashtable() : new Hashtable(entries[0].getExtensions());
                extensions.remove(TlsExtensionsUtils.EXT_certificate_key_selection);
                if (attack == ATTACK_LABEL_PSK_WITHOUT_PSK)
                {
                    TlsExtensionsUtils.addCertificateKeySelectionValue(extensions,
                        CertificateKeySelectionType.cks_addpsk_with_chimera_native);
                }
                entries[0] = new CertificateEntry(entries[0].getCertificate(), extensions);
                certificate = new Certificate(certificate.getCertificateType(),
                    certificate.getCertificateRequestContext(), entries);
            }
            super.send13CertificateMessage(certificate);
        }

        protected void send13ExtendedCertificateVerifyMessage(ExtendedCertificateVerify ecv)
            throws IOException
        {
            int pa = ecv.getPrimaryAlgorithm(), aa = ecv.getAltAlgorithm();
            byte[] ps = ecv.getPrimarySignature(), as = ecv.getAltSignature();

            switch (attack)
            {
            case ATTACK_NONE:
                capturedAltSignature = Arrays.clone(as);
                super.send13ExtendedCertificateVerifyMessage(ecv);
                return;
            case ATTACK_STRIP_ALT:
                super.send13ExtendedCertificateVerifyMessage(new ExtendedCertificateVerify(pa, ps, aa, new byte[0]));
                return;
            case ATTACK_STRIP_PRIMARY:
                super.send13ExtendedCertificateVerifyMessage(new ExtendedCertificateVerify(pa, new byte[0], aa, as));
                return;
            case ATTACK_NATIVE_ONLY_CV:
                super.send13CertificateVerifyMessage(
                    new DigitallySigned(SignatureScheme.getSignatureAndHashAlgorithm(pa), ps));
                return;
            case ATTACK_SPLICE_ALT:
                super.send13ExtendedCertificateVerifyMessage(
                    new ExtendedCertificateVerify(pa, ps, aa, capturedAltSignature));
                return;
            case ATTACK_SWAP:
                super.send13ExtendedCertificateVerifyMessage(new ExtendedCertificateVerify(aa, as, pa, ps));
                return;
            default:
                super.send13ExtendedCertificateVerifyMessage(ecv);
            }
        }
    }

    /**
     * On-path attacker on the client-to-server direction: rewrites bytes of the first record (the
     * ClientHello, sent in the clear) in place and relays everything else untouched.
     */
    static final class ClientHelloRewriter
        extends Thread
    {
        private final InputStream in;
        private final OutputStream out;
        private final byte[] find;
        private final byte[] replace;

        ClientHelloRewriter(InputStream in, OutputStream out, byte[] find, byte[] replace)
        {
            this.in = in;
            this.out = out;
            this.find = find;
            this.replace = replace;
        }

        public void run()
        {
            try
            {
                byte[] header = new byte[5];
                Streams.readFully(in, header);
                int length = ((header[3] & 0xff) << 8) | (header[4] & 0xff);
                byte[] body = new byte[length];
                Streams.readFully(in, body);

                int pos = indexOf(body, find);
                if (pos < 0)
                {
                    throw new IllegalStateException("CKS extension not found in the ClientHello record");
                }
                System.arraycopy(replace, 0, body, pos, replace.length);

                out.write(header);
                out.write(body);
                out.flush();
                Streams.pipeAll(in, out);
            }
            catch (Exception e)
            {
                // The client or server closed its end; nothing to relay.
            }
            finally
            {
                try
                {
                    out.close();
                }
                catch (IOException e)
                {
                    // ignore
                }
            }
        }

        private static int indexOf(byte[] data, byte[] pattern)
        {
            outer:
            for (int i = 0; i + pattern.length <= data.length; ++i)
            {
                for (int j = 0; j < pattern.length; ++j)
                {
                    if (data[i + j] != pattern[j])
                    {
                        continue outer;
                    }
                }
                return i;
            }
            return -1;
        }
    }
}
