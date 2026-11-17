package org.bouncycastle.tls.examples;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.List;
import java.util.Vector;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.util.Strings;

/**
 * A standalone command-line ANSI X9.146 QTLS client and server, for exercising the Certificate Key
 * Selection (CKS) negotiation against Bouncy Castle from a shell - including against other
 * implementations such as wolfSSL.
 * <p>
 * Scope is what wolfSSL offers today: a classic handshake without the {@code certificate_key_selection}
 * extension, and chimera certificates (X.509 2019 alternate key and signature extensions) under
 * {@code cks_chimera_native(1)}, {@code cks_chimera_alternative(2)} and {@code cks_chimera_hybrid(3)}.
 * Asking for any other CKS value prints "not supported by this demo" and exits with status 3.
 * Only TLS 1.3 is offered.
 * <h2>Usage</h2>
 * <pre>
 * X9146QtlsDemo server --bundle newcerts --use-case generic-server --cks 3,2,1 [--port 4433] [--once]
 * X9146QtlsDemo client --trust newcerts/root.cer --cks 1 [--host localhost] [--port 4433]
 * </pre>
 * Credentials and trust anchors use the x9pki-sdk bundle convention (see {@link X9146DemoCredentials}),
 * with {@code --cert/--chain/--key/--alt-key/--trust} overriding individual files. Run with
 * {@code --help} for every option, or use the wrappers {@code misc/x9146-interop/bc-qtls-server.sh} and
 * {@code bc-qtls-client.sh}.
 * <h2>Output</h2>
 * Human-readable progress goes to stderr. Stdout carries only machine-readable lines: the server prints
 * {@code LISTENING host=... port=...} once it is accepting, and each side prints one {@code RESULT} line
 * per connection, e.g.
 * <pre>
 * RESULT role=client status=ok negotiated_cks=3 version=TLSv1.3 cipher=TLS_AES_128_GCM_SHA256 sigalg=ecdsa_secp256r1_sha256 alt_sigalg=mldsa44
 * RESULT role=client status=fail alert=unsupported_cks_value(121) side=peer
 * </pre>
 * {@code negotiated_cks} is the CKS value used for server authentication ({@code 0} for a classic
 * handshake); {@code sigalg} / {@code alt_sigalg} are the schemes of the server's native and alternate
 * CertificateVerify signatures ({@code -} when that key did not sign). With {@code --client-auth},
 * {@code client_cks} reports the client-authentication CKS value. {@code side} says whether this
 * endpoint raised the alert ({@code local}) or received it ({@code peer}).
 * <p>
 * Exit status: 0 success, 1 handshake/connection failure, 2 usage error, 3 not supported by this demo.
 * A server without {@code --once} keeps accepting and only exits on error.
 */
public class X9146QtlsDemo
{
    static final String USAGE =
            "Usage: X9146QtlsDemo server|client [options]\n"
                    + "\n"
                    + "ANSI X9.146 QTLS demo (TLS 1.3, Certificate Key Selection). Scope: classic (no --cks) and\n"
                    + "chimera CKS 1 (native), 2 (alternative), 3 (hybrid) - what wolfSSL offers today.\n"
                    + "\n"
                    + "Credentials (x9pki-sdk bundle convention, i.e. what 'bin/gen-cert.sh issue' writes to newcerts/):\n"
                    + "  --bundle <dir>        bundle directory; reads <use-case>.key, <use-case>-alt.key,\n"
                    + "                        <use-case>.chain (else <use-case>.cer) and root.cer\n"
                    + "  --use-case <name>     default generic-server (server) / generic-client (client, if present)\n"
                    + "  --cert <file>         end-entity certificate (PEM or DER)          } override the\n"
                    + "  --chain <file>        PEM chain to send, end-entity first          } bundle files,\n"
                    + "  --key <file>          native private key (PKCS#8 PEM)              } or use them\n"
                    + "  --alt-key <file>      alternate (ML-DSA) private key, chimera only } without --bundle\n"
                    + "  --trust <file>        trust anchor(s), PEM bundle or DER; repeatable (e.g. x9pki-trust-store.pem)\n"
                    + "\n"
                    + "Negotiation:\n"
                    + "  --cks <list>          ordered CKS list this side advertises/accepts, most preferred first,\n"
                    + "                        e.g. 3,2,1 or hybrid,alternative,native. Omit for a classic handshake\n"
                    + "                        without the certificate_key_selection (0xff92) extension.\n"
                    + "  --dialect <name>      X9.146 CKS wire form: draft (default) or wolfssl (wolfSSL 5.9.4).\n"
                    + "  --client-auth         server: request (and require) a client certificate\n"
                    + "  --crypto bc|jca       TLS crypto layer (default bc; jca supports the classic row only)\n"
                    + "\n"
                    + "Connection:\n"
                    + "  --host <name>         client: server to connect to (default localhost);\n"
                    + "                        server: address to bind (default all)\n"
                    + "  --port <n>            default 4433; server: 0 picks a free port (see the LISTENING line)\n"
                    + "  --once                server: exit after the first connection, with its status\n"
                    + "  --message <text>      client: line to send (default \"hello from the bc-qtls client\")\n"
                    + "  --timeout <seconds>   socket read timeout (default 30)\n"
                    + "  --verbose, -v         handshake trace, including hex of the 0xff92 extension\n"
                    + "\n"
                    + "Output: progress on stderr; on stdout a 'LISTENING host=.. port=..' line (server) and one\n"
                    + "'RESULT status=ok|fail ...' line per connection. Exit: 0 ok, 1 failure, 2 usage, 3 unsupported.\n";

    public static void main(String[] args)
    {
        int status = run(args, System.out, System.err);
        System.out.flush();
        System.exit(status);
    }

    /**
     * Run the demo without calling {@link System#exit}.
     *
     * @param out receives the machine-readable LISTENING / RESULT lines.
     * @param log receives the human-readable trace.
     * @return the exit status.
     */
    public static int run(String[] args, PrintStream out, PrintStream log)
    {
        X9146DemoConfig cfg;
        try
        {
            cfg = X9146DemoConfig.parse(args);
        }
        catch (X9146DemoConfig.ConfigException e)
        {
            log.println("error: " + e.getMessage());
            if (e.exitCode == X9146DemoConfig.EXIT_USAGE)
            {
                log.println("(run with --help for usage)");
            }
            out.println("RESULT status=fail alert=none error=" + (e.exitCode == X9146DemoConfig.EXIT_UNSUPPORTED
                    ? "not_supported_by_demo" : "usage"));
            return e.exitCode;
        }

        if (cfg.help)
        {
            log.print(USAGE);
            return X9146DemoConfig.EXIT_OK;
        }

        X9146DemoCredentials credentials;
        X9146DemoPeerValidator validator;
        try
        {
            credentials = cfg.loadCredentials();
            List<byte[]> trust = cfg.loadTrust();
            validator = trust.isEmpty() ? null : new X9146DemoPeerValidator(trust);
        }
        catch (IOException e)
        {
            log.println("error: cannot load credentials: " + e.getMessage());
            out.println("RESULT status=fail alert=none error=credentials");
            return X9146DemoConfig.EXIT_USAGE;
        }

        if (credentials != null)
        {
            log.println("[" + role(cfg) + "] credential: " + credentials.getChainLength() + " certificate(s), native "
                    + X9146DemoSession.schemeName(SignatureScheme.from(credentials.getNativeAlgorithm()))
                    + (credentials.hasAltKey() ? ", alternate " + X9146DemoSession.schemeName(
                    SignatureScheme.from(credentials.getAltAlgorithm())) : ", no alternate key"));
        }
        log.println("[" + role(cfg) + "] CKS list: " + X9146DemoConfig.cksListText(cfg.cksList)
                + ", dialect " + cfg.dialect.getName());

        try
        {
            return cfg.server
                    ? runServer(cfg, credentials, validator, out, log)
                    : runClient(cfg, credentials, validator, out, log);
        }
        catch (IOException e)
        {
            log.println("error: " + e);
            out.println("RESULT role=" + role(cfg) + " status=fail alert=none error=" + e.getClass().getName());
            return X9146DemoConfig.EXIT_FAIL;
        }
    }

    private static String role(X9146DemoConfig cfg)
    {
        return cfg.server ? "server" : "client";
    }

    static TlsCrypto createCrypto(X9146DemoConfig cfg)
    {
        SecureRandom random = new SecureRandom();
        if (cfg.jca)
        {
            return new JcaTlsCryptoProvider().setProvider(new BouncyCastleProvider()).create(random);
        }
        return new BcTlsCrypto(random);
    }

    /**
     * The signature algorithms both demo peers advertise (signature_algorithms and
     * signature_algorithms_cert, and in a CertificateRequest): the library defaults plus ML-DSA, so
     * chimera alternate keys and ML-DSA-signed chains are usable.
     */
    static Vector supportedSignatureAlgorithms(TlsContext context)
    {
        Vector algs = TlsUtils.getDefaultSupportedSignatureAlgorithms(context);
        algs.addElement(SignatureAndHashAlgorithm.DRAFT_mldsa44);
        algs.addElement(SignatureAndHashAlgorithm.DRAFT_mldsa65);
        algs.addElement(SignatureAndHashAlgorithm.DRAFT_mldsa87);
        // Not in BC's defaults; without them a peer with a brainpool key (the SDK's bpool chains) finds no
        // usable TLS 1.3 scheme (wolfSSL: "Unsupported cipher suite").
        algs.addElement(SignatureAndHashAlgorithm.ecdsa_brainpoolP256r1tls13_sha256);
        algs.addElement(SignatureAndHashAlgorithm.ecdsa_brainpoolP384r1tls13_sha384);
        algs.addElement(SignatureAndHashAlgorithm.ecdsa_brainpoolP512r1tls13_sha512);
        return algs;
    }

    private static int runServer(X9146DemoConfig cfg, X9146DemoCredentials credentials,
                                 X9146DemoPeerValidator validator, PrintStream out, PrintStream log)
            throws IOException
    {
        TlsCrypto crypto = createCrypto(cfg);

        ServerSocket serverSocket = new ServerSocket();
        try
        {
            serverSocket.setReuseAddress(true);
            InetSocketAddress bindAddress = (cfg.host == null) ? new InetSocketAddress(cfg.port)
                    : new InetSocketAddress(InetAddress.getByName(cfg.host), cfg.port);
            serverSocket.bind(bindAddress);

            out.println("LISTENING host=" + (cfg.host == null ? "*" : cfg.host) + " port="
                    + serverSocket.getLocalPort());
            out.flush();
            log.println("[server] listening on port " + serverSocket.getLocalPort());

            for (; ; )
            {
                Socket socket = serverSocket.accept();
                int status = serveOne(cfg, crypto, credentials, validator, socket, out, log);
                if (cfg.once)
                {
                    return status;
                }
            }
        }
        finally
        {
            serverSocket.close();
        }
    }

    private static int serveOne(X9146DemoConfig cfg, TlsCrypto crypto, X9146DemoCredentials credentials,
                                X9146DemoPeerValidator validator, Socket socket, PrintStream out, PrintStream log)
    {
        X9146DemoSession session = new X9146DemoSession("server", log, cfg.verbose);
        session.log("connection from " + socket.getRemoteSocketAddress());
        try
        {
            socket.setSoTimeout(cfg.timeoutMillis);
            TlsServerProtocol protocol = new TlsServerProtocol(socket.getInputStream(), socket.getOutputStream());
            try
            {
                protocol.accept(new X9146DemoTlsServer(crypto, cfg, credentials, validator, session));

                byte[] buf = new byte[4096];
                int n = protocol.getInputStream().read(buf);
                String received = (n > 0) ? Strings.fromUTF8ByteArray(trim(buf, n)) : "";
                session.log("received: " + received.trim());

                String reply = "bc-qtls server heard you: " + received.trim() + "\n";
                OutputStream os = protocol.getOutputStream();
                os.write(Strings.toUTF8ByteArray(reply));
                os.flush();
            }
            finally
            {
                protocol.close();
            }

            out.println(session.okLine(cfg.clientAuth));
            out.flush();
            return X9146DemoConfig.EXIT_OK;
        }
        catch (IOException e)
        {
            session.log("connection failed: " + e);
            out.println(session.failLine(e));
            out.flush();
            return X9146DemoConfig.EXIT_FAIL;
        }
        finally
        {
            try
            {
                socket.close();
            }
            catch (IOException e)
            {
                // ignore
            }
        }
    }

    private static int runClient(X9146DemoConfig cfg, X9146DemoCredentials credentials,
                                 X9146DemoPeerValidator validator, PrintStream out, PrintStream log)
            throws IOException
    {
        X9146DemoSession session = new X9146DemoSession("client", log, cfg.verbose);
        String host = (cfg.host == null) ? "localhost" : cfg.host;

        Socket socket = new Socket();
        try
        {
            socket.connect(new InetSocketAddress(host, cfg.port), cfg.timeoutMillis);
            socket.setSoTimeout(cfg.timeoutMillis);
            session.log("connected to " + host + ":" + cfg.port);

            TlsClientProtocol protocol = new TlsClientProtocol(socket.getInputStream(), socket.getOutputStream());
            try
            {
                protocol.connect(new X9146DemoTlsClient(createCrypto(cfg), cfg, credentials, validator, session));

                OutputStream os = protocol.getOutputStream();
                os.write(Strings.toUTF8ByteArray(cfg.message + "\n"));
                os.flush();

                /*
                 * Read the reply before declaring success: in TLS 1.3 the server validates a client
                 * certificate after the client's handshake has completed, so a rejection only shows up
                 * here, as an alert.
                 */
                InputStream is = protocol.getInputStream();
                byte[] buf = new byte[4096];
                int n = is.read(buf);
                if (n <= 0)
                {
                    throw new IOException("server closed the connection without replying");
                }
                session.log("server replied: " + Strings.fromUTF8ByteArray(trim(buf, n)).trim());
            }
            finally
            {
                protocol.close();
            }

            out.println(session.okLine(session.isClientAuthRequested()));
            out.flush();
            return X9146DemoConfig.EXIT_OK;
        }
        catch (IOException e)
        {
            session.log("connection failed: " + e);
            out.println(session.failLine(e));
            out.flush();
            return X9146DemoConfig.EXIT_FAIL;
        }
        finally
        {
            socket.close();
        }
    }

    private static byte[] trim(byte[] buf, int n)
    {
        byte[] r = new byte[n];
        System.arraycopy(buf, 0, r, 0, n);
        return r;
    }
}
