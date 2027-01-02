package com.iam.tenant;

import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.springframework.test.context.DynamicPropertyRegistry;

/** 每次测试生成一次性服务器与服务证书，双方仅信任对方的测试证书。 */
public final class MemberTls {
    private final String password = UUID.randomUUID().toString();
    public final HttpClient service;
    public final HttpClient anonymous;
    public final HttpClient other;
    public final HttpClient denied;
    public final String otherFingerprint;
    public final String deniedFingerprint;
    final String fingerprint;
    final Path server;
    final Path trust;

    public MemberTls() {
        try {
            server = generate();
            var serverKeys = KeyStore.getInstance(server.toFile(), password.toCharArray());
            var clientKeys = KeyStore.getInstance(generate().toFile(), password.toCharArray());
            var der = clientKeys.getCertificate("test").getEncoded();
            fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
            trust = Files.createTempFile("internal-test", ".crt");
            trust.toFile().deleteOnExit();
            Files.writeString(trust, "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(der)
                    + "\n-----END CERTIFICATE-----\n");

            var trusted = KeyStore.getInstance("PKCS12");
            trusted.load(null, null);
            trusted.setCertificateEntry("server", serverKeys.getCertificate("test"));
            var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tm.init(trusted);
            service = client(tm, clientKeys);
            var otherKeys = KeyStore.getInstance(generate().toFile(), password.toCharArray());
            otherFingerprint = trustClient(otherKeys);
            other = client(tm, otherKeys);
            var deniedKeys = KeyStore.getInstance(generate().toFile(), password.toCharArray());
            deniedFingerprint = trustClient(deniedKeys);
            denied = client(tm, deniedKeys);
            var guest = SSLContext.getInstance("TLS");
            guest.init(null, tm.getTrustManagers(), null);
            anonymous = HttpClient.newBuilder().sslContext(guest).build();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private HttpClient client(TrustManagerFactory tm, KeyStore keys) throws Exception {
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(keys, password.toCharArray());
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(km.getKeyManagers(), tm.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(ssl).build();
    }

    private String trustClient(KeyStore keys) throws Exception {
        var der = keys.getCertificate("test").getEncoded();
        Files.writeString(trust, "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(der)
                + "\n-----END CERTIFICATE-----\n", java.nio.file.StandardOpenOption.APPEND);
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
    }

    private Path generate() throws Exception {
        Path dir = Files.createTempDirectory("iam-test");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("test.p12");
        file.toFile().deleteOnExit();
        var generator = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "test", "-dname", "CN=" + UUID.randomUUID(), "-ext", "SAN=IP:127.0.0.1",
                "-keyalg", "EC", "-storetype", "PKCS12", "-keystore", file.toString(), "-storepass", password).start();
        if (generator.waitFor() != 0) {
            throw new IllegalStateException("Cannot generate test certificate");
        }
        return file;
    }

    public void configure(DynamicPropertyRegistry registry) {
        registry.add("server.ssl.enabled", () -> true);
        registry.add("server.ssl.key-store", () -> server.toUri().toString());
        registry.add("server.ssl.key-store-password", () -> password);
        registry.add("server.ssl.trust-certificate", () -> trust.toUri().toString());
        registry.add("server.ssl.client-auth", () -> "want");
        String prefix = "iam.internal.services[0].";
        registry.add(prefix + "service-id", () -> "form-api");
        registry.add(prefix + "product-code", () -> "FORM");
        registry.add(prefix + "certificate-sha256", () -> fingerprint);
        registry.add(prefix + "sources[0]", () -> "127.0.0.1");
    }
}
