package org.chakravyuh.compat;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

final class FileDemoTrust implements X509TrustManager {
    final String binding, file, installation, tls;
    final PublicKey authority;
    final X509Certificate reader, iphone, authorizer;
    final String readerFingerprint, iphoneFingerprint;
    final String policyRevision;

    FileDemoTrust(InputStream in) throws Exception {
        Properties p = new Properties();
        p.load(in);
        if (p.size() != 6 && p.size() != 8 && p.size() != 9) throw new CertificateException("Missing demo configuration");
        binding = hash(p, "binding");
        file = hash(p, "file");
        installation = hash(p, "installation");
        tls = hash(p, "tls");
        reader = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(p.getProperty("reader"))));
        iphone = p.size() >= 8 ? (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(p.getProperty("iphone")))) : null;
        authorizer = p.size() == 9 ? (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(p.getProperty("authorizer")))) : null;
        readerFingerprint = Probe.hex(MessageDigest.getInstance("SHA-256").digest(reader.getEncoded()));
        iphoneFingerprint = iphone == null ? "" : Probe.hex(MessageDigest.getInstance("SHA-256").digest(iphone.getEncoded()));
        if (authorizer != null && (MessageDigest.isEqual(authorizer.getPublicKey().getEncoded(), reader.getPublicKey().getEncoded())
                || MessageDigest.isEqual(authorizer.getPublicKey().getEncoded(), iphone.getPublicKey().getEncoded()))) {
            throw new CertificateException("Separate file read authority required");
        }
        policyRevision = iphone == null ? binding : hash(p, "policy_revision");
        if (iphone != null && MessageDigest.isEqual(reader.getPublicKey().getEncoded(), iphone.getPublicKey().getEncoded())) {
            throw new CertificateException("Client identities must have separate keys");
        }
        authority = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Base64.getDecoder().decode(p.getProperty("authority"))));
        if (authorizer != null && (MessageDigest.isEqual(authority.getEncoded(), reader.getPublicKey().getEncoded())
                || MessageDigest.isEqual(authority.getEncoded(), iphone.getPublicKey().getEncoded())
                || MessageDigest.isEqual(authority.getEncoded(), authorizer.getPublicKey().getEncoded()))) {
            throw new CertificateException("Policy signing key must be separate from transport keys");
        }
    }

    private static String hash(Properties p, String field) throws CertificateException {
        String value = p.getProperty(field, "");
        if (!value.matches("[a-f0-9]{64}")) throw new CertificateException("Invalid binding");
        return value;
    }

    @Override public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
        if (chain == null || chain.length != 1) throw new CertificateException("Unexpected client chain");
        boolean known = MessageDigest.isEqual(chain[0].getEncoded(), reader.getEncoded())
                || (iphone != null && MessageDigest.isEqual(chain[0].getEncoded(), iphone.getEncoded()))
                || (authorizer != null && MessageDigest.isEqual(chain[0].getEncoded(), authorizer.getEncoded()));
        if (!known) throw new CertificateException("Unexpected client certificate");
        chain[0].checkValidity();
    }

    String client(SSLSession session) throws CertificateException {
        try {
            java.security.cert.Certificate[] chain = session.getPeerCertificates();
            X509Certificate[] certificates = Arrays.copyOf(chain, chain.length, X509Certificate[].class);
            checkClientTrusted(certificates, "EC");
            if (authorizer != null && MessageDigest.isEqual(certificates[0].getEncoded(), authorizer.getEncoded())) {
                return "policy-authority";
            }
            return MessageDigest.isEqual(certificates[0].getEncoded(), reader.getEncoded()) ? "main-laptop" : "iphone";
        } catch (SSLPeerUnverifiedException anonymous) {
            return "anonymous";
        }
    }

    @Override public X509Certificate[] getAcceptedIssuers() {
        if (authorizer != null) return new X509Certificate[]{reader, iphone, authorizer};
        return iphone == null ? new X509Certificate[]{reader} : new X509Certificate[]{reader, iphone};
    }
    @Override public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
        throw new CertificateException("Client trust only");
    }
}
