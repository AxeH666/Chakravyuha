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
    final X509Certificate reader;

    FileDemoTrust(InputStream in) throws Exception {
        Properties p = new Properties();
        p.load(in);
        if (p.size() != 6) throw new CertificateException("Missing demo configuration");
        binding = hash(p, "binding");
        file = hash(p, "file");
        installation = hash(p, "installation");
        tls = hash(p, "tls");
        reader = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(p.getProperty("reader"))));
        authority = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Base64.getDecoder().decode(p.getProperty("authority"))));
    }

    private static String hash(Properties p, String field) throws CertificateException {
        String value = p.getProperty(field, "");
        if (!value.matches("[a-f0-9]{64}")) throw new CertificateException("Invalid binding");
        return value;
    }

    @Override public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
        if (chain == null || chain.length != 1 || !MessageDigest.isEqual(chain[0].getEncoded(), reader.getEncoded())) {
            throw new CertificateException("Unexpected client certificate");
        }
        chain[0].checkValidity();
    }

    boolean isReader(SSLSession session) throws CertificateException {
        try {
            java.security.cert.Certificate[] chain = session.getPeerCertificates();
            checkClientTrusted(Arrays.copyOf(chain, chain.length, X509Certificate[].class), "EC");
            return true;
        } catch (SSLPeerUnverifiedException anonymous) {
            return false;
        }
    }

    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[]{reader}; }
    @Override public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
        throw new CertificateException("Client trust only");
    }
}
