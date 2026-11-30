package org.chakravyuh.compat;

import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

// Only the existing Wi-Fi certificate may participate in TLS handshakes.
// AndroidKeyStore also holds the installation proof key.
final class ListenerKey extends X509ExtendedKeyManager {
    private final PrivateKey key;
    private final X509Certificate certificate;
    private static final String NAME = "oppo-wifi";
    ListenerKey(PrivateKey key, X509Certificate certificate) {
        this.key = key;
        this.certificate = certificate;
    }
    @Override public String chooseServerAlias(String type, Principal[] issuers, Socket socket) {
        return "EC".equals(type) ? NAME : null;
    }
    @Override public String chooseEngineServerAlias(String type, Principal[] issuers, SSLEngine engine) {
        return chooseServerAlias(type, issuers, null);
    }
    @Override public String[] getServerAliases(String type, Principal[] issuers) {
        return "EC".equals(type) ? new String[]{NAME} : null;
    }
    @Override public X509Certificate[] getCertificateChain(String name) {
        return NAME.equals(name) ? new X509Certificate[]{certificate} : null;
    }
    @Override public PrivateKey getPrivateKey(String name) { return NAME.equals(name) ? key : null; }
    @Override public String[] getClientAliases(String type, Principal[] issuers) { return null; }
    @Override public String chooseClientAlias(String[] types, Principal[] issuers, Socket socket) { return null; }
}
