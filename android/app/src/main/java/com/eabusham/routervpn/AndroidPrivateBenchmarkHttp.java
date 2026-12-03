package com.eabusham.routervpn;

import java.net.InetAddress;
import java.net.URI;

/** Validates the literal private origin shared by owned AI-Board-VPN HTTP paths. */
final class AndroidPrivateBenchmarkHttp {
    private AndroidPrivateBenchmarkHttp() {}

    static String requireBase(String input) throws Exception {
        String value = input == null ? "" : input.trim();
        if (value.isEmpty() || value.length() > 4096) {
            throw new IllegalArgumentException("A private AI-Board-VPN benchmark API is required.");
        }
        URI uri = new URI(value);
        String path = uri.getRawPath();
        if (!"http".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || (path != null && !path.isEmpty() && !"/".equals(path))
                || uri.getPort() == 0 || uri.getPort() > 65535
                || uri.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Hop benchmarks require a private HTTP API origin without credentials, path, query or fragment.");
        }
        // No hostname lookup is allowed before the selected hop is reached.
        InetAddress address = AndroidNumericAddress.parse(uri.getHost());
        byte[] bytes = address.getAddress();
        boolean ula = bytes.length == 16 && (bytes[0] & 0xfe) == 0xfc;
        if (address.isAnyLocalAddress() || address.isMulticastAddress()
                || !(address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || ula)) {
            throw new IllegalArgumentException("Hop benchmarks refuse to send node credentials to a public address.");
        }
        return new URI("http", null, address.getHostAddress(), uri.getPort(), null, null, null).toASCIIString();
    }
}
