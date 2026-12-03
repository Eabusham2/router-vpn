package com.eabusham.routervpn;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Shared fail-closed interpretation of the selected router's Android kill-switch policy. */
final class AndroidKillSwitchPolicy {
    static final String SESSION_MARKER = ".strict-lockdown";
    private static final int MAX_BUNDLE = 64 * 1024 * 1024;

    static boolean strictRequested(File bundle) throws Exception {
        if (bundle == null || !bundle.isFile() || bundle.length() <= 0 || bundle.length() > MAX_BUNDLE) {
            throw new IllegalStateException("Private node bundle is missing or invalid.");
        }
        try (FileInputStream input = new FileInputStream(bundle)) {
            return strictRequested(new JSONObject(new String(readLimited(input), StandardCharsets.UTF_8)));
        }
    }

    static boolean strictRequested(JSONObject bundle) {
        return !"off".equals(savedPolicy(AndroidProfileSelection.selectedRouterProfile(bundle)));
    }

    static String savedPolicy(JSONObject profile) {
        Object rawPolicy = profile.opt("kill_switch_policy");
        Object rawFlag = profile.opt("kill_switch");
        if ((rawPolicy != null && !(rawPolicy instanceof String)) ||
                (rawFlag != null && !(rawFlag instanceof Boolean))) {
            throw new IllegalArgumentException("The selected Router profile has an invalid kill-switch policy.");
        }
        String policy = rawPolicy == null ? "" : ((String) rawPolicy).trim().toLowerCase(Locale.US);
        switch (policy) {
            case "": case "off":
                return Boolean.TRUE.equals(rawFlag) ? "always" : "off";
            case "on-connect":
                return "on-connect";
            case "strict": case "always": case "lockdown": case "enabled": case "on":
                return "always";
            default:
                throw new IllegalArgumentException("Unsupported Router kill-switch policy.");
        }
    }

    static String requirementMessage() {
        return "Strict kill switch requires Android Always-on VPN plus ‘Block connections without VPN’ for AI-Board-VPN. Open Android VPN settings, enable both, then connect an embedded libbox or native Xray mode. Raw WG/AWG backends are not accepted as strict until AI-Board-VPN can prove their lockdown service state.";
    }

    private static byte[] readLimited(FileInputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0, read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > MAX_BUNDLE) throw new IllegalStateException("Private node bundle exceeds safety limit.");
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private AndroidKillSwitchPolicy() {}
}
