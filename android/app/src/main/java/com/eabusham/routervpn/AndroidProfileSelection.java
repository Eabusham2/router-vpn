package com.eabusham.routervpn;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Canonical AI-Board-VPN profile selection from a private Android node bundle.
 *
 * A bundle may omit selectedRouterID only for the initial single/default-node
 * case. Once it names a selected id, that exact profile must exist; falling
 * back to routerProfiles[0] would silently substitute another node's policy,
 * telemetry, forwarding, or runtime requirements.
 */
final class AndroidProfileSelection {
    static JSONObject selectedRouterProfile(JSONObject bundle) {
        if (bundle == null) throw new IllegalStateException("AI-Board-VPN bundle is missing.");
        JSONArray profiles = bundle.optJSONArray("routerProfiles");
        if (profiles == null) profiles = bundle.optJSONArray("router_profiles");
        if (profiles == null || profiles.length() == 0) {
            throw new IllegalStateException("AI-Board-VPN bundle has no Router profiles.");
        }

        String selected = bundle.optString(
                "selectedRouterID",
                bundle.optString("selected_id", "")
        ).trim();
        if (selected.isEmpty()) {
            if (profiles.length() == 1 && profiles.optJSONObject(0) != null) return profiles.optJSONObject(0);
            // Older saved multi-profile bundles used the first ordinary node.
            // Preserve that choice only if its identity resolves uniquely.
            for (int i = 0; i < profiles.length(); i++) {
                JSONObject candidate = profiles.optJSONObject(i);
                if (candidate != null && "router-vpn".equalsIgnoreCase(candidate.optString("node_kind", "router-vpn"))) {
                    selected = candidate.optString("id", "").trim();
                    if (!selected.isEmpty()) break;
                }
            }
            if (selected.isEmpty()) throw new IllegalStateException("The bundle has no identifiable default Router profile.");
        }
        JSONObject match = null;
        for (int i = 0; i < profiles.length(); i++) {
            JSONObject profile = profiles.optJSONObject(i);
            if (profile != null && selected.equals(profile.optString("id", "").trim())) {
                if (match != null) throw new IllegalStateException("Selected AI-Board-VPN profile is duplicated; policy ownership is ambiguous.");
                match = profile;
            }
        }
        if (match == null) throw new IllegalStateException("Selected AI-Board-VPN profile is missing from this Android node bundle.");
        return match;
    }

    static boolean recordDefaultForImport(JSONObject bundle) throws org.json.JSONException {
        JSONArray profiles = bundle.optJSONArray("routerProfiles");
        if (profiles == null || profiles.length() < 2 ||
                !bundle.optString("selectedRouterID", bundle.optString("selected_id", "")).trim().isEmpty()) {
            return false;
        }
        String id = selectedRouterProfile(bundle).getString("id").trim();
        bundle.put("selectedRouterID", id);
        return true;
    }

    private AndroidProfileSelection() {}
}
