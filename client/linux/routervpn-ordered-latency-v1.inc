/* Modeless, captured ordered response measurements. Only a durable controller
 * receipt changes history; neither CURL completion nor Cancel proves native DOWN. */
#include <math.h>
enum { OL_INFO_V1, OL_START_V1, OL_POLL_V1, OL_CANCEL_V1, OL_JOBS_V1 };
typedef struct {
    App *app;
    GtkWidget *parent, *dialog, *message_label, *hops, *history_view, *retest, *cancel;
    gulong parent_destroy;
    guint timer;
    guint64 generation, job_generation[OL_JOBS_V1];
    RVHttpJobV16 *jobs[OL_JOBS_V1];
    JsonNode *capture, *nodes, *history;
    char *displayed, *request, *message;
    int position;
    gint64 next_poll, next_cancel, deadline;
    gboolean complete, drained, cancelled, invalid, closing, parent_closing, detaching;
} LinuxOrderedLatencyV1;

static gboolean linux_ol_tick_v1(gpointer data);
static void linux_ol_cancel_v1(LinuxOrderedLatencyV1 *s);
static const char *linux_ol_string_v1(JsonObject *o, const char *key) {
    JsonNode *n = o != NULL ? json_object_get_member(o, key) : NULL;
    return n != NULL && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_STRING ? json_node_get_string(n) : NULL;
}
static JsonObject *linux_ol_object_v1(JsonObject *o, const char *key) {
    JsonNode *n = o != NULL ? json_object_get_member(o, key) : NULL;
    return n != NULL && JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : NULL;
}
static JsonArray *linux_ol_array_v1(JsonObject *o, const char *key) {
    JsonNode *n = o != NULL ? json_object_get_member(o, key) : NULL;
    return n != NULL && JSON_NODE_HOLDS_ARRAY(n) ? json_node_get_array(n) : NULL;
}
static gboolean linux_ol_bool_v1(JsonObject *o, const char *key, gboolean *v) {
    JsonNode *n = o != NULL ? json_object_get_member(o, key) : NULL;
    if (n == NULL || !JSON_NODE_HOLDS_VALUE(n) || json_node_get_value_type(n) != G_TYPE_BOOLEAN) return FALSE;
    *v = json_node_get_boolean(n); return TRUE;
}
static gboolean linux_ol_number_v1(JsonObject *o, const char *key, double low, double high, gboolean integer) {
    JsonNode *n = o != NULL ? json_object_get_member(o, key) : NULL;
    if (n == NULL || !JSON_NODE_HOLDS_VALUE(n)) return FALSE;
    GType type = json_node_get_value_type(n);
    if (type != G_TYPE_INT64 && type != G_TYPE_DOUBLE) return FALSE;
    double v = json_node_get_double(n);
    return isfinite(v) && v >= low && v <= high && (!integer || floor(v) == v);
}
static gboolean linux_ol_text_v1(const char *v, size_t limit) {
    if (v == NULL || !*v || strlen(v) > limit || !g_utf8_validate(v, -1, NULL)) return FALSE;
    for (const char *p = v; *p; p++) if ((unsigned char)*p < 32 || *p == 127) return FALSE;
    return TRUE;
}
static gboolean linux_ol_hex_v1(const char *v, size_t length) {
    return v != NULL && strlen(v) == length && strspn(v, "0123456789abcdef") == length;
}
static int linux_ol_paired_prefix_v1(JsonObject *source, int count) {
    if (!source || !json_object_has_member(source, "paired_prefix_nodes")) return 0;
    JsonNode *raw = json_object_get_member(source, "paired_prefix_nodes");
    if (!raw || !JSON_NODE_HOLDS_VALUE(raw) || json_node_get_value_type(raw) != G_TYPE_INT64 || count < 9 || count > 96) return -1;
    gint64 value = json_node_get_int(raw);
    return value >= 1 && value <= count - 2 ? (int)value : -1;
}
static JsonNode *linux_ol_source_roles_v1(JsonObject *source, int count, gboolean selected) {
    const char *text = linux_ol_string_v1(source, selected ? "selected_roles_json" : "local_roles_json");
    if (!text || strlen(text) > 2048 || count < 2 || count > 96) return NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, text, -1, NULL)) return NULL;
    JsonNode *root = json_parser_get_root(parser);
    if (!root || !JSON_NODE_HOLDS_ARRAY(root)) return NULL;
    JsonArray *roles = json_node_get_array(root);
    if (json_array_get_length(roles) != (guint)count) return NULL;
    g_autoptr(GString) canonical = g_string_new("[");
    for (int i = 0; i < count; i++) {
        JsonNode *value = json_array_get_element(roles, (guint)i);
        if (!value || !JSON_NODE_HOLDS_VALUE(value) || json_node_get_value_type(value) != G_TYPE_STRING) return NULL;
        const char *kind = json_node_get_string(value);
        if (g_strcmp0(kind, "private-node") && g_strcmp0(kind, "public-path")) return NULL;
        if (i == 0 && g_strcmp0(kind, "private-node")) return NULL;
        g_string_append_printf(canonical, "%s\"%s\"", i ? "," : "", kind);
    }
    g_string_append_c(canonical, ']');
    return !strcmp(text, canonical->str) ? json_node_copy(root) : NULL;
}
static JsonNode *linux_ol_local_roles_v1(JsonObject *source, int count) {
    return linux_ol_source_roles_v1(source, count, FALSE);
}
static JsonNode *linux_ol_selected_v1(JsonObject *capture) {
    const char *raw = linux_ol_string_v1(capture, "selected_capture");
    gboolean extended = json_object_has_member(capture, "extended_original_nodes");
    if (extended && (json_object_has_member(capture, "extended_local_nodes") ||
        !linux_ol_number_v1(capture, "extended_original_nodes", 9, 96, TRUE))) return NULL;
    guint count = extended ? (guint)json_object_get_int_member(capture, "extended_original_nodes") : 0;
    gsize old_limit = extended ? MAX(16384u, 512u + 1536u * count) : 8192u;
    if (raw == NULL || !*raw || strlen(raw) > MAX(old_limit, 65536u)) return NULL;
    JsonParser *parser = json_parser_new();
    if (!json_parser_load_from_data(parser, raw, -1, NULL)) { g_object_unref(parser); return NULL; }
    JsonNode *root = json_parser_get_root(parser); JsonNode *result = NULL;
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) goto done;
    JsonObject *selected = json_node_get_object(root);
    gboolean multiple = json_object_has_member(selected, "multiple_imported");
    gboolean external = json_object_has_member(selected, "external_final");
    gboolean graph = json_object_has_member(selected, "registered_graph");
    if (multiple + external + graph > 1 || strlen(raw) > (external ? 65536u : old_limit) ||
        json_object_get_size(selected) != ((multiple || external || graph) ? 7u : 6u) || !linux_ol_number_v1(selected, "schema", 1, 1, TRUE)) goto done;
    const char *keys[] = {"source_sha256", "config_sha256", "generation_sha256"};
    for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
        if (!linux_ol_hex_v1(linux_ol_string_v1(selected, keys[i]), 64) || g_strcmp0(linux_ol_string_v1(selected, keys[i]), linux_ol_string_v1(capture, keys[i]))) goto done;
    const char *execution = linux_ol_string_v1(selected, "selected_execution");
    if (g_strcmp0(execution, "local") && g_strcmp0(execution, "server")) goto done;
    JsonArray *nodes = linux_ol_array_v1(selected, "nodes");
    if (nodes == NULL || json_array_get_length(nodes) < (external ? 3u : 2u) || (extended ? ((!multiple && !external && !graph) || json_array_get_length(nodes) != count) : json_array_get_length(nodes) > 8)) goto done;
    JsonArray *public = NULL;
    guint seen = 0;
    gboolean earlier_public = FALSE;
    JsonObject *final = external ? linux_ol_object_v1(selected, "external_final") : NULL;
    if (external) {
        if (!final || json_object_get_size(final) != 9 || !linux_ol_number_v1(final, "schema", 8, 8, TRUE)) goto done;
        const char *commitments[] = {"original_source_sha256","entry_source_sha256","final_transport_sha256","registered_final_source_sha256","source_authenticator"};
        for (guint i = 0; i < G_N_ELEMENTS(commitments); i++)
            if (!linux_ol_hex_v1(linux_ol_string_v1(final, commitments[i]), 64)) goto done;
        const char *layer = linux_ol_string_v1(final, "entry_start_layer"), *dns = linux_ol_string_v1(final, "dns_owner");
        if ((g_strcmp0(layer, "off") && g_strcmp0(layer, "aes-256-gcm") && g_strcmp0(layer, "aes-256-gcm+xor-whitening")) ||
            (g_strcmp0(dns, "entry-home") && g_strcmp0(dns, "external-final"))) goto done;
        public = linux_ol_array_v1(final, "public");
        if (!public || json_array_get_length(public) != json_array_get_length(nodes)-1) goto done;
    } else if (multiple || graph) {
        JsonObject *original = linux_ol_object_v1(selected, graph ? "registered_graph" : "multiple_imported");
        if (original == NULL || json_object_get_size(original) != 3 || !linux_ol_number_v1(original, "schema", graph ? 9 : 6, graph ? 9 : 6, TRUE) ||
            !linux_ol_hex_v1(linux_ol_string_v1(original, "original_source_sha256"), 64)) goto done;
        public = linux_ol_array_v1(original, "public");
        if (public == NULL || (!graph && json_array_get_length(public) == 0)) goto done;
    }
    for (guint position = 0; position < json_array_get_length(nodes); position++) {
        JsonNode *raw_node = json_array_get_element(nodes, position);
        if (raw_node == NULL || !JSON_NODE_HOLDS_OBJECT(raw_node)) goto done;
        JsonObject *node = json_node_get_object(raw_node);
        const char *id = linux_ol_string_v1(node, "node_id"), *kind = linux_ol_string_v1(node, "kind");
        const char *role = position == 0 ? "entry" : position == json_array_get_length(nodes)-1 ? "exit" : "intermediate";
        if (json_object_get_size(node) != 4 || !linux_ol_text_v1(id, 64) || strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(id) ||
            !linux_ol_number_v1(node, "position", position, position, TRUE) || g_strcmp0(linux_ol_string_v1(node, "role"), role)) goto done;
        if (external) {
            if (g_strcmp0(kind, position ? "public-path" : "private-node") ||
                (!position && g_strcmp0(id, linux_ol_string_v1(capture, "profile_id")))) goto done;
        } else if (g_strcmp0(kind, "private-node") && (g_strcmp0(kind, "public-path") || position == 0 || (!graph && position + 1 >= json_array_get_length(nodes)) || (!graph && !multiple && position != json_array_get_length(nodes)-2))) goto done;
        if (!graph && extended && position == 1 && g_strcmp0(kind, "public-path")) goto done;
        if ((multiple || external || graph) && !g_strcmp0(kind, "public-path")) {
            if (seen >= json_array_get_length(public)) goto done;
            JsonNode *raw_row = json_array_get_element(public, seen++);
            if (!JSON_NODE_HOLDS_OBJECT(raw_row)) goto done;
            JsonObject *row = json_node_get_object(raw_row);
            const char *tag = linux_ol_string_v1(row, "tag");
            if (json_object_get_size(row) != 3 || !linux_ol_number_v1(row, "position", position, position, TRUE) ||
                !linux_ol_hex_v1(linux_ol_string_v1(row, "source_sha256"), 64) || !linux_ol_text_v1(tag, 128)) goto done;
            for (const char *ch = tag; *ch; ch++) if ((guchar)*ch < 33 || (guchar)*ch > 126) goto done;
            if (graph) {
                const char *source = linux_ol_string_v1(row, "source_sha256");
                g_autofree char *expected = !strcmp(execution, "server")
                    ? g_strdup_printf("routervpn-chain-server-%u-%.16s", position, linux_ol_string_v1(selected, "source_sha256"))
                    : g_strdup_printf("routervpn-chain-%u-%.12s-node-", position, source);
                if (!strcmp(execution, "server") ? strcmp(tag, expected) != 0 :
                    !g_str_has_prefix(tag, expected) || !linux_ol_hex_v1(tag + strlen(expected), 12)) goto done;
                if (position + 1 == json_array_get_length(nodes) && g_strcmp0(
                    linux_ol_string_v1(json_array_get_object_element(nodes, 0), "node_id"), linux_ol_string_v1(capture, "profile_id"))) goto done;
            }
            if (external) {
                for (guint prior = 0; prior+1 < seen; prior++)
                    if (!g_strcmp0(tag, linux_ol_string_v1(json_array_get_object_element(public, prior), "tag"))) goto done;
                if (!strcmp(execution, "server") && position+1 == json_array_get_length(nodes) &&
                    g_strcmp0(linux_ol_string_v1(row,"source_sha256"), linux_ol_string_v1(final,"registered_final_source_sha256"))) goto done;
            }
            if (position < json_array_get_length(nodes)-2) earlier_public = TRUE;
        }
        for (guint before = 0; before < position; before++)
            if (!g_strcmp0(id, linux_ol_string_v1(json_array_get_object_element(nodes, before), "node_id"))) goto done;
    }
    if ((multiple && !earlier_public) || (public && seen != json_array_get_length(public))) goto done;
    result = json_node_copy(root);
done:
    g_object_unref(parser); return result;
}
static gboolean linux_ol_capture_v1(JsonObject *c) {
    if (c == NULL) return FALSE;
    gboolean selected = json_object_has_member(c, "selected_capture");
    gboolean extended = json_object_has_member(c, "extended_local_nodes");
    gboolean original = json_object_has_member(c, "extended_original_nodes");
    gboolean mixed = json_object_has_member(c, "paired_prefix_nodes");
    gboolean roles = json_object_has_member(c, "local_roles_json");
    gboolean external_final = json_object_has_member(c, "external_final_node_id");
    if (external_final) {
        const char *exit = linux_ol_string_v1(c, "external_final_node_id");
        if (selected || original || mixed || !linux_ol_text_v1(exit, 64) ||
            strspn(exit, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(exit) || !g_strcmp0(exit, linux_ol_string_v1(c, "profile_id"))) return FALSE;
    }
    if (original && (!selected || extended)) return FALSE;
    if (roles && (!extended || selected || original || mixed || !linux_ol_number_v1(c, "extended_local_nodes", 2, 96, TRUE))) return FALSE;
    g_autoptr(JsonNode) role_inventory = roles ? linux_ol_local_roles_v1(c, (int)json_object_get_int_member(c, "extended_local_nodes")) : NULL;
    if (roles && (!role_inventory || external_final != !g_strcmp0(json_array_get_string_element(json_node_get_array(role_inventory),
        (guint)json_object_get_int_member(c, "extended_local_nodes") - 1), "public-path"))) return FALSE;
    if (mixed && (!extended || selected || original || !linux_ol_number_v1(c, "extended_local_nodes", 9, 96, TRUE) ||
        linux_ol_paired_prefix_v1(c, (int)json_object_get_int_member(c, "extended_local_nodes")) <= 0)) return FALSE;
    if (json_object_get_size(c) != 6u + selected + extended + original + mixed + roles + external_final || (extended && (selected ||
        !linux_ol_number_v1(c, "extended_local_nodes", roles ? 2 : 9, 96, TRUE)))) return FALSE;
    const char *session = linux_ol_string_v1(c, "session_id");
    if (!linux_ol_text_v1(linux_ol_string_v1(c, "profile_id"), 128) || !linux_ol_text_v1(session, 64) ||
        !g_regex_match_simple("^session-[0-9]+-[0-9]+$", session, 0, 0)) return FALSE;
    const char *keys[] = {"profile_token", "source_sha256", "config_sha256", "generation_sha256"};
    for (guint i = 0; i < G_N_ELEMENTS(keys); i++) if (!linux_ol_hex_v1(linux_ol_string_v1(c, keys[i]), 64)) return FALSE;
    if (json_object_has_member(c, "selected_capture")) {
        JsonNode *selected = linux_ol_selected_v1(c);
        if (selected == NULL) return FALSE;
        json_node_free(selected);
    }
    return TRUE;
}
static gboolean linux_ol_same_capture_v1(JsonObject *a, JsonObject *b) {
    const char *keys[] = {"session_id", "profile_id", "profile_token", "source_sha256", "config_sha256", "generation_sha256", "selected_capture", "local_roles_json", "external_final_node_id"};
    if (!linux_ol_capture_v1(a) || !linux_ol_capture_v1(b)) return FALSE;
    if (json_object_has_member(a, "extended_local_nodes") != json_object_has_member(b, "extended_local_nodes") ||
        (json_object_has_member(a, "extended_local_nodes") && json_object_get_int_member(a, "extended_local_nodes") != json_object_get_int_member(b, "extended_local_nodes"))) return FALSE;
    if (json_object_has_member(a, "extended_original_nodes") != json_object_has_member(b, "extended_original_nodes") ||
        (json_object_has_member(a, "extended_original_nodes") && json_object_get_int_member(a, "extended_original_nodes") != json_object_get_int_member(b, "extended_original_nodes"))) return FALSE;
    if (json_object_has_member(a, "paired_prefix_nodes") != json_object_has_member(b, "paired_prefix_nodes") ||
        (json_object_has_member(a, "paired_prefix_nodes") && json_object_get_int_member(a, "paired_prefix_nodes") != json_object_get_int_member(b, "paired_prefix_nodes"))) return FALSE;
    for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
        if (g_strcmp0(linux_ol_string_v1(a, keys[i]), linux_ol_string_v1(b, keys[i])) != 0) return FALSE;
    return TRUE;
}
static int linux_ol_label_kind_v1(JsonObject *n, int position, int count) {
    const char *prefixes[] = {"Cumulative path", "Cumulative local path", "Cumulative server path"};
    gboolean public_path = g_strcmp0(linux_ol_string_v1(n, "kind"), "public-path") == 0;
    char label[128];
    for (guint i = 0; i < G_N_ELEMENTS(prefixes); i++) {
        if (public_path) g_snprintf(label, sizeof(label), "%s through custom node %d of %d → Cloudflare edge", prefixes[i], position + 1, count);
        else g_snprintf(label, sizeof(label), "%s through node %d of %d", prefixes[i], position+1, count);
        if (g_strcmp0(linux_ol_string_v1(n, "label"), label) == 0) return (int)i;
    }
    return -1;
}
static JsonObject *linux_ol_custom_entry_v1(JsonObject *capture, JsonArray *nodes) {
    if (capture == NULL || json_object_has_member(capture, "selected_capture") ||
        json_object_has_member(capture, "extended_local_nodes") || nodes == NULL || json_array_get_length(nodes) != 3) return NULL;
    const char *kinds[] = {"public-path", "public-path", "private-node"};
    for (guint i = 0; i < G_N_ELEMENTS(kinds); i++) {
        JsonNode *value = json_array_get_element(nodes, i);
        if (value == NULL || !JSON_NODE_HOLDS_OBJECT(value)) return NULL;
        JsonObject *node = json_node_get_object(value);
        if (g_strcmp0(linux_ol_string_v1(node, "kind"), kinds[i]) || linux_ol_label_kind_v1(node, (int)i, 3) != 0) return NULL;
    }
    return json_array_get_object_element(nodes, 0);
}
static gboolean linux_ol_selected_node_v1(JsonObject *capture, JsonObject *node, int count);
static int linux_ol_extended_family_v1(JsonObject *capture, JsonArray *nodes, int count) {
    if (!capture || !nodes || count < (json_object_has_member(capture, "local_roles_json") ? 2 : 9) || count > 96 || json_array_get_length(nodes) != (guint)count ||
        json_object_has_member(capture, "selected_capture") || !linux_ol_number_v1(capture, "extended_local_nodes", count, count, TRUE)) return -1;
    int prefix = linux_ol_paired_prefix_v1(capture, count);
    if (prefix < 0) return -1;
    gboolean mapped = json_object_has_member(capture, "local_roles_json");
    g_autoptr(JsonNode) role_inventory = mapped ? linux_ol_local_roles_v1(capture, count) : NULL;
    if (mapped && (!role_inventory || prefix != 0 || json_object_has_member(capture, "paired_wireguard"))) return -1;
    JsonArray *roles = role_inventory ? json_node_get_array(role_inventory) : NULL;
    gboolean paired = TRUE, imported = TRUE, mixed = prefix > 0;
    for (int i = 0; i < count; i++) {
        JsonNode *raw = json_array_get_element(nodes, (guint)i);
        if (!raw || !JSON_NODE_HOLDS_OBJECT(raw)) return -1;
        const char *kind = linux_ol_string_v1(json_node_get_object(raw), "kind");
        if (mapped && g_strcmp0(kind, json_array_get_string_element(roles, (guint)i))) return -1;
        paired = paired && !g_strcmp0(kind, "private-node");
        imported = imported && !g_strcmp0(kind, i > 0 && i + 1 < count ? "public-path" : "private-node");
        mixed = mixed && !g_strcmp0(kind, i >= prefix && i + 1 < count ? "public-path" : "private-node");
    }
    return mapped ? 3 : prefix > 0 ? (mixed ? 2 : -1) : paired ? 1 : imported ? 0 : -1;
}
static gboolean linux_ol_bound_node_v1(JsonObject *n, int position, int count, JsonObject *capture, JsonObject *custom_entry, JsonArray *original_nodes) {
    const char *id = linux_ol_string_v1(n, "node_id"), *kind = linux_ol_string_v1(n, "kind");
    const char *role = position == 0 ? "entry" : position == count - 1 ? "exit" : "intermediate";
    gboolean public_path = g_strcmp0(kind, "public-path") == 0;
    if (capture && json_object_has_member(capture, "local_roles_json")) {
        const char *exit = linux_ol_string_v1(capture, "external_final_node_id");
        return position >= 0 && position < count && linux_ol_capture_v1(capture) &&
            linux_ol_extended_family_v1(capture, original_nodes, count) == 3 && json_array_get_object_element(original_nodes, (guint)position) == n &&
            linux_ol_text_v1(id, 64) && strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == strlen(id) &&
            (position != (exit ? 0 : count-1) || !g_strcmp0(id, linux_ol_string_v1(capture, "profile_id"))) && (!exit || position != count-1 || !g_strcmp0(id, exit)) &&
            !g_strcmp0(linux_ol_string_v1(n,"role"), role) && linux_ol_number_v1(n, "position", position, position, TRUE) &&
            linux_ol_label_kind_v1(n, position, count) == 0 && !g_strcmp0(linux_ol_string_v1(n,"measurement"),
                public_path ? "routed-https-response-after-tls" : "routed-private-response-including-connection");
    }
    if (capture && json_object_has_member(capture, "external_final_node_id")) {
        gboolean extended = json_object_has_member(capture, "extended_local_nodes");
        const char *exit = linux_ol_string_v1(capture, "external_final_node_id");
        return linux_ol_capture_v1(capture) && count >= 3 && count <= 96 && extended == (count > 8) &&
            (!extended || linux_ol_number_v1(capture, "extended_local_nodes", count, count, TRUE)) &&
            position >= 0 && position < count && original_nodes && json_array_get_length(original_nodes) == (guint)count &&
            json_array_get_object_element(original_nodes, (guint)position) == n && linux_ol_text_v1(id, 64) &&
            strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == strlen(id) &&
            (position || !strcmp(id, linux_ol_string_v1(capture, "profile_id"))) && (position != count - 1 || !strcmp(id, exit)) &&
            !g_strcmp0(kind, position ? "public-path" : "private-node") && !g_strcmp0(linux_ol_string_v1(n, "role"), role) &&
            linux_ol_number_v1(n, "position", position, position, TRUE) && linux_ol_label_kind_v1(n, position, count) == 0 &&
            !g_strcmp0(linux_ol_string_v1(n, "measurement"), position ? "routed-https-response-after-tls" : "routed-private-response-including-connection");
    }
    gboolean selected_public_exit = FALSE;
    if (public_path && position != count - 2 && linux_ol_label_kind_v1(n, position, count) != 0) {
        JsonNode *selected = capture != NULL ? linux_ol_selected_v1(capture) : NULL;
        if (selected == NULL) return FALSE;
        gboolean multiple = json_object_has_member(json_node_get_object(selected), "multiple_imported");
        gboolean registered = json_object_has_member(json_node_get_object(selected), "external_final") || json_object_has_member(json_node_get_object(selected), "registered_graph");
        json_node_free(selected);
        if (!multiple && !registered) return FALSE;
        selected_public_exit = registered && position == count-1 && original_nodes &&
            json_array_get_length(original_nodes) == (guint)count && json_array_get_object_element(original_nodes, (guint)position) == n &&
            linux_ol_selected_node_v1(capture, n, count);
    }
    gboolean extended = capture != NULL && json_object_has_member(capture, "extended_local_nodes");
    int family = extended ? linux_ol_extended_family_v1(capture, original_nodes, count) : -1;
    if (extended && (family < 0 || position < 0 || position >= count || json_array_get_object_element(original_nodes, (guint)position) != n)) return FALSE;
    gboolean valid_count = extended ? count > 8 && count <= 96 && !json_object_has_member(capture, "selected_capture") &&
        linux_ol_number_v1(capture, "extended_local_nodes", count, count, TRUE) && linux_ol_label_kind_v1(n, position, count) == 0 &&
        (family == 3 || public_path == ((family == 0 ? position > 0 : family == 2 && position >= linux_ol_paired_prefix_v1(capture, count)) && position < count - 1)) : count >= 2 && count <= 8;
    if (capture != NULL && json_object_has_member(capture, "extended_original_nodes"))
        valid_count = count > 8 && count <= 96 && linux_ol_number_v1(capture, "extended_original_nodes", count, count, TRUE) &&
            linux_ol_selected_node_v1(capture, n, count);
    return valid_count && position >= 0 && position < count && linux_ol_text_v1(id, 64) && strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == strlen(id) &&
        linux_ol_text_v1(linux_ol_string_v1(n, "label"), 256) && linux_ol_label_kind_v1(n, position, count) >= 0 && linux_ol_number_v1(n, "position", position, position, TRUE) &&
        g_strcmp0(linux_ol_string_v1(n, "role"), role) == 0 &&
        (g_strcmp0(kind, "private-node") == 0 || (public_path && position == 0 && count == 3 && n == custom_entry) || (public_path && count >= 3 && position > 0 && position < count - 1) || selected_public_exit) &&
        g_strcmp0(linux_ol_string_v1(n, "measurement"), public_path ? "routed-https-response-after-tls" : "routed-private-response-including-connection") == 0;
}
static gboolean linux_ol_selected_node_v1(JsonObject *capture, JsonObject *node, int count) {
    int position = (int)json_object_get_int_member(node, "position");
    if (!json_object_has_member(capture, "selected_capture")) return linux_ol_label_kind_v1(node, position, count) == 0;
    JsonNode *raw = linux_ol_selected_v1(capture);
    if (raw == NULL) return FALSE;
    JsonObject *selected = json_node_get_object(raw); JsonArray *nodes = linux_ol_array_v1(selected, "nodes");
    gboolean valid = position >= 0 && position < count && json_array_get_length(nodes) == (guint)count;
    if (valid) {
        JsonObject *original = json_array_get_object_element(nodes, (guint)position);
        const char *keys[] = {"node_id", "kind", "role"};
        for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
            if (g_strcmp0(linux_ol_string_v1(original, keys[i]), linux_ol_string_v1(node, keys[i]))) valid = FALSE;
        int execution = !g_strcmp0(linux_ol_string_v1(selected, "selected_execution"), "local") ? 1 : 2;
        if (linux_ol_label_kind_v1(node, position, count) != execution) valid = FALSE;
    }
    json_node_free(raw); return valid;
}
static gboolean linux_ol_receipt_v1(JsonObject *r, JsonObject *capture, JsonObject *node, int count, gboolean current, JsonArray *original_nodes) {
    int position = (int)json_object_get_int_member(node, "position");
    if (!linux_ol_bound_node_v1(node, position, count, capture, linux_ol_custom_entry_v1(capture, original_nodes), original_nodes) || !linux_ol_selected_node_v1(capture, node, count)) return FALSE;
    gboolean public_path = g_strcmp0(linux_ol_string_v1(node, "kind"), "public-path") == 0;
    if (!linux_ol_number_v1(r, "schema", 1, 1, TRUE) || !linux_ol_number_v1(r, "position", position, position, TRUE) ||
        g_strcmp0(linux_ol_string_v1(r, "node_id"), linux_ol_string_v1(node, "node_id")) != 0 ||
        !linux_ol_hex_v1(linux_ol_string_v1(r, "request_id"), 32) || !linux_ol_hex_v1(linux_ol_string_v1(r, "generation_sha256"), 64) ||
        g_strcmp0(linux_ol_string_v1(r, "source_sha256"), linux_ol_string_v1(capture, "source_sha256")) != 0 ||
        g_strcmp0(linux_ol_string_v1(r, "config_sha256"), linux_ol_string_v1(capture, "config_sha256")) != 0 ||
        (current && g_strcmp0(linux_ol_string_v1(r, "generation_sha256"), linux_ol_string_v1(capture, "generation_sha256")) != 0) ||
        !linux_ol_number_v1(r, "measured_at", 1, (double)(g_get_real_time()/1000 + 1000), TRUE)) return FALSE;
    JsonObject *result = linux_ol_object_v1(r, "result"), *b = linux_ol_object_v1(result, "benchmark"), *d = linux_ol_object_v1(b, "distribution");
    gboolean ready = FALSE; const char *failure = linux_ol_string_v1(result, "failure");
    const char *keys[] = {"node_id", "kind", "role"};
    for (guint i = 0; i < G_N_ELEMENTS(keys); i++)
        if (g_strcmp0(linux_ol_string_v1(result, keys[i]), linux_ol_string_v1(node, keys[i])) != 0) return FALSE;
    if (g_strcmp0(linux_ol_string_v1(result, "label"), linux_ol_string_v1(node, "label"))) return FALSE;
    const char *unrelated[] = {"idle", "download", "upload", "response"};
    for (guint i = 0; i < G_N_ELEMENTS(unrelated); i++) {
        JsonNode *extra = json_object_get_member(result, unrelated[i]);
        if (extra != NULL && !JSON_NODE_HOLDS_NULL(extra)) return FALSE;
    }
    const char *endpoint = linux_ol_string_v1(b, "endpoint");
    if (!linux_ol_bool_v1(result, "ready", &ready) || !ready || (failure != NULL && *failure) ||
        (result != NULL && json_object_has_member(result, "failure") && failure == NULL) ||
        !linux_ol_number_v1(b, "schema", 1, 1, TRUE) || !linux_ol_number_v1(b, "attempts", 50, 50, TRUE) ||
        !linux_ol_number_v1(b, "failed", 0, 0, TRUE) || !linux_ol_number_v1(d, "samples", 50, 50, TRUE) ||
        g_strcmp0(linux_ol_string_v1(b, "measurement"), linux_ol_string_v1(node, "measurement")) != 0 ||
        (b != NULL && json_object_has_member(b, "endpoint") && endpoint == NULL) ||
        (public_path ? g_strcmp0(endpoint, "https://speed.cloudflare.com/__down?bytes=1") != 0 : endpoint != NULL && *endpoint)) return FALSE;
    double maximum = public_path ? 5000 : 2000;
    const char *times[] = {"min_ms", "median_ms", "average_ms", "p90_ms", "max_ms"};
    for (guint i = 0; i < G_N_ELEMENTS(times); i++) if ((!linux_ol_number_v1(d, times[i], 0, maximum, FALSE) || json_object_get_double_member(d, times[i]) <= 0)) return FALSE;
    double min = json_object_get_double_member(d, "min_ms"), max = json_object_get_double_member(d, "max_ms");
    double median = json_object_get_double_member(d, "median_ms"), p90 = json_object_get_double_member(d, "p90_ms");
    return min <= median && median <= p90 && p90 <= max && linux_ol_number_v1(d, "average_ms", min, max, FALSE) &&
        linux_ol_number_v1(b, "trimmed_mean_ms", min, max, FALSE) && linux_ol_number_v1(d, "jitter_ms", 0, max-min+1e-9, FALSE);
}
static void linux_ol_message_v1(LinuxOrderedLatencyV1 *s, const char *message) {
    g_free(s->message); s->message = g_strdup(message);
}
static gboolean linux_ol_settled_v1(LinuxOrderedLatencyV1 *s) {
    if (s->request != NULL && !(s->complete && s->drained)) return FALSE;
    for (int i = 0; i < OL_JOBS_V1; i++) if (s->jobs[i] != NULL) return FALSE;
    return TRUE;
}
static gboolean linux_ol_job_v1(LinuxOrderedLatencyV1 *s, int kind) {
    if (s->detaching || s->jobs[kind] != NULL) return FALSE;
    char *path = g_strdup("/api/speed-lab/ordered-latency"), *body = NULL;
    if (kind == OL_POLL_V1) { g_free(path); path = g_strdup_printf("/api/speed-lab/ordered-latency?request_id=%s", s->request); }
    if (kind == OL_START_V1 || kind == OL_CANCEL_V1) {
        JsonObject *o = json_object_new();
        json_object_set_member(o, "capture", json_node_copy(s->capture));
        JsonObject *node = json_array_get_object_element(json_node_get_array(s->nodes), (guint)s->position);
        json_object_set_string_member(o, "node_id", linux_ol_string_v1(node, "node_id"));
        json_object_set_int_member(o, "position", s->position); json_object_set_string_member(o, "request_id", s->request);
        JsonNode *n = json_node_new(JSON_NODE_OBJECT); json_node_take_object(n, o);
        JsonGenerator *g = json_generator_new(); json_generator_set_root(g, n); body = json_generator_to_data(g, NULL);
        g_object_unref(g); json_node_free(n);
        if (kind == OL_CANCEL_V1) { g_free(path); path = g_strdup("/api/speed-lab/ordered-latency/cancel"); }
    }
    s->jobs[kind] = rv_http_start_method_v17(path, body != NULL ? body : "", 6000, "Ordered hop responses", kind == OL_INFO_V1 || kind == OL_POLL_V1);
    s->job_generation[kind] = s->generation; g_free(path); g_free(body); return s->jobs[kind] != NULL;
}
static gboolean linux_ol_receive_v1(LinuxOrderedLatencyV1 *s, JsonObject *reply, gboolean initial) {
    JsonObject *capture = linux_ol_object_v1(reply, "capture"), *status = linux_ol_object_v1(reply, "status");
    const char *request = linux_ol_string_v1(reply, "request_id"), *stage = linux_ol_string_v1(status, "stage"), *failure = linux_ol_string_v1(status, "failure");
    gboolean complete = FALSE, drained = FALSE; JsonArray *results = linux_ol_array_v1(status, "results");
    if (request == NULL && initial && !json_object_has_member(reply, "request_id")) request = "";
    if (!linux_ol_number_v1(reply, "schema", 1, 1, TRUE) || !linux_ol_capture_v1(capture) ||
        !linux_ol_bool_v1(status, "complete", &complete) || !linux_ol_bool_v1(status, "drained", &drained) || (drained && !complete) ||
        !linux_ol_text_v1(stage, 128) || request == NULL || g_strcmp0(linux_ol_string_v1(status, "request_id"), request) != 0 ||
        (failure != NULL && strlen(failure) > 512) || (status != NULL && json_object_has_member(status, "failure") && failure == NULL) ||
        results == NULL || json_array_get_length(results) > 8) return FALSE;
    if (initial) {
        JsonArray *nodes = linux_ol_array_v1(reply, "nodes"), *history = linux_ol_array_v1(reply, "history");
        if (s->invalid || s->capture != NULL || g_strcmp0(linux_ol_string_v1(capture, "profile_id"), s->displayed) != 0 || *request ||
            strcmp(stage, "idle") || !complete || !drained || nodes == NULL || json_array_get_length(nodes) < 2 || json_array_get_length(nodes) > ((json_object_has_member(capture, "extended_local_nodes") || json_object_has_member(capture, "extended_original_nodes")) ? 96u : 8u) ||
            (history == NULL && json_object_has_member(reply, "history")) || (history != NULL && json_array_get_length(history) > 128)) return FALSE;
        JsonObject *custom_entry = linux_ol_custom_entry_v1(capture, nodes);
        for (guint i = 0; i < json_array_get_length(nodes); i++) {
            JsonNode *n = json_array_get_element(nodes, i);
            if (!JSON_NODE_HOLDS_OBJECT(n) || !linux_ol_bound_node_v1(json_node_get_object(n), (int)i, (int)json_array_get_length(nodes), capture, custom_entry, nodes)) return FALSE;
            if (!linux_ol_selected_node_v1(capture, json_node_get_object(n), (int)json_array_get_length(nodes))) return FALSE;
            if (i > 0 && linux_ol_label_kind_v1(json_node_get_object(n), (int)i, (int)json_array_get_length(nodes)) != linux_ol_label_kind_v1(json_array_get_object_element(nodes, 0), 0, (int)json_array_get_length(nodes))) return FALSE;
            for (guint j = 0; j < i; j++) if (!g_strcmp0(linux_ol_string_v1(json_node_get_object(n), "node_id"), linux_ol_string_v1(json_array_get_object_element(nodes, j), "node_id"))) return FALSE;
        }
        for (guint i = 0; history != NULL && i < json_array_get_length(history); i++) {
            JsonNode *n = json_array_get_element(history, i);
            if (!JSON_NODE_HOLDS_OBJECT(n) || !linux_ol_number_v1(json_node_get_object(n), "position", 0, json_array_get_length(nodes)-1, TRUE)) return FALSE;
            JsonObject *r = json_node_get_object(n); guint position = (guint)json_object_get_int_member(r, "position");
            if (!linux_ol_receipt_v1(r, capture, json_array_get_object_element(nodes, position), (int)json_array_get_length(nodes), FALSE, nodes)) return FALSE;
        }
        s->capture = json_node_copy(json_object_get_member(reply, "capture")); s->nodes = json_node_copy(json_object_get_member(reply, "nodes"));
        if (history != NULL) s->history = json_node_copy(json_object_get_member(reply, "history"));
        else { s->history = json_node_new(JSON_NODE_ARRAY); json_node_take_array(s->history, json_array_new()); }
        for (guint i = 0; i < json_array_get_length(nodes); i++) {
            JsonObject *n = json_array_get_object_element(nodes, i);
            char *label = g_strdup_printf("%u. %s — %s", i+1, linux_ol_string_v1(n, "label"), linux_ol_string_v1(n, "role"));
            gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s->hops), label); g_free(label);
        }
        gtk_combo_box_set_active(GTK_COMBO_BOX(s->hops), 0);
        linux_ol_message_v1(s, "Choose a hop. Saved results show when that route was measured."); return TRUE;
    }
    if (!linux_ol_same_capture_v1(capture, s->capture != NULL ? json_node_get_object(s->capture) : NULL) ||
        s->request == NULL || strcmp(request, s->request) || !linux_ol_number_v1(reply, "position", s->position, s->position, TRUE)) return FALSE;
    JsonObject *node = json_array_get_object_element(json_node_get_array(s->nodes), (guint)s->position);
    if (g_strcmp0(linux_ol_string_v1(reply, "node_id"), linux_ol_string_v1(node, "node_id"))) return FALSE;
    if (s->complete && s->drained) return TRUE; /* An older admitted response cannot undo a tombstone. */
    JsonNode *record = json_object_get_member(reply, "receipt");
    if (record != NULL && !JSON_NODE_HOLDS_NULL(record)) {
        if (!JSON_NODE_HOLDS_OBJECT(record) || !complete || !drained || strcmp(stage, "complete") || (failure != NULL && *failure) ||
            g_strcmp0(linux_ol_string_v1(json_node_get_object(record), "request_id"), s->request) ||
            !linux_ol_receipt_v1(json_node_get_object(record), capture, node, (int)json_array_get_length(json_node_get_array(s->nodes)), TRUE, json_node_get_array(s->nodes))) return FALSE;
        if (s->invalid) {
            /* A locally invalidated view cannot adopt results, but this exact
             * original durable receipt still proves native cleanup. */
            s->complete = complete; s->drained = drained;
            linux_ol_message_v1(s, "Measurement context changed; original cleanup finished. Reopen to read saved history.");
            return TRUE;
        }
        JsonArray *next = json_array_new(), *old = json_node_get_array(s->history);
        for (guint i = 0; i < json_array_get_length(old); i++) {
            JsonObject *r = json_array_get_object_element(old, i);
            if (json_array_get_length(next) < 127 && g_strcmp0(linux_ol_string_v1(r, "node_id"), linux_ol_string_v1(node, "node_id"))) json_array_add_element(next, json_node_copy(json_array_get_element(old, i)));
        }
        json_array_add_element(next, json_node_copy(record)); json_node_free(s->history); s->history = json_node_new(JSON_NODE_ARRAY); json_node_take_array(s->history, next);
        linux_ol_message_v1(s, s->cancelled ? "The test finished before cancellation; its 50 responses were saved." : "Saved 50 responses for the selected hop.");
    } else if (complete && drained) {
        if (!strcmp(stage, "complete") && (failure == NULL || !*failure)) return FALSE;
        linux_ol_message_v1(s, "Test stopped; previous saved history is unchanged.");
    } else if (!s->cancelled && !s->closing) linux_ol_message_v1(s, "Measuring 50 responses through the selected hop…");
    s->complete = complete; s->drained = drained; return TRUE;
}
static void linux_ol_render_v1(LinuxOrderedLatencyV1 *s) {
    if (s->dialog == NULL) return;
    gtk_label_set_text(GTK_LABEL(s->message_label), s->message != NULL ? s->message : "");
    gboolean idle = linux_ol_settled_v1(s) && !s->invalid && !s->closing && s->capture != NULL;
    gtk_widget_set_sensitive(s->retest, idle); gtk_widget_set_sensitive(s->hops, idle);
    gtk_widget_set_sensitive(s->cancel, s->request != NULL && !(s->complete && s->drained));
    GString *text = g_string_new("Private entry and exit: HTTP response including connection setup.\nPublic middle: routed HTTPS response after TLS setup. Times are not interchangeable with direct-node rankings.\n\n");
    if (s->history != NULL) {
        JsonArray *history = json_node_get_array(s->history);
        for (guint i = 0; i < json_array_get_length(history); i++) {
            JsonObject *r = json_array_get_object_element(history, i), *b = linux_ol_object_v1(linux_ol_object_v1(r, "result"), "benchmark"), *d = linux_ol_object_v1(b, "distribution");
            guint position = (guint)json_object_get_int_member(r, "position"); JsonObject *n = json_array_get_object_element(json_node_get_array(s->nodes), position);
            GDateTime *date = g_date_time_new_from_unix_local(json_object_get_int_member(r, "measured_at")/1000); char *stamp = date != NULL ? g_date_time_format(date, "%Y-%m-%d %H:%M:%S %Z") : g_strdup("Date unavailable");
            g_string_append_printf(text, "%u. %s (%s) — saved %s\n50 responses: median %.2f ms · trimmed mean %.2f ms\nMin %.2f · average %.2f · p90 %.2f · max %.2f · jitter %.2f ms\n\n", position+1, linux_ol_string_v1(n, "label"), linux_ol_string_v1(n, "role"), stamp,
                json_object_get_double_member(d, "median_ms"), json_object_get_double_member(b, "trimmed_mean_ms"), json_object_get_double_member(d, "min_ms"), json_object_get_double_member(d, "average_ms"), json_object_get_double_member(d, "p90_ms"), json_object_get_double_member(d, "max_ms"), json_object_get_double_member(d, "jitter_ms"));
            g_free(stamp); if (date != NULL) g_date_time_unref(date);
        }
    }
    if (s->history == NULL || json_array_get_length(json_node_get_array(s->history)) == 0) g_string_append(text, "No saved 50-response measurements for this route.");
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(s->history_view)), text->str, -1); g_string_free(text, TRUE);
}
static void linux_ol_cancel_v1(LinuxOrderedLatencyV1 *s) {
    if (s->request == NULL || (s->complete && s->drained)) return;
    s->cancelled = TRUE;
    linux_ol_message_v1(s, "Cancelling the captured request; waiting for native cleanup and HTTP workers.");
    gint64 now = g_get_monotonic_time();
    if (s->jobs[OL_CANCEL_V1] == NULL && now >= s->next_cancel) {
        (void)linux_ol_job_v1(s, OL_CANCEL_V1); s->next_cancel = now + G_TIME_SPAN_SECOND/2;
    }
}
static gboolean linux_ol_start_v1(LinuxOrderedLatencyV1 *s) {
    if (s->invalid || s->closing || s->capture == NULL || !linux_ol_settled_v1(s) || g_strcmp0(active_router_id(s->app), s->displayed)) return FALSE;
    int position = gtk_combo_box_get_active(GTK_COMBO_BOX(s->hops)); if (position < 0 || s->nodes == NULL || (guint)position >= json_array_get_length(json_node_get_array(s->nodes))) return FALSE;
    char *uuid = g_uuid_string_random(); GString *request = g_string_new(NULL);
    for (const char *p = uuid; *p; p++) if (*p != '-') g_string_append_c(request, *p);
    g_free(uuid); g_free(s->request); s->request = g_string_free(request, FALSE); s->position = position;
    s->generation++; s->complete = FALSE; s->drained = FALSE; s->cancelled = FALSE;
    s->next_poll = 0; s->next_cancel = 0; s->deadline = g_get_monotonic_time() + 100*G_TIME_SPAN_SECOND;
    if (!linux_ol_job_v1(s, OL_START_V1)) {
        g_clear_pointer(&s->request, g_free); s->complete = TRUE; s->drained = TRUE;
        linux_ol_message_v1(s, "No HTTP worker was created; no measurement was started."); return FALSE;
    }
    linux_ol_message_v1(s, "Measuring 50 responses through the selected hop…"); return TRUE;
}
static void linux_ol_free_v1(LinuxOrderedLatencyV1 *s) {
    if (s->parent != NULL && s->parent_destroy != 0) g_signal_handler_disconnect(s->parent, s->parent_destroy);
    g_clear_pointer(&s->capture, json_node_free); g_clear_pointer(&s->nodes, json_node_free); g_clear_pointer(&s->history, json_node_free);
    g_free(s->displayed); g_free(s->request); g_free(s->message); g_free(s);
}
static gboolean linux_ol_tick_v1(gpointer data) {
    LinuxOrderedLatencyV1 *s = data;
    if (!s->detaching && g_strcmp0(active_router_id(s->app), s->displayed)) { s->invalid = TRUE; linux_ol_cancel_v1(s); }
    for (int kind = 0; kind < OL_JOBS_V1; kind++) {
        RVHttpJobV16 *job = s->jobs[kind]; if (job == NULL || !rv_http_ready_v16(job)) continue;
        s->jobs[kind] = NULL;
        if (!s->detaching && s->job_generation[kind] == s->generation) {
            gboolean ok = !atomic_load(&job->cancelled) && job->result == CURLE_OK && job->length <= 1048576 && job->status >= 200 && job->status < 300;
            JsonNode *root = ok ? parse_json(job->response) : NULL; JsonObject *reply = root != NULL && JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
            if (reply != NULL && linux_ol_receive_v1(s, reply, kind == OL_INFO_V1)) {
                /* Receipt validation above is the sole native-drain authority. */
            } else if (kind == OL_INFO_V1 || !(s->complete && s->drained)) {
                if (kind == OL_INFO_V1 || ok) s->invalid = TRUE;
                linux_ol_message_v1(s, "Measurement response unavailable or rejected; saved history is unchanged.");
                if (s->request != NULL) linux_ol_cancel_v1(s);
            }
            if (root != NULL) json_node_free(root);
        }
        rv_http_free_v16(job);
    }
    if (s->detaching) {
        for (int i = 0; i < OL_JOBS_V1; i++) if (s->jobs[i] != NULL) return G_SOURCE_CONTINUE;
        s->timer = 0; linux_ol_free_v1(s); return G_SOURCE_REMOVE;
    }
    gint64 now = g_get_monotonic_time();
    if (s->request != NULL && !(s->complete && s->drained)) {
        if (now >= s->deadline || s->cancelled || s->invalid || s->closing) linux_ol_cancel_v1(s);
        if (s->jobs[OL_POLL_V1] == NULL && now >= s->next_poll) { (void)linux_ol_job_v1(s, OL_POLL_V1); s->next_poll = now + G_TIME_SPAN_SECOND/2; }
    }
    linux_ol_render_v1(s);
    if (s->closing && linux_ol_settled_v1(s)) {
        GtkWidget *parent = s->parent_closing ? s->parent : NULL; if (parent != NULL) g_object_ref(parent);
        gtk_widget_destroy(s->dialog);
        if (parent != NULL) { gtk_window_close(GTK_WINDOW(parent)); g_object_unref(parent); }
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}
static void linux_ol_destroy_v1(GtkWidget *widget, gpointer data) {
    (void)widget; LinuxOrderedLatencyV1 *s = data;
    if (s->timer != 0) { g_source_remove(s->timer); s->timer = 0; }
    if (s->parent != NULL && g_object_get_data(G_OBJECT(s->parent), "router-vpn-ordered-latency-v1") == s) g_object_set_data(G_OBJECT(s->parent), "router-vpn-ordered-latency-v1", NULL);
    s->dialog = NULL; s->app = NULL; s->detaching = TRUE; s->generation++;
    for (int i = 0; i < OL_JOBS_V1; i++) rv_http_cancel_v16(s->jobs[i]);
    s->timer = g_timeout_add(50, linux_ol_tick_v1, s);
}
static void linux_ol_parent_destroy_v1(GtkWidget *widget, gpointer data) {
    (void)widget; LinuxOrderedLatencyV1 *s = data; s->parent = NULL; s->parent_destroy = 0;
    /* The existing checked controller shutdown proves native cleanup before
     * parent destruction. Join our original HTTP workers before global CURL exit. */
    if (s->dialog != NULL) gtk_widget_destroy(s->dialog);
    if (s->timer != 0) { g_source_remove(s->timer); s->timer = 0; }
    for (int i = 0; i < OL_JOBS_V1; i++) rv_http_cancel_v16(s->jobs[i]);
    for (int i = 0; i < OL_JOBS_V1; i++) { rv_http_free_v16(s->jobs[i]); s->jobs[i] = NULL; }
    linux_ol_free_v1(s);
}
static gboolean linux_ol_close_v1(LinuxOrderedLatencyV1 *s) {
    s->closing = TRUE;
    if (!linux_ol_settled_v1(s)) { linux_ol_cancel_v1(s); linux_ol_render_v1(s); return FALSE; }
    gtk_widget_destroy(s->dialog); return TRUE;
}
static gboolean linux_ordered_latency_parent_delete_v1(GtkWidget *widget, GdkEvent *event, gpointer data) {
    (void)widget; (void)event; App *app = data;
    LinuxOrderedLatencyV1 *s = g_object_get_data(G_OBJECT(app->window), "router-vpn-ordered-latency-v1");
    if (s == NULL || linux_ol_settled_v1(s)) return FALSE;
    s->parent_closing = TRUE; s->closing = TRUE; linux_ol_cancel_v1(s); linux_ol_render_v1(s); return TRUE;
}
static gboolean linux_ol_delete_v1(GtkWidget *widget, GdkEvent *event, gpointer data) {
    (void)widget; (void)event; (void)linux_ol_close_v1(data); return TRUE;
}
static void linux_ol_response_v1(GtkDialog *dialog, int response, gpointer data) {
    (void)dialog; LinuxOrderedLatencyV1 *s = data;
    if (response == 1) (void)linux_ol_start_v1(s);
    else if (response == 2) linux_ol_cancel_v1(s);
    else if (response == GTK_RESPONSE_CLOSE || response == GTK_RESPONSE_DELETE_EVENT) { (void)linux_ol_close_v1(s); return; }
    linux_ol_render_v1(s);
}
static void linux_ordered_latency_open_v1(App *app) {
    if (app == NULL || app->window == NULL) return;
    LinuxOrderedLatencyV1 *old = g_object_get_data(G_OBJECT(app->window), "router-vpn-ordered-latency-v1");
    if (old != NULL && old->dialog != NULL) { gtk_window_present(GTK_WINDOW(old->dialog)); return; }
    const char *displayed = active_router_id(app); if (!linux_ol_text_v1(displayed, 128)) { append_diag(app, "Connect the selected ordered route first."); return; }
    LinuxOrderedLatencyV1 *s = g_new0(LinuxOrderedLatencyV1, 1); s->app = app; s->parent = app->window; s->displayed = g_strdup(displayed);
    s->generation = 1; s->complete = TRUE; s->drained = TRUE; linux_ol_message_v1(s, "Reading the connected ordered route…");
    s->dialog = gtk_dialog_new_with_buttons("50 responses through each hop", GTK_WINDOW(app->window), GTK_DIALOG_DESTROY_WITH_PARENT,
        "Retest 50 responses", 1, "Cancel test", 2, "Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(s->dialog), 800, 520); gtk_widget_set_size_request(s->dialog, 600, 360);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(s->dialog)); gtk_container_set_border_width(GTK_CONTAINER(area), 16);
    s->hops = gtk_combo_box_text_new(); gtk_box_pack_start(GTK_BOX(area), s->hops, FALSE, FALSE, 5);
    s->message_label = gtk_label_new(s->message); gtk_label_set_line_wrap(GTK_LABEL(s->message_label), TRUE); gtk_label_set_xalign(GTK_LABEL(s->message_label), 0);
    gtk_box_pack_start(GTK_BOX(area), s->message_label, FALSE, FALSE, 5);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL); s->history_view = gtk_text_view_new(); gtk_text_view_set_editable(GTK_TEXT_VIEW(s->history_view), FALSE); gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(s->history_view), GTK_WRAP_WORD_CHAR);
    gtk_container_add(GTK_CONTAINER(scroll), s->history_view); gtk_box_pack_start(GTK_BOX(area), scroll, TRUE, TRUE, 5);
    s->retest = gtk_dialog_get_widget_for_response(GTK_DIALOG(s->dialog), 1); s->cancel = gtk_dialog_get_widget_for_response(GTK_DIALOG(s->dialog), 2);
    g_object_set_data(G_OBJECT(s->parent), "router-vpn-ordered-latency-v1", s); g_object_set_data(G_OBJECT(s->dialog), "ordered-latency-state", s);
    g_signal_connect(s->dialog, "response", G_CALLBACK(linux_ol_response_v1), s); g_signal_connect(s->dialog, "delete-event", G_CALLBACK(linux_ol_delete_v1), s); g_signal_connect(s->dialog, "destroy", G_CALLBACK(linux_ol_destroy_v1), s);
    s->parent_destroy = g_signal_connect(s->parent, "destroy", G_CALLBACK(linux_ol_parent_destroy_v1), s);
    if (!linux_ol_job_v1(s, OL_INFO_V1)) { s->invalid = TRUE; linux_ol_message_v1(s, "The connected route could not be requested."); }
    linux_ol_render_v1(s); gtk_widget_show_all(s->dialog); s->timer = g_timeout_add(50, linux_ol_tick_v1, s);
}
