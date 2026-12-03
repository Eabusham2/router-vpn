/* Full non-secret connection profile CRUD for the Linux map-first shell. */
#include "routervpn-ordered-nodes-v1.inc"
#include "routervpn-custom-store-v18.inc"
static gboolean linux_profile_selection_v11(gboolean *enabled, char **entry, char **exit, char **mode, char **entry_mode) {
    GKeyFile *key = linux_unified_load_keyfile_v8();
    GError *error = NULL;
    gboolean on = g_key_file_get_boolean(key, "connection-profile-selection", "enabled", &error);
    if (error != NULL) {
        g_error_free(error);
        error = NULL;
        on = FALSE;
    }
    char *a = g_key_file_get_string(key, "connection-profile-selection", "entry", NULL);
    char *b = g_key_file_get_string(key, "connection-profile-selection", "exit", NULL);
    char *m = g_key_file_get_string(key, "connection-profile-selection", "exit_mode", NULL);
    char *em = g_key_file_get_string(key, "connection-profile-selection", "entry_mode", NULL);
    g_key_file_unref(key);
    /* A new, unstaged selection starts with SS. A missing/unknown saved mode
     * stays unavailable until the user explicitly chooses its replacement. */
    if (m == NULL) m = g_strdup(on ? "" : "shadowsocks");
    if (a == NULL) {
        a = g_strdup("");
    }
    if (b == NULL) {
        b = g_strdup("");
    }
    if (enabled != NULL) *enabled = on;
    if (entry != NULL) *entry = a; else g_free(a);
    if (exit != NULL) *exit = b; else g_free(b);
    if (mode != NULL) *mode = m; else g_free(m);
    if (entry_mode != NULL) *entry_mode = em != NULL ? em : g_strdup(""); else g_free(em);
    return on;
}

static void linux_profile_store_selection_v11(gboolean enabled, const char *entry, const char *exit, const char *mode, const char *entry_mode) {
    GKeyFile *key = linux_unified_load_keyfile_v8();
    g_key_file_set_boolean(key, "connection-profile-selection", "enabled", enabled);
    g_key_file_set_string(key, "connection-profile-selection", "entry", enabled && entry != NULL ? entry : "");
    g_key_file_set_string(key, "connection-profile-selection", "exit", enabled && exit != NULL ? exit : "");
    g_key_file_set_string(key, "connection-profile-selection", "exit_mode", enabled ? (mode != NULL ? mode : "") : "shadowsocks");
    g_key_file_set_string(key, "connection-profile-selection", "entry_mode", enabled && entry_mode != NULL ? entry_mode : "");
    linux_unified_save_keyfile_v8(key);
    g_key_file_unref(key);
}

static GtkWidget *linux_profile_find_button_v11(GtkWidget *root, const char *label) {
    if (root == NULL) return NULL;
    if (GTK_IS_BUTTON(root) && g_strcmp0(gtk_button_get_label(GTK_BUTTON(root)), label) == 0) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *found = NULL;
    for (GList *it = children; it != NULL && found == NULL; it = it->next) {
        found = linux_profile_find_button_v11(GTK_WIDGET(it->data), label);
    }
    g_list_free(children);
    return found;
}

static gboolean linux_profile_stage_custom_v11(GKeyFile *key, const char *mode, JsonArray *layers, JsonArray *transports, GError **error) {
    if (!g_str_has_prefix(mode, "custom:")) return TRUE;
    guint layer_count = layers ? json_array_get_length(layers) : 0;
    guint transport_count = transports ? json_array_get_length(transports) : 0;
    gboolean ordered = transport_count > 0;
    if (ordered && layer_count) { g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, "CUSTOM profile cannot contain both layers and ordered transports."); return FALSE; }
    if (ordered) layers = transports;
    guint count = ordered ? transport_count : layer_count;
    if (!count || count > (ordered ? 8u : 32u)) {
        g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, ordered ? "The saved CUSTOM profile must contain 1–8 complete transports. Refresh the profile." : "The saved CUSTOM profile must contain 1–32 layers. Refresh the profile.");
        return FALSE;
    }
    g_autoptr(GString) joined = g_string_new("");
    for (guint i = 0; i < count; i++) {
        JsonNode *item = json_array_get_element(layers, i);
        const char *layer = item && JSON_NODE_HOLDS_VALUE(item) && json_node_get_value_type(item) == G_TYPE_STRING ? json_node_get_string(item) : NULL;
        if (!layer || !layer[0] || strlen(layer) > 64 || strspn(layer, "abcdefghijklmnopqrstuvwxyz0123456789._-") != strlen(layer)) {
            g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, "The saved CUSTOM profile contains an invalid layer. Refresh the profile.");
            return FALSE;
        }
        if (i) g_string_append_c(joined, ',');
        g_string_append(joined, layer);
    }
    if (ordered && !linux_custom_transports_valid_v18(joined->str)) { g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, "CUSTOM requires 1–8 canonical complete transports."); return FALSE; }
    const char *name = mode + strlen("custom:");
    if (!linux_custom_target_v18(key, NULL, name, TRUE, error)) return FALSE;
    g_autofree char *group = g_strconcat("preset:", name, NULL);
    g_key_file_set_string(key, group, ordered ? "transports" : "layers", joined->str);
    g_key_file_remove_key(key, group, ordered ? "layers" : "transports", NULL);
    return TRUE;
}

#include "routervpn-profile-load-v1.inc"

static char *linux_profile_setup_body_v11(LinuxUnifiedV8 *state, const char *name, const char *id, gboolean multihop, const char *entry, const char *exit, const char *exit_mode, const char *execution, const char *entry_mode) {
    if (multihop && (entry == NULL || !entry[0] || exit == NULL || !exit[0] || g_strcmp0(entry, exit) == 0 ||
        !linux_multihop_exit_supported_v22(exit_mode) || !linux_multihop_execution_supported_v22(execution) || !linux_multihop_entry_supported_v23(entry_mode))) return NULL;
    const char *selected_mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->mode));
    if (selected_mode == NULL || selected_mode[0] == '\0' || g_strcmp0(selected_mode, "action:create-custom") == 0) return NULL;
    gboolean ordered = FALSE;
    char *layers = linux_unified_custom_values_v18(selected_mode, &ordered);
    if (g_str_has_prefix(selected_mode, "custom:") && (!layers || !layers[0])) { g_free(layers); return NULL; }
    JsonBuilder *builder = json_builder_new();
    json_builder_begin_object(builder);
    if (id != NULL && id[0]) {
        json_builder_set_member_name(builder, "id");
        json_builder_add_string_value(builder, id);
    }
    json_builder_set_member_name(builder, "name"); json_builder_add_string_value(builder, name != NULL ? name : "");
    json_builder_set_member_name(builder, "mode"); json_builder_add_string_value(builder, selected_mode);
    json_builder_set_member_name(builder, ordered ? "custom_transports" : "custom_layers"); json_builder_begin_array(builder);
    if (layers != NULL) {
        gchar **parts = g_strsplit(layers, ",", -1);
        for (guint i = 0; parts != NULL && parts[i] != NULL; i++) {
            g_strstrip(parts[i]);
            if (parts[i][0]) json_builder_add_string_value(builder, parts[i]);
        }
        g_strfreev(parts);
    }
    json_builder_end_array(builder);
    json_builder_set_member_name(builder, ordered ? "custom_layers" : "custom_transports"); json_builder_begin_array(builder); json_builder_end_array(builder);
    json_builder_set_member_name(builder, "multihop_enabled"); json_builder_add_boolean_value(builder, multihop);
    json_builder_set_member_name(builder, "multihop_entry_id"); json_builder_add_string_value(builder, multihop && entry != NULL ? entry : "");
    json_builder_set_member_name(builder, "multihop_entry_mode"); json_builder_add_string_value(builder, multihop ? entry_mode : "");
    json_builder_set_member_name(builder, "multihop_exit_id"); json_builder_add_string_value(builder, multihop && exit != NULL ? exit : "");
    json_builder_set_member_name(builder, "multihop_exit_mode"); json_builder_add_string_value(builder, multihop ? exit_mode : "");
    json_builder_set_member_name(builder, "multihop_execution"); json_builder_add_string_value(builder, multihop ? execution : "");
    json_builder_end_object(builder);
    JsonNode *root = json_builder_get_root(builder);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_root(gen, root);
    char *body = json_generator_to_data(gen, NULL);
    g_object_unref(gen);
    json_node_free(root);
    g_object_unref(builder);
    g_free(layers);
    return body;
}

static void linux_profile_populate_nodes_v11(GtkWidget *entry, GtkWidget *exit, GtkWidget *entry_mode, const char *want_entry, const char *want_exit, const char *want_mode) {
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(entry));
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(exit));
    g_object_set_data(G_OBJECT(entry_mode), "routervpn-entry-catalog", NULL);
    linux_multihop_entry_choices_v23(entry_mode, NULL, want_mode);
    Buffer out = {0};
    char *err = NULL;
    if (api_request("/api/multihop/status", "GET", NULL, 6000, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *obj = json_node_get_object(root);
            JsonNode *catalog = json_object_get_member(obj, "supported_entry_modes");
            if (catalog != NULL && JSON_NODE_HOLDS_ARRAY(catalog)) {
                JsonArray *entries = json_node_get_array(catalog);
                g_object_set_data_full(G_OBJECT(entry_mode), "routervpn-entry-catalog", json_array_ref(entries), (GDestroyNotify)json_array_unref);
                linux_multihop_entry_choices_v23(entry_mode, entries, want_mode);
            }
            JsonArray *nodes = json_object_has_member(obj, "nodes") ? json_object_get_array_member(obj, "nodes") : NULL;
            for (guint i = 0; nodes != NULL && i < json_array_get_length(nodes); i++) {
                JsonObject *n = json_array_get_object_element(nodes, i);
                if (n == NULL) continue;
                const char *node_id = obj_string(n, "id");
                if (!node_id[0]) continue;
                const char *node_name = obj_string(n, "name");
                gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(entry), node_id, node_name[0] ? node_name : node_id);
                gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(exit), node_id, node_name[0] ? node_name : node_id);
            }
            json_node_free(root);
        }
    }
    g_free(err);
    free(out.data);
    if (want_entry != NULL && want_entry[0]) gtk_combo_box_set_active_id(GTK_COMBO_BOX(entry), want_entry); else gtk_combo_box_set_active(GTK_COMBO_BOX(entry), 0);
    if (want_exit != NULL && want_exit[0]) gtk_combo_box_set_active_id(GTK_COMBO_BOX(exit), want_exit); else gtk_combo_box_set_active(GTK_COMBO_BOX(exit), 1);
}

static void linux_profile_populate_saved_v11(GtkWidget *combo) {
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(combo));
    GHashTable *modes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_object_set_data_full(G_OBJECT(combo), "saved-profile-modes-v11", modes, (GDestroyNotify)g_hash_table_unref);
    Buffer out = {0};
    char *err = NULL;
    if (api_request("/api/connection-profiles", "GET", NULL, 5000, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *obj = json_node_get_object(root);
            JsonArray *profiles = json_object_has_member(obj, "profiles") ? json_object_get_array_member(obj, "profiles") : NULL;
            for (guint i = 0; profiles != NULL && i < json_array_get_length(profiles); i++) {
                JsonObject *p = json_array_get_object_element(profiles, i);
                if (p == NULL) continue;
                const char *id = obj_string(p, "id");
                if (!id[0]) continue;
                const char *mode = linux_ordered_string_v1(p, "mode");
                g_hash_table_replace(modes, g_strdup(id), g_strdup(g_hash_table_contains(modes, id) ? "" : mode));
                JsonObject *prefs = json_object_has_member(p, "preferences") ? json_object_get_object_member(p, "preferences") : NULL;
                const char *auto_label = "AUTO n/a";
                if (prefs != NULL) {
                    gboolean enc = json_object_has_member(prefs, "auto_require_encrypted") && json_object_get_boolean_member(prefs, "auto_require_encrypted");
                    gboolean obf = json_object_has_member(prefs, "auto_require_obfuscation") && json_object_get_boolean_member(prefs, "auto_require_obfuscation");
                    auto_label = enc && obf ? "AUTO Encrypted+Obfuscation" : (enc ? "AUTO Encrypted" : (obf ? "AUTO Obfuscation" : "AUTO Off"));
                }
                char *label = g_strdup_printf("%s • %s • %s • %s", obj_string(p, "name"), obj_string(p, "mode"), obj_string(p, "node_id"), auto_label);
                gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(combo), id, label);
                g_free(label);
            }
            json_node_free(root);
        }
    }
    g_free(err);
    free(out.data);
    if (gtk_tree_model_iter_n_children(gtk_combo_box_get_model(GTK_COMBO_BOX(combo)), NULL) > 0) gtk_combo_box_set_active(GTK_COMBO_BOX(combo), 0);
}

static gboolean linux_profile_mutation_busy_v11(void) {
    Buffer out = {0};
    char *err = NULL;
    gboolean busy = TRUE;
    if (api_request("/api/status", "GET", NULL, 3500, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *obj = json_node_get_object(root);
            gboolean connected = json_object_has_member(obj, "connected") && json_object_get_boolean_member(obj, "connected");
            const char *phase = obj_string(obj, "phase");
            busy = connected || g_str_has_prefix(phase, "connecting") || g_str_has_prefix(phase, "starting") || g_str_has_prefix(phase, "checking") || g_str_has_prefix(phase, "disconnecting") || g_str_has_prefix(phase, "stopping") || strstr(phase, "trying") != NULL || strstr(phase, "proving") != NULL || strstr(phase, "switching") != NULL || strstr(phase, "reconnecting") != NULL;
            json_node_free(root);
        }
    }
    g_free(err);
    free(out.data);
    return busy;
}

typedef struct {
    GtkWidget *dialog, *name, *saved, *multi, *entry, *exit, *mode, *execution, *entry_mode;
    gboolean busy;
    LinuxOrderedStateV1 *ordered;
    gboolean closed;
} LinuxProfileEditorV22;

static void linux_profile_editor_closed_v1(GtkWidget *widget, gpointer data) {
    (void)widget;
    ((LinuxProfileEditorV22 *)data)->closed = TRUE;
}

static void linux_profile_editor_changed_v22(GtkWidget *widget, gpointer data) {
    (void)widget;
    LinuxProfileEditorV22 *editor = data;
    if (editor->closed) return;
    const char *entry = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->entry));
    const char *exit = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->exit));
    const char *mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->mode));
    const char *execution = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->execution));
    const char *entry_mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->entry_mode));
    gboolean multihop = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(editor->multi));
    gboolean ordered = editor->ordered != NULL && (editor->ordered->selection != NULL || editor->ordered->invalid);
    gboolean valid = !editor->busy && gtk_entry_get_text(GTK_ENTRY(editor->name))[0] &&
        (!multihop || (ordered ? editor->ordered->selection != NULL && !editor->ordered->invalid : (entry != NULL && entry[0] && exit != NULL && exit[0] && g_strcmp0(entry, exit) != 0 &&
            linux_multihop_exit_supported_v22(mode) && linux_multihop_execution_supported_v22(execution) &&
            linux_multihop_entry_advertised_v23(g_object_get_data(G_OBJECT(editor->entry_mode), "routervpn-entry-catalog"), entry_mode))));
    const char *saved = gtk_combo_box_get_active_id(GTK_COMBO_BOX(editor->saved));
    gtk_widget_set_sensitive(gtk_dialog_get_widget_for_response(GTK_DIALOG(editor->dialog), 2), valid);
    gtk_widget_set_sensitive(gtk_dialog_get_widget_for_response(GTK_DIALOG(editor->dialog), 3), valid && saved != NULL && saved[0]);
}

/* A terminal response may have been lost before this window was rebuilt.
 * Rehydrate its controls only from the already reconciled private store. */
static gboolean linux_profile_recover_view_v11(LinuxUnifiedV8 *state, GError **error) {
    if (!linux_load_pending()) return TRUE;
    if (!linux_load_recover(NULL, NULL, error)) return FALSE;
    g_auto(LinuxLoadFile) source = {.directory = -1};
    if (!linux_load_open(&source, FALSE, error)) return FALSE;
    LinuxOrderedStateV1 *ordered = linux_ordered_state_v1(state);
    g_autofree char *raw = g_key_file_get_string(source.key, "connection-profile-selection", "ordered_selection", NULL);
    g_autoptr(JsonNode) saved = raw ? parse_json(raw) : NULL;
    LinuxOrderedSelectionV1 *selection = saved && JSON_NODE_HOLDS_OBJECT(saved) ? linux_ordered_decode_v1(json_node_get_object(saved)) : NULL;
    linux_ordered_selection_free_v1(ordered->selection);
    ordered->selection = selection; ordered->invalid = raw && !selection; ordered->generation++;
    ordered->applying = TRUE; state->syncing = TRUE;
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->multihop),
        g_key_file_get_boolean(source.key, "connection-profile-selection", "enabled", NULL));
    linux_unified_refresh_mode_combo_v8(state);
    state->syncing = FALSE; ordered->applying = FALSE;
    refresh_all(state->app); linux_unified_refresh_v8(state);
    return TRUE;
}

static void linux_profile_manager_v11(GtkButton *button, gpointer data) {
    (void)button;
    LinuxUnifiedV8 *state = data;
    if (state == NULL) return;
    g_autoptr(GError) recovery = NULL;
    if (!linux_profile_recover_view_v11(state, &recovery)) {
        append_diag(state->app, recovery->message);
        GtkWidget *notice = gtk_message_dialog_new(GTK_WINDOW(state->app->window), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
            GTK_MESSAGE_ERROR, GTK_BUTTONS_CLOSE, "Profile Load recovery pending");
        gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(notice), "%s", recovery->message);
        gtk_dialog_run(GTK_DIALOG(notice)); gtk_widget_destroy(notice); return;
    }
    LinuxOrderedStateV1 *ordered = linux_ordered_state_v1(state);
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Connection profiles", GTK_WINDOW(state->app->window), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Close", GTK_RESPONSE_CLOSE, "Delete", 4, "Update", 3, "Add current", 2, "Load", 1, NULL);
    g_object_ref(state->app->window); g_object_ref_sink(dialog);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 650, 430);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_set_border_width(GTK_CONTAINER(box), 14);
    GtkWidget *note = gtk_label_new("Profiles save the selected node, Mode/CUSTOM layers, AUTO encryption/obfuscation requirements, DNS, protection, MTU and the complete staged path, including every ordered member and transport. Private sources stay in the controller. Load never connects automatically; an unavailable original member cannot be replaced by the first node in the catalog.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 0);
    GtkWidget *name = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(name), "Profile name");
    gtk_box_pack_start(GTK_BOX(box), name, FALSE, FALSE, 0);
    GtkWidget *saved = gtk_combo_box_text_new();
    linux_profile_populate_saved_v11(saved);
    gtk_box_pack_start(GTK_BOX(box), saved, FALSE, FALSE, 0);
    gboolean staged = FALSE;
    char *staged_entry = NULL, *staged_exit = NULL, *staged_mode = NULL, *staged_entry_mode = NULL;
    linux_profile_selection_v11(&staged, &staged_entry, &staged_exit, &staged_mode, &staged_entry_mode);
    GtkWidget *multi = gtk_check_button_new_with_label("Save/restore exact multihop graph");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(multi), gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(state->multihop)));
    gtk_box_pack_start(GTK_BOX(box), multi, FALSE, FALSE, 0);
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 6);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 10);
    GtkWidget *entry = gtk_combo_box_text_new();
    GtkWidget *exit = gtk_combo_box_text_new();
    GtkWidget *mode = gtk_combo_box_text_new();
    GtkWidget *entry_mode = gtk_combo_box_text_new();
    linux_multihop_exit_choices_v22(mode, staged_mode);
    GtkWidget *execution = gtk_combo_box_text_new();
    char *staged_execution = linux_multihop_execution_choice_v1();
    linux_multihop_execution_choices_v22(execution, staged_execution);
    g_free(staged_execution);
    linux_profile_populate_nodes_v11(entry, exit, entry_mode, staged_entry, staged_exit, staged_entry_mode);
    profile_settings_grid_row_v7(grid, 0, "Entry", entry);
    profile_settings_grid_row_v7(grid, 1, "Exit", exit);
    profile_settings_grid_row_v7(grid, 2, "Exit transport", mode);
    profile_settings_grid_row_v7(grid, 3, "Execution", execution);
    profile_settings_grid_row_v7(grid, 4, "Entry transport", entry_mode);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);
    char *ordered_text = linux_ordered_summary_v1(ordered->selection);
    GtkWidget *ordered_summary = gtk_label_new(ordered_text); g_free(ordered_text);
    gtk_label_set_line_wrap(GTK_LABEL(ordered_summary), TRUE); gtk_label_set_xalign(GTK_LABEL(ordered_summary), 0);
    gtk_box_pack_start(GTK_BOX(box), ordered_summary, FALSE, FALSE, 0);
    GtkWidget *status = gtk_label_new("Choose Add/Load/Update/Delete. Connect remains separate.");
    gtk_label_set_xalign(GTK_LABEL(status), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(status), TRUE);
    gtk_box_pack_start(GTK_BOX(box), status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), box, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);
    gboolean has_ordered = ordered->selection != NULL || ordered->invalid;
    gtk_widget_set_visible(grid, !has_ordered); gtk_widget_set_visible(ordered_summary, has_ordered);

    gboolean mutation_busy = linux_async_busy_v16(state->app) || linux_profile_mutation_busy_v11();
    gtk_widget_set_sensitive(name, !mutation_busy);
    gtk_widget_set_sensitive(saved, !mutation_busy);
    gtk_widget_set_sensitive(multi, !mutation_busy);
    gtk_widget_set_sensitive(entry, !mutation_busy);
    gtk_widget_set_sensitive(exit, !mutation_busy);
    gtk_widget_set_sensitive(mode, !mutation_busy);
    gtk_widget_set_sensitive(execution, !mutation_busy);
    gtk_widget_set_sensitive(entry_mode, !mutation_busy);
    for (int response_id = 1; response_id <= 4; response_id++) {
        GtkWidget *response_button = gtk_dialog_get_widget_for_response(GTK_DIALOG(dialog), response_id);
        if (response_button != NULL) gtk_widget_set_sensitive(response_button, !mutation_busy);
    }
    if (mutation_busy) gtk_label_set_text(GTK_LABEL(status), "Disconnect AI-Board-VPN or let the active transition finish before Add / Load / Update / Delete.");
    LinuxProfileEditorV22 editor = {dialog, name, saved, multi, entry, exit, mode, execution, entry_mode, mutation_busy, ordered, FALSE};
    g_signal_connect(dialog, "destroy", G_CALLBACK(linux_profile_editor_closed_v1), &editor);
    GtkWidget *selection_controls[] = {name, saved, entry, exit, mode, execution, entry_mode};
    for (guint i = 0; i < G_N_ELEMENTS(selection_controls); i++) g_signal_connect(selection_controls[i], "changed", G_CALLBACK(linux_profile_editor_changed_v22), &editor);
    g_signal_connect(multi, "toggled", G_CALLBACK(linux_profile_editor_changed_v22), &editor);
    linux_profile_editor_changed_v22(NULL, &editor);

    for (;;) {
        int response = gtk_dialog_run(GTK_DIALOG(dialog));
        if (editor.closed || response < 1 || response > 4) break;
        if (linux_async_busy_v16(state->app) || linux_profile_mutation_busy_v11()) {
            gtk_widget_set_sensitive(name, FALSE);
            gtk_widget_set_sensitive(saved, FALSE);
            gtk_widget_set_sensitive(multi, FALSE);
            gtk_widget_set_sensitive(entry, FALSE);
            gtk_widget_set_sensitive(exit, FALSE);
            gtk_widget_set_sensitive(mode, FALSE);
            gtk_widget_set_sensitive(execution, FALSE);
            gtk_widget_set_sensitive(entry_mode, FALSE);
            editor.busy = TRUE;
            for (int response_id = 1; response_id <= 4; response_id++) {
                GtkWidget *response_button = gtk_dialog_get_widget_for_response(GTK_DIALOG(dialog), response_id);
                if (response_button != NULL) gtk_widget_set_sensitive(response_button, FALSE);
            }
            gtk_label_set_text(GTK_LABEL(status), "Disconnect AI-Board-VPN or let the active transition finish before changing connection profiles.");
            continue;
        }
        const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(saved));
        const char *profile_name = gtk_entry_get_text(GTK_ENTRY(name));
        gboolean on = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(multi));
        gboolean ordered_on = on && (ordered->selection != NULL || ordered->invalid);
        guint64 captured_generation = ordered->generation;
        const char *entry_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(entry));
        const char *exit_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(exit));
        const char *exit_mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(mode));
        const char *execution_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(execution));
        const char *entry_mode_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(entry_mode));
        Buffer out = {0};
        char *err = NULL;
        char *body = NULL;
        const char *path = NULL;
        g_autofree char *expected_mode = NULL;
        if (response == 1) {
            if (id == NULL || !id[0]) { gtk_label_set_text(GTK_LABEL(status), "Select a saved profile first."); continue; }
            GHashTable *modes = g_object_get_data(G_OBJECT(saved), "saved-profile-modes-v11");
            expected_mode = g_strdup(modes ? g_hash_table_lookup(modes, id) : NULL);
            if (!expected_mode || !expected_mode[0]) { gtk_label_set_text(GTK_LABEL(status), "Refresh the saved profile before loading it."); continue; }
            g_autoptr(GError) local_error = NULL;
            if (g_str_has_prefix(expected_mode, "custom:") && !linux_custom_publish_v18(NULL, expected_mode + strlen("custom:"), NULL, LINUX_CUSTOM_CHECK_RESTORE, &local_error)) {
                gtk_label_set_text(GTK_LABEL(status), local_error->message); continue;
            }
            body = linux_ordered_load_body_v1(state, id, expected_mode);
            if (body == NULL) { gtk_label_set_text(GTK_LABEL(status), "The selected node has no original source receipt. Refresh before loading."); continue; }
        } else if (response == 4) {
            if (id == NULL || !id[0]) { gtk_label_set_text(GTK_LABEL(status), "Select a saved profile first."); continue; }
            body = json_string_body("id", id);
            path = "/api/connection-profile/setup/delete";
        } else {
            if (profile_name == NULL || profile_name[0] == '\0') { gtk_label_set_text(GTK_LABEL(status), "Enter a profile name."); continue; }
            if (response == 3 && (id == NULL || !id[0])) { gtk_label_set_text(GTK_LABEL(status), "Select a profile to update."); continue; }
            if (on && !ordered_on && !linux_multihop_entry_advertised_v23(g_object_get_data(G_OBJECT(entry_mode), "routervpn-entry-catalog"), entry_mode_id)) {
                gtk_label_set_text(GTK_LABEL(status), "Choose an entry transport from the current controller catalog."); continue;
            }
            body = ordered_on ? linux_ordered_setup_body_v1(state, profile_name, response == 3 ? id : NULL) :
                linux_profile_setup_body_v11(state, profile_name, response == 3 ? id : NULL, on, entry_id, exit_id, exit_mode, execution_id, entry_mode_id);
            if (body == NULL) {
                const char *reason = "Choose a mode with its saved CUSTOM layers before saving this profile.";
                if (ordered_on) reason = "The ordered path has no complete original source receipt. Reload or explicitly edit its Local path before saving.";
                else if (on) reason = "Choose two different linked nodes, a supported exit transport and Local, Server or Compare both.";
                gtk_label_set_text(GTK_LABEL(status), reason); continue;
            }
            path = response == 3 ? "/api/connection-profile/setup/update" : "/api/connection-profile/setup/save";
        }
        if (response == 1 ? linux_load_profile(state, body, captured_generation, &out, &err) :
                            api_request(path, "POST", body, 15000, &out, &err)) {
            if (ordered->generation != captured_generation || linux_async_busy_v16(state->app)) {
                gtk_label_set_text(GTK_LABEL(status), "The request completed after a newer choice. Its response was not applied. Reload the saved profile explicitly.");
                free(out.data); g_free(err); g_free(body); continue;
            }
            if (response == 1) {
                JsonNode *root = parse_json(out.data);
                if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
                    JsonObject *obj = json_node_get_object(root);
                    gboolean loaded_on = json_object_has_member(obj, "multihop_enabled") && json_object_get_boolean_member(obj, "multihop_enabled");
                    const char *loaded_entry = obj_string(obj, "multihop_entry_id");
                    const char *loaded_exit = obj_string(obj, "multihop_exit_id");
                    const char *loaded_exit_mode = obj_string(obj, "multihop_exit_mode");
                    const char *loaded_entry_mode = obj_string(obj, "multihop_entry_mode");
                    gboolean response_ordered = linux_ordered_response_present_v1(obj);
                    LinuxOrderedSelectionV1 *loaded_ordered = response_ordered ? linux_ordered_response_v1(obj) : NULL;
                    if (response_ordered && loaded_ordered == NULL) {
                        ordered->invalid = TRUE; ordered->generation++;
                        gtk_label_set_text(GTK_LABEL(status), "Loaded ordered source receipts were incomplete. No replacement graph was applied; Connect is unavailable until an exact reload.");
                        json_node_free(root); free(out.data); g_free(err); g_free(body); continue;
                    }
                    linux_ordered_selection_free_v1(ordered->selection);
                    ordered->selection = loaded_ordered;
                    ordered->invalid = FALSE; ordered->applying = TRUE; ordered->generation++;
                    state->syncing = TRUE;
                    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->multihop), loaded_on);
                    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(multi), loaded_on);
                    linux_profile_populate_nodes_v11(entry, exit, entry_mode, loaded_entry, loaded_exit, loaded_entry_mode);
                    linux_multihop_exit_choices_v22(mode, loaded_on ? loaded_exit_mode : "shadowsocks");
                    linux_multihop_select_preserving_v22(execution, obj_string(obj, "multihop_execution"));
                    linux_unified_refresh_mode_combo_v8(state);
                    state->syncing = FALSE; ordered->applying = FALSE;
                    refresh_all(state->app);
                    linux_unified_refresh_v8(state);
                    has_ordered = loaded_ordered != NULL;
                    gtk_widget_set_visible(grid, !has_ordered); gtk_widget_set_visible(ordered_summary, has_ordered);
                    char *summary = linux_ordered_summary_v1(ordered->selection); gtk_label_set_text(GTK_LABEL(ordered_summary), summary); g_free(summary);
                    linux_profile_editor_changed_v22(NULL, &editor);
                    gtk_label_set_text(GTK_LABEL(status), "Loaded exact choices. Connect separately to establish and prove the real path.");
                    json_node_free(root);
                } else {
                    gtk_label_set_text(GTK_LABEL(status), "Loaded profile response was invalid; staged UI state was not changed.");
                    if (root != NULL) json_node_free(root);
                }
            } else if (response == 4) {
                linux_profile_populate_saved_v11(saved);
                gtk_label_set_text(GTK_LABEL(status), "Deleted reusable profile; linked nodes were not removed.");
            } else {
                if (ordered_on) {
                    JsonNode *reply = parse_json(out.data);
                    LinuxOrderedSelectionV1 *committed = reply != NULL && JSON_NODE_HOLDS_OBJECT(reply) ? linux_ordered_response_v1(json_node_get_object(reply)) : NULL;
                    if (reply != NULL) json_node_free(reply);
                    gboolean same = linux_ordered_same_path_v1(committed, ordered->selection);
                    if (!same) {
                        linux_ordered_selection_free_v1(committed); ordered->invalid = TRUE; ordered->generation++;
                        gtk_label_set_text(GTK_LABEL(status), "The committed ordered receipt was unavailable or changed. Load the exact saved profile before connecting.");
                        free(out.data); g_free(err); g_free(body); continue;
                    }
                    if (!linux_ordered_store_v1(ordered, committed, TRUE)) {
                        gtk_label_set_text(GTK_LABEL(status), "The profile was saved by the controller, but its complete receipt could not be retained locally. Reload it before connecting.");
                        free(out.data); g_free(err); g_free(body); continue;
                    }
                    refresh_all(state->app);
                    linux_unified_refresh_v8(state);
                } else {
                    linux_profile_store_selection_v11(on, entry_id, exit_id, exit_mode, entry_mode_id);
                    if (on) linux_multihop_store_execution_v1(execution_id);
                }
                gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->multihop), on);
                linux_profile_populate_saved_v11(saved);
                gtk_label_set_text(GTK_LABEL(status), response == 3 ? "Updated exact setup." : "Added exact setup.");
            }
        } else {
            gtk_label_set_text(GTK_LABEL(status), err != NULL ? err : "Connection profile operation failed.");
        }
        free(out.data);
        g_free(err);
        g_free(body);
    }
    editor.closed = TRUE; gtk_widget_destroy(dialog); g_object_unref(dialog);
    g_free(staged_entry);
    g_free(staged_exit);
    g_free(staged_mode);
    g_free(staged_entry_mode);
    g_object_unref(state->app->window);
}

static void linux_profile_choose_hops_v11(GtkButton *button, gpointer data) {
    (void)button;
    LinuxUnifiedV8 *state = data;
    if (state == NULL || !routervpn_require_mutation_idle(state->app, "choosing a path editor")) return;
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Choose path editor", GTK_WINDOW(state->app->window), GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Cancel", GTK_RESPONSE_CANCEL, "Edit ordered path", 1, "New ordered path", 2, "Entry / exit pair", 3, NULL);
    GtkWidget *note = gtk_label_new("Ordered paths retain every intermediate node and its transport. Starting a new path captures the currently selected final exit. The pair editor supports its separate exit transports and execution choices.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE); gtk_widget_set_size_request(note, 580, -1);
    gtk_box_pack_start(GTK_BOX(gtk_dialog_get_content_area(GTK_DIALOG(dialog))), note, FALSE, FALSE, 12); gtk_widget_show_all(dialog);
    int response = gtk_dialog_run(GTK_DIALOG(dialog)); gtk_widget_destroy(dialog);
    if (response == 1 || response == 2) linux_ordered_editor_v1(state, response == 2);
    else if (response == 3 && routervpn_require_mutation_idle(state->app, "choosing an entry and exit pair")) {
        if (!linux_ordered_store_v1(linux_ordered_state_v1(state), NULL, FALSE)) { append_diag(state->app, "Could not retain the explicit editor change. The original ordered path remains blocked until reloaded."); return; }
        linux_profile_store_selection_v11(FALSE, "", "", "shadowsocks", "");
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->multihop), TRUE);
        linux_unified_multihop_v8(NULL, state);
    }
}

static gboolean linux_profile_runtime_active_v11(void) {
    Buffer out = {0};
    char *err = NULL;
    gboolean active = FALSE;
    if (api_request("/api/status", "GET", NULL, 3500, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *obj = json_node_get_object(root);
            gboolean connected = json_object_has_member(obj, "connected") && json_object_get_boolean_member(obj, "connected");
            const char *phase = obj_string(obj, "phase");
            active = connected || g_str_has_prefix(phase, "starting") || g_str_has_prefix(phase, "checking") || strstr(phase, "trying") != NULL || strstr(phase, "proving") != NULL;
            json_node_free(root);
        }
    }
    g_free(err);
    free(out.data);
    return active;
}

static void linux_profile_connect_v11(GtkButton *button, gpointer data) {
    LinuxUnifiedV8 *state = data;
    if (state == NULL) return;
    /* Active/transitioning always delegates to the mature Connect/Disconnect path first. */
    if (linux_async_busy_v16(state->app) || linux_profile_runtime_active_v11()) {
        linux_unified_connect_v8(button, data);
        return;
    }
    if (linux_load_pending()) {
        append_diag(state->app, "A profile Load needs recovery. Open Profiles before connecting.");
        return;
    }
    if (!gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(state->multihop))) {
        linux_unified_connect_v8(button, data);
        return;
    }
    if (linux_ordered_connect_v1(state)) return;
    gboolean enabled = FALSE;
    char *entry = NULL, *exit = NULL, *mode = NULL, *entry_mode = NULL;
    linux_profile_selection_v11(&enabled, &entry, &exit, &mode, &entry_mode);
    if (!enabled || entry == NULL || exit == NULL || !entry[0] || !exit[0] || g_strcmp0(entry, exit) == 0) {
        g_free(entry); g_free(exit); g_free(mode); g_free(entry_mode);
        linux_unified_connect_v8(button, data);
        return;
    }
    char *execution = linux_multihop_execution_choice_v1();
    if (!linux_multihop_exit_supported_v22(mode) || !linux_multihop_execution_supported_v22(execution) || !linux_multihop_entry_supported_v23(entry_mode)) {
        append_diag(state->app, "The saved multihop entry, exit transport or execution is unavailable. Choose supported values in Profiles before connecting.");
        g_free(entry); g_free(exit); g_free(mode); g_free(execution); g_free(entry_mode);
        return;
    }
    if (!routervpn_require_mutation_idle(state->app, "connecting a saved multihop profile")) {
        g_free(entry); g_free(exit); g_free(mode); g_free(execution); g_free(entry_mode);
        return;
    }
    JsonBuilder *builder = json_builder_new();
    json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "entry_id"); json_builder_add_string_value(builder, entry);
    json_builder_set_member_name(builder, "entry_mode"); json_builder_add_string_value(builder, entry_mode);
    json_builder_set_member_name(builder, "exit_id"); json_builder_add_string_value(builder, exit);
    json_builder_set_member_name(builder, "exit_mode"); json_builder_add_string_value(builder, mode);
    json_builder_set_member_name(builder, "execution"); json_builder_add_string_value(builder, execution);
    json_builder_end_object(builder);
    JsonNode *root = json_builder_get_root(builder);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_root(gen, root);
    char *body = json_generator_to_data(gen, NULL);
    post_and_log(state->app, "/api/multihop/connect", body, linux_multihop_startup_timeout_v23(entry_mode, mode, execution), "Loaded connection-profile multihop");
    g_free(body);
    g_object_unref(gen);
    json_node_free(root);
    g_object_unref(builder);
    g_free(entry); g_free(exit); g_free(mode); g_free(execution); g_free(entry_mode);
}

static void linux_install_connection_profiles_v11(App *app) {
    LinuxUnifiedV8 *state = app != NULL ? g_object_get_data(G_OBJECT(app->window), "linux-unified-v8") : NULL;
    if (state == NULL) return;
    g_autoptr(GError) recovery = NULL;
    if (!linux_profile_recover_view_v11(state, &recovery)) append_diag(app, recovery->message);
    (void)linux_ordered_state_v1(state);
    GtkWidget *settings = linux_profile_find_button_v11(state->stack, "Open settings");
    if (settings != NULL && gtk_widget_get_parent(settings) != NULL) {
        gtk_box_pack_start(GTK_BOX(gtk_widget_get_parent(settings)), make_button("Profiles", G_CALLBACK(linux_profile_manager_v11), state), FALSE, FALSE, 0);
    }
    GtkWidget *choose = linux_profile_find_button_v11(state->stack, "Choose hops");
    if (choose != NULL) {
        g_signal_handlers_disconnect_by_func(choose, G_CALLBACK(linux_unified_multihop_v8), state);
        g_signal_connect(choose, "clicked", G_CALLBACK(linux_profile_choose_hops_v11), state);
    }
    g_signal_handlers_disconnect_by_func(state->connect, G_CALLBACK(linux_unified_connect_v8), state);
    g_signal_connect(state->connect, "clicked", G_CALLBACK(linux_profile_connect_v11), state);
    gboolean enabled = FALSE;
    char *entry = NULL, *exit = NULL, *mode = NULL;
    linux_profile_selection_v11(&enabled, &entry, &exit, &mode, NULL);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->multihop), enabled);
    g_free(entry); g_free(exit); g_free(mode);
}

/* Linux v11 Profiles contract: Add/Load/Update/Delete exact non-secret setup; current Mode/CUSTOM layers;
 * complete ordered members/modes/source tokens or legacy pair choices survive load; opening or cancelling the chooser preserves the original draft;
 * active/transitioning Connect always delegates to mature Disconnect handling; loading never auto-connects;
 * profile mutation UI fails closed while controller status is connected/transitioning or unavailable;
 * node secrets remain in the linked private Router/custom stores. */
