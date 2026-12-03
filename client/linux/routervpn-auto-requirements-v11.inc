/* Shipping Linux AUTO/SMART requirement controls plus authenticated Start Layer.
 * Kept separate from the mature profile-settings include so the product can
 * add schema-v4 candidate/start-layer policy without duplicating or rewriting node secrets.
 */
static void choose_split_app(GtkButton *button, gpointer text_view) {
    GtkWidget *picker = gtk_file_chooser_dialog_new("Choose an application executable",
        GTK_WINDOW(gtk_widget_get_toplevel(GTK_WIDGET(button))), GTK_FILE_CHOOSER_ACTION_OPEN,
        "Cancel", GTK_RESPONSE_CANCEL, "Add", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(picker), "/usr/bin");
    if (gtk_dialog_run(GTK_DIALOG(picker)) == GTK_RESPONSE_ACCEPT) {
        g_autofree char *file = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(picker));
        char *resolved = file ? realpath(file, NULL) : NULL;
        if (resolved && g_file_test(resolved, G_FILE_TEST_IS_REGULAR) && g_file_test(resolved, G_FILE_TEST_IS_EXECUTABLE)) {
            GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(text_view));
            GtkTextIter end;
            gtk_text_buffer_get_end_iter(buffer, &end);
            if (gtk_text_buffer_get_char_count(buffer)) gtk_text_buffer_insert(buffer, &end, "\n", 1);
            gtk_text_buffer_insert(buffer, &end, resolved, -1);
        }
        free(resolved);
    }
    gtk_widget_destroy(picker);
}

static GtkWidget *linux_policy_lines(GtkWidget *box, const char *title, const char *initial, gboolean editable) {
    GtkWidget *label = gtk_label_new(title);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 0);
    GtkWidget *view = gtk_text_view_new();
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(view)), initial, -1);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(view), editable);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(scroll, -1, 58);
    gtk_container_add(GTK_CONTAINER(scroll), view);
    gtk_box_pack_start(GTK_BOX(box), scroll, FALSE, FALSE, 0);
    return view;
}

static char **linux_policy_read_lines(GtkWidget *view) {
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buffer, &start, &end);
    g_autofree char *value = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);
    return g_strsplit(value, "\n", -1);
}

static gboolean linux_policy_write_upstreams(JsonBuilder *builder, char **lines) {
    json_builder_set_member_name(builder, "dns_upstreams"); json_builder_begin_array(builder);
    for (guint i = 0; lines[i]; i++) {
        if (!*g_strstrip(lines[i])) continue;
        g_auto(GStrv) tokens = g_strsplit_set(lines[i], " \t", -1);
        const char *fields[5]; guint last = 0;
        for (guint j = 0; tokens[j]; j++) {
            if (!*tokens[j]) continue;
            if (last == G_N_ELEMENTS(fields)) return FALSE;
            fields[last++] = tokens[j];
        }
        if (last < 3) return FALSE;
        gchar *end = NULL;
        gint64 port = g_ascii_strtoll(fields[2], &end, 10);
        if (!end || *end || port < 1 || port > 65535) return FALSE;
        json_builder_begin_object(builder);
        const char *names[] = { "protocol", "host", "port", "server_name", "path" };
        for (guint j = 0; j < last; j++) {
            json_builder_set_member_name(builder, names[j]);
            if (j == 2) json_builder_add_int_value(builder, port);
            else json_builder_add_string_value(builder, fields[j]);
        }
        json_builder_end_object(builder);
    }
    json_builder_end_array(builder);
    return TRUE;
}

static GtkWidget *linux_policy_resolver_rows(GtkWidget *box, JsonObject *settings, gboolean dns_supported) {
    g_autoptr(GString) rows = g_string_new(NULL);
    JsonArray *upstreams = json_object_has_member(settings, "dns_upstreams") ? json_object_get_array_member(settings, "dns_upstreams") : NULL;
    for (guint i = 0; upstreams && i < json_array_get_length(upstreams); i++) {
        JsonObject *u = json_array_get_object_element(upstreams, i);
        const char *protocol = linux_device_string_v1(u,"protocol"), *host = linux_device_string_v1(u,"host");
        if (!protocol || !host || !json_object_has_member(u, "port")) continue;
        if (rows->len) g_string_append_c(rows, '\n');
        g_string_append_printf(rows, "%s %s %" G_GINT64_FORMAT, protocol, host, json_object_get_int_member(u, "port"));
        const char *tls = linux_device_string_v1(u,"server_name"), *path = linux_device_string_v1(u,"path");
        if (tls && *tls) g_string_append_printf(rows, " %s", tls);
        if (path && *path) g_string_append_printf(rows, " %s", path);
    }
    return linux_policy_lines(box, "One resolver per line: protocol IP port [TLS name] [path]. Example: https 1.1.1.1 443 cloudflare-dns.com /dns-query", rows->str, dns_supported);
}

static GtkWidget *linux_policy_app_rows(GtkWidget *box, JsonObject *settings, gboolean editable, GtkWidget **choice) {
    *choice = gtk_combo_box_text_new();
    GtkWidget *split = *choice;
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(split), "off", "Per-app split tunneling: Off");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(split), "include", "Keep these apps on VPN");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(split), "exclude", "Bypass VPN for these apps");
    const char *mode = linux_device_string_v1(settings, "split_tunnel_mode");
    gtk_combo_box_set_active_id(GTK_COMBO_BOX(split), mode && *mode ? mode : "off");
    gtk_widget_set_sensitive(split, editable || (mode && *mode && strcmp(mode,"off")));
    gtk_box_pack_start(GTK_BOX(box), split, FALSE, FALSE, 0);
    g_autoptr(GString) rows = g_string_new(NULL);
    JsonArray *apps = json_object_has_member(settings, "split_tunnel_apps") ? json_object_get_array_member(settings, "split_tunnel_apps") : NULL;
    for (guint i = 0; apps && i < json_array_get_length(apps); i++) {
        const char *app_name = json_array_get_string_element(apps, i);
        if (!app_name) continue;
        if (rows->len) g_string_append_c(rows, '\n');
        g_string_append(rows, app_name);
    }
    GtkWidget *app_rows = linux_policy_lines(box, "Application executables, one full path per line", rows->str, editable);
    GtkWidget *choose_app = gtk_button_new_with_label("Choose executable…");
    gtk_widget_set_sensitive(choose_app, editable);
    g_signal_connect(choose_app, "clicked", G_CALLBACK(choose_split_app), app_rows);
    gtk_box_pack_start(GTK_BOX(box), choose_app, FALSE, FALSE, 0);
    return app_rows;
}

static void on_linux_auto_requirements_v11(GtkButton *button, gpointer data) {
    (void)button;
    App *app = data;
    Buffer out = {0};
    char *err = NULL;
    if (!api_request("/api/profile/settings", "GET", NULL, 5000, &out, &err)) {
        append_diag(app, err != NULL ? err : "AUTO / SMART requirements and Start Layer unavailable.");
        g_free(err); free(out.data); return;
    }
    JsonNode *root = parse_json(out.data);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) {
        append_diag(app, "AUTO / SMART requirements and Start Layer returned invalid JSON.");
        if (root != NULL) json_node_free(root);
        g_free(err); free(out.data); return;
    }
    JsonObject *settings = json_node_get_object(root);
    if (!profile_router_settings_capture_v7(app, settings)) {
        append_diag(app, "The selected node changed while opening Settings. Reopen Settings.");
        json_node_free(root); g_free(err); free(out.data); return;
    }
    gboolean require_encrypted = json_object_has_member(settings, "auto_require_encrypted")
        && json_object_get_boolean_member(settings, "auto_require_encrypted");
    gboolean require_obfuscation = json_object_has_member(settings, "auto_require_obfuscation")
        && json_object_get_boolean_member(settings, "auto_require_obfuscation");
    const char *current_start_layer = json_object_has_member(settings, "start_layer")
        ? json_object_get_string_member(settings, "start_layer") : "off";
    if (current_start_layer == NULL || current_start_layer[0] == '\0') current_start_layer = "off";

    GtkWidget *dialog = gtk_dialog_new_with_buttons(
        "AUTO / SMART requirements + Start Layer", GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Cancel", GTK_RESPONSE_CANCEL,
        "Save requirements", GTK_RESPONSE_OK,
        NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 590, 410);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 9);
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    GtkWidget *note = gtk_label_new(
        "AUTO/SMART filters apply before connection attempts and SMART cannot simplify below an enabled requirement. "
        "Start Layer is an optional pre-tunnel transport for supported userspace modes. Disconnect before saving; "
        "the controller rejects connected/transition mutations.");
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_box_pack_start(GTK_BOX(content), note, FALSE, FALSE, 6);
    GtkWidget *encrypted = gtk_check_button_new_with_label("Require encrypted AUTO candidates");
    GtkWidget *obfuscated = gtk_check_button_new_with_label("Require obfuscation for AUTO candidates");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(encrypted), require_encrypted);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(obfuscated), require_obfuscation);
    gtk_box_pack_start(GTK_BOX(box), encrypted, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), obfuscated, FALSE, FALSE, 0);

    gboolean needs_pq = FALSE, parallel = FALSE, dns_supported = FALSE, split_supported = FALSE;
    linux_device_bool_v1(settings, "auto_require_pq", &needs_pq);
    linux_device_bool_v1(settings, "dns_parallel", &parallel);
    linux_device_bool_v1(settings, "dns_parallel_supported", &dns_supported);
    linux_device_bool_v1(settings, "split_tunnel_supported", &split_supported);
    GtkWidget *pq = gtk_check_button_new_with_label("Require quantum resistance");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(pq), needs_pq);
    gtk_box_pack_start(GTK_BOX(box), pq, FALSE, FALSE, 0);
    GtkWidget *parallel_dns = gtk_check_button_new_with_label("Query multiple DNS upstreams in parallel");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(parallel_dns), parallel);
    gtk_widget_set_sensitive(parallel_dns, dns_supported || parallel);
    gtk_box_pack_start(GTK_BOX(box), parallel_dns, FALSE, FALSE, 0);
    GtkWidget *dns_rows = linux_policy_resolver_rows(box, settings, dns_supported);
    GtkWidget *split = NULL;
    GtkWidget *app_rows = linux_policy_app_rows(box, settings, split_supported, &split);
    const char *reason_keys[] = { "dns_parallel_reason", "split_tunnel_reason" };
    for (guint i = 0; i < G_N_ELEMENTS(reason_keys); i++) {
        const char *reason = linux_device_string_v1(settings, reason_keys[i]);
        if (reason && *reason) {
            GtkWidget *label = gtk_label_new(reason);
            gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
            gtk_label_set_xalign(GTK_LABEL(label), 0);
            gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 0);
        }
    }
    GtkWidget *start_label = gtk_label_new("Start encryption / obfuscation layer");
    gtk_label_set_xalign(GTK_LABEL(start_label), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), start_label, FALSE, FALSE, 2);
    GtkWidget *start_layer = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(start_layer), "off", "Off — default");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(start_layer), "aes-256-gcm", "AES-256-GCM — authenticated");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(start_layer), "aes-256-gcm+xor-whitening", "AES-256-GCM + XOR whitening");
    if (!gtk_combo_box_set_active_id(GTK_COMBO_BOX(start_layer), current_start_layer))
        gtk_combo_box_set_active_id(GTK_COMBO_BOX(start_layer), "off");
    gtk_box_pack_start(GTK_BOX(box), start_layer, FALSE, FALSE, 0);
    GtkWidget *start_note = gtk_label_new(
        "AES uses vetted Shadowsocks 2022 BLAKE3 AES-256-GCM. XOR is reversible whitening of already-authenticated ciphertext only; "
        "it never counts as encryption. Unsupported runtime graphs fail closed instead of silently downgrading.");
    gtk_label_set_xalign(GTK_LABEL(start_note), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(start_note), TRUE);
    gtk_box_pack_start(GTK_BOX(box), start_note, FALSE, FALSE, 0);

    GtkWidget *pane = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(pane), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(pane), box);
    gtk_box_pack_start(GTK_BOX(content), pane, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);

    while (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_OK) {
        JsonBuilder *builder = json_builder_new();
        json_builder_begin_object(builder);
        json_builder_set_member_name(builder, "profile_id");
        json_builder_add_string_value(builder, linux_device_string_v1(settings, "profile_id"));
        json_builder_set_member_name(builder, "profile_token");
        json_builder_add_string_value(builder, linux_device_string_v1(settings, "profile_token"));
        json_builder_set_member_name(builder, "auto_require_encrypted");
        json_builder_add_boolean_value(builder, gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(encrypted)));
        json_builder_set_member_name(builder, "auto_require_obfuscation");
        json_builder_add_boolean_value(builder, gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(obfuscated)));
        json_builder_set_member_name(builder, "auto_require_pq");
        json_builder_add_boolean_value(builder, gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(pq)));
        json_builder_set_member_name(builder, "dns_parallel");
        json_builder_add_boolean_value(builder, gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(parallel_dns)));
        g_auto(GStrv) resolver_lines = linux_policy_read_lines(dns_rows);
        if (!linux_policy_write_upstreams(builder, resolver_lines)) {
            gtk_label_set_text(GTK_LABEL(note), "Each DNS resolver needs a protocol, IP and port, plus a TLS name and path if required.");
            g_object_unref(builder);
            continue;
        }
        json_builder_set_member_name(builder, "split_tunnel_mode");
        json_builder_add_string_value(builder, gtk_combo_box_get_active_id(GTK_COMBO_BOX(split)));
        json_builder_set_member_name(builder, "split_tunnel_apps"); json_builder_begin_array(builder);
        g_auto(GStrv) app_lines = linux_policy_read_lines(app_rows);
        for (guint i = 0; app_lines[i]; i++)
            if (*g_strstrip(app_lines[i])) json_builder_add_string_value(builder, app_lines[i]);
        json_builder_end_array(builder);
        json_builder_set_member_name(builder, "start_layer");
        json_builder_add_string_value(builder, gtk_combo_box_get_active_id(GTK_COMBO_BOX(start_layer)));
        json_builder_end_object(builder);
        JsonNode *payload_root = json_builder_get_root(builder);
        JsonGenerator *gen = json_generator_new();
        json_generator_set_root(gen, payload_root);
        char *payload = json_generator_to_data(gen, NULL);
        Buffer saved = {0}; char *save_err = NULL;
        gboolean accepted = api_request("/api/profile/settings", "POST", payload, 8000, &saved, &save_err);
        if (accepted) {
            append_diag(app, "AUTO / SMART requirements and authenticated Start Layer saved for the selected AI-Board-VPN node; saved policy is not runtime proof.");
        } else {
            const char *reason = save_err != NULL ? save_err : "Could not save the selected node's settings.";
            gtk_label_set_text(GTK_LABEL(note), reason);
            append_diag(app, reason);
        }
        free(saved.data); g_free(save_err); g_free(payload);
        json_node_free(payload_root); g_object_unref(gen); g_object_unref(builder);
        if (accepted) break;
    }
    gtk_widget_destroy(dialog);
    json_node_free(root); g_free(err); free(out.data);
    refresh_home_summary_v6(app);
}
