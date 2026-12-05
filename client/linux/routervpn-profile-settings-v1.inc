#include "routervpn-multihop-choices-v22.inc"

typedef struct {
    char *id;
    char *name;
    double latitude;
    double longitude;
    double latency_ms;
    gboolean has_coordinates;
} LinuxMultihopNodeV7;

typedef struct {
    App *app;
    GtkWidget *dialog;
    GtkWidget *map;
    GtkWidget *entry;
    GtkWidget *exit;
    GtkWidget *mode;
    GtkWidget *execution;
    GtkWidget *entry_mode;
    guint progress_poll;
    GtkWidget *summary;
    GtkWidget *connect;
    JsonArray *exit_modes;
    JsonArray *entry_modes;
    gboolean platform_supported;
    GPtrArray *nodes;
    int pick_role;
} LinuxMultihopDialogV7;

static void linux_multihop_node_free_v7(gpointer data) {
    LinuxMultihopNodeV7 *node = data;
    if (node == NULL) return;
    g_free(node->id);
    g_free(node->name);
    g_free(node);
}

static LinuxMultihopNodeV7 *linux_multihop_find_v7(LinuxMultihopDialogV7 *state, const char *id) {
    if (state == NULL || state->nodes == NULL || id == NULL || id[0] == '\0') return NULL;
    for (guint i = 0; i < state->nodes->len; i++) {
        LinuxMultihopNodeV7 *node = g_ptr_array_index(state->nodes, i);
        if (node != NULL && g_strcmp0(node->id, id) == 0) return node;
    }
    return NULL;
}

static void linux_multihop_map_point_v7(GtkAllocation *allocation, LinuxMultihopNodeV7 *node, double *x, double *y) {
    *x = (node->longitude + 180.0) / 360.0 * allocation->width;
    *y = (90.0 - node->latitude) / 180.0 * allocation->height;
}

static gboolean linux_multihop_can_connect_v22(LinuxMultihopDialogV7 *state) {
    const char *entry = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry));
    const char *exit = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->exit));
    const char *mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->mode));
    return state->platform_supported && linux_multihop_find_v7(state, entry) != NULL &&
        linux_multihop_find_v7(state, exit) != NULL && g_strcmp0(entry, exit) != 0 &&
        linux_multihop_exit_advertised_v22(state->exit_modes, mode) &&
        linux_multihop_execution_supported_v22(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->execution))) &&
        linux_multihop_entry_advertised_v23(state->entry_modes, gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry_mode)));
}

static gboolean linux_multihop_draw_v7(GtkWidget *widget, cairo_t *cr, gpointer data) {
    LinuxMultihopDialogV7 *state = data;
    GtkAllocation allocation;
    gtk_widget_get_allocation(widget, &allocation);
    double width = allocation.width;
    double height = allocation.height;
    cairo_set_source_rgb(cr, 0.055, 0.075, 0.12);
    cairo_paint(cr);
    cairo_set_source_rgb(cr, 0.20, 0.25, 0.34);
    cairo_set_line_width(cr, 1.0);
    for (int lon = -120; lon <= 120; lon += 60) {
        double x = (lon + 180.0) / 360.0 * width;
        cairo_move_to(cr, x, 0); cairo_line_to(cr, x, height);
    }
    for (int lat = -60; lat <= 60; lat += 30) {
        double y = (90.0 - lat) / 180.0 * height;
        cairo_move_to(cr, 0, y); cairo_line_to(cr, width, y);
    }
    cairo_stroke(cr);

    const char *entry_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry));
    const char *exit_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->exit));
    LinuxMultihopNodeV7 *entry = linux_multihop_find_v7(state, entry_id);
    LinuxMultihopNodeV7 *exit = linux_multihop_find_v7(state, exit_id);
    if (entry != NULL && exit != NULL && entry->has_coordinates && exit->has_coordinates) {
        double ex, ey, xx, xy;
        linux_multihop_map_point_v7(&allocation, entry, &ex, &ey);
        linux_multihop_map_point_v7(&allocation, exit, &xx, &xy);
        cairo_set_source_rgb(cr, 0.98, 0.70, 0.20);
        cairo_set_line_width(cr, 4.0);
        cairo_move_to(cr, ex, ey); cairo_line_to(cr, xx, xy); cairo_stroke(cr);
    }

    guint plotted = 0;
    for (guint i = 0; i < state->nodes->len; i++) {
        LinuxMultihopNodeV7 *node = g_ptr_array_index(state->nodes, i);
        if (node == NULL || !node->has_coordinates) continue;
        plotted++;
        double x, y;
        linux_multihop_map_point_v7(&allocation, node, &x, &y);
        gboolean is_entry = entry_id != NULL && g_strcmp0(node->id, entry_id) == 0;
        gboolean is_exit = exit_id != NULL && g_strcmp0(node->id, exit_id) == 0;
        if (is_entry) cairo_set_source_rgb(cr, 0.25, 0.62, 1.00);
        else if (is_exit) cairo_set_source_rgb(cr, 1.00, 0.42, 0.48);
        else cairo_set_source_rgb(cr, 0.20, 0.78, 0.66);
        cairo_arc(cr, x, y, is_entry || is_exit ? 8.0 : 5.0, 0, 2 * G_PI);
        cairo_fill(cr);
        cairo_set_source_rgb(cr, 0.92, 0.95, 1.0);
        cairo_move_to(cr, x + 10, y - 7);
        cairo_show_text(cr, node->name != NULL && node->name[0] ? node->name : node->id);
    }
    if (plotted == 0) {
        cairo_set_source_rgb(cr, 0.75, 0.78, 0.84);
        cairo_move_to(cr, 24, height / 2.0);
        cairo_show_text(cr, "No real node coordinates - AI-Board-VPN never invents map locations.");
    }
    return FALSE;
}

static void linux_multihop_update_summary_v7(LinuxMultihopDialogV7 *state, const char *runtime_status) {
    const char *entry_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry));
    const char *exit_id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->exit));
    LinuxMultihopNodeV7 *entry = linux_multihop_find_v7(state, entry_id);
    LinuxMultihopNodeV7 *exit = linux_multihop_find_v7(state, exit_id);
    GString *text = g_string_new(runtime_status != NULL ? runtime_status : "");
    if (text->len > 0) g_string_append(text, "\n");
    if (entry != NULL && exit != NULL) {
        g_string_append_printf(text, "Path: %s -> %s -> Internet", entry->name, exit->name);
        if (entry->latency_ms > 0 || exit->latency_ms > 0) {
            g_string_append_printf(text, "\nMeasured node medians: entry %.1f ms • exit %.1f ms", entry->latency_ms, exit->latency_ms);
            if (entry->latency_ms > 0 && exit->latency_ms > 0) {
                g_string_append_printf(text, " • independent-median sum %.1f ms (display estimate, not measured multihop RTT)", entry->latency_ms + exit->latency_ms);
            }
        }
        if (!entry->has_coordinates || !exit->has_coordinates) {
            g_string_append(text, "\nOne or both selected nodes have no stored coordinates; the path stays selectable but is not fabricated on the map.");
        }
    } else {
        g_string_append(text, "Choose two different nodes. Map markers can assign Entry or Exit when real coordinates exist.");
    }
    gtk_label_set_text(GTK_LABEL(state->summary), text->str);
    if (state->connect != NULL) gtk_widget_set_sensitive(state->connect, linux_multihop_can_connect_v22(state) && !linux_async_busy_v16(state->app));
    g_string_free(text, TRUE);
    gtk_widget_queue_draw(state->map);
}

static void linux_multihop_combo_changed_v7(GtkComboBox *combo, gpointer data) {
    (void)combo;
    linux_multihop_update_summary_v7((LinuxMultihopDialogV7 *)data, NULL);
}

static gboolean linux_multihop_map_click_v7(GtkWidget *widget, GdkEventButton *event, gpointer data) {
    LinuxMultihopDialogV7 *state = data;
    if (event->button != 1 || state->pick_role == 0) return FALSE;
    GtkAllocation allocation;
    gtk_widget_get_allocation(widget, &allocation);
    LinuxMultihopNodeV7 *best = NULL;
    double best_distance = 24.0 * 24.0;
    for (guint i = 0; i < state->nodes->len; i++) {
        LinuxMultihopNodeV7 *node = g_ptr_array_index(state->nodes, i);
        if (node == NULL || !node->has_coordinates) continue;
        double x, y;
        linux_multihop_map_point_v7(&allocation, node, &x, &y);
        double dx = event->x - x, dy = event->y - y;
        double distance = dx * dx + dy * dy;
        if (distance < best_distance) { best_distance = distance; best = node; }
    }
    if (best == NULL) return FALSE;
    GtkWidget *target = state->pick_role == 1 ? state->entry : state->exit;
    gtk_combo_box_set_active_id(GTK_COMBO_BOX(target), best->id);
    state->pick_role = 0;
    linux_multihop_update_summary_v7(state, "Map selection applied.");
    return TRUE;
}

static void linux_multihop_pick_entry_v7(GtkButton *button, gpointer data) {
    (void)button;
    LinuxMultihopDialogV7 *state = data;
    state->pick_role = 1;
    gtk_label_set_text(GTK_LABEL(state->summary), "Click a real-coordinate marker to use it as the multihop Entry.");
}

static void linux_multihop_pick_exit_v7(GtkButton *button, gpointer data) {
    (void)button;
    LinuxMultihopDialogV7 *state = data;
    state->pick_role = 2;
    gtk_label_set_text(GTK_LABEL(state->summary), "Click a real-coordinate marker to use it as the multihop Exit.");
}

static char *linux_multihop_progress_text_v1(const char *json) {
    JsonNode *root = parse_json(json);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) { if (root != NULL) json_node_free(root); return NULL; }
    JsonObject *top = json_node_get_object(root);
    JsonNode *node = json_object_get_member(top, "comparison");
    if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node)) { json_node_free(root); return NULL; }
    JsonObject *progress = json_node_get_object(node);
    gboolean tor = g_strcmp0(obj_string(progress, "last_node_measurement"), "tor-last-relay-http") == 0 &&
        g_strcmp0(obj_string(progress, "external_measurement"), "same-captured-endpoint-http") == 0;
    GString *out = g_string_new(tor ? "Tor comparison: " : "Comparison: ");
    g_string_append(out, obj_string(progress, "stage"));
    if (tor) g_string_append(out, "\nTor last-relay HTTP + same external-server HTTP response; each valid average is rechecked.");
    node = json_object_get_member(progress, "measurements");
    if (node != NULL && JSON_NODE_HOLDS_ARRAY(node)) {
        JsonArray *measurements = json_node_get_array(node);
        for (guint i = 0; i < MIN(json_array_get_length(measurements), 64u); i++) {
            JsonNode *item = json_array_get_element(measurements, i);
            if (item == NULL || !JSON_NODE_HOLDS_OBJECT(item)) continue;
            JsonObject *m = json_node_get_object(item);
            JsonNode *candidate_node = json_object_get_member(m, "candidate");
            if (candidate_node == NULL || !JSON_NODE_HOLDS_OBJECT(candidate_node)) continue;
            JsonObject *candidate = json_node_get_object(candidate_node);
            gboolean has_last = FALSE, has_external = FALSE, has_score = FALSE;
            double last = obj_double(m, "last_node_ms", &has_last);
            double external = obj_double(m, "external_ms", &has_external);
            double score = obj_double(m, "score_ms", &has_score);
            g_string_append_printf(out, "\n%s / %s: ", obj_string(candidate, "execution"), obj_string(candidate, "transport"));
            if (json_object_has_member(m, "eligible") && json_object_get_boolean_member(m, "eligible") && has_last && has_external && has_score && isfinite(last) && isfinite(external) && isfinite(score) && last > 0 && external > 0 && score > 0)
                g_string_append_printf(out, "(%.2f + %.2f) / 2 = %.2f ms", last, external, score);
            else g_string_append_printf(out, "rejected — %s", obj_string(m, "failure"));
        }
    }
    const char *failure = obj_string(progress, "failure");
    if (failure[0]) g_string_append_printf(out, "\n%s", failure);
    json_node_free(root);
    return g_string_free(out, FALSE);
}
static void linux_multihop_entry_changed_v23(GtkComboBox *combo, gpointer data) {
    LinuxMultihopDialogV7 *state = data;
    if (!routervpn_require_mutation_idle(state->app, "changing multihop entry transport")) {
        char *previous = linux_multihop_entry_choice_v23();
        g_signal_handlers_block_by_func(combo, G_CALLBACK(linux_multihop_entry_changed_v23), data);
        linux_multihop_select_preserving_v22(GTK_WIDGET(combo), previous);
        g_signal_handlers_unblock_by_func(combo, G_CALLBACK(linux_multihop_entry_changed_v23), data);
        g_free(previous); return;
    }
    linux_multihop_store_entry_v23(gtk_combo_box_get_active_id(combo));
    linux_multihop_update_summary_v7(state, NULL);
}

static void linux_multihop_execution_changed_v1(GtkComboBox *combo, gpointer data) {
    LinuxMultihopDialogV7 *state = data;
    if (!routervpn_require_mutation_idle(state->app, "changing multihop execution")) {
        char *previous = linux_multihop_execution_choice_v1();
        g_signal_handlers_block_by_func(combo, G_CALLBACK(linux_multihop_execution_changed_v1), data);
        gtk_combo_box_set_active_id(combo, previous);
        g_signal_handlers_unblock_by_func(combo, G_CALLBACK(linux_multihop_execution_changed_v1), data);
        g_free(previous); return;
    }
    linux_multihop_store_execution_v1(gtk_combo_box_get_active_id(combo));
    linux_multihop_update_summary_v7(state, NULL);
}
static gboolean linux_multihop_progress_poll_v1(gpointer data) {
    LinuxMultihopDialogV7 *state = data;
    const char *progress = g_object_get_data(G_OBJECT(state->app->window), "linux-multihop-progress");
    if (progress != NULL) linux_multihop_update_summary_v7(state, progress);
    gboolean busy = linux_async_busy_v16(state->app);
    gtk_widget_set_sensitive(state->entry, !busy);
    gtk_widget_set_sensitive(state->exit, !busy);
    gtk_widget_set_sensitive(state->mode, !busy);
    gtk_widget_set_sensitive(state->execution, !busy);
    gtk_widget_set_sensitive(state->entry_mode, !busy);
    gtk_widget_set_sensitive(state->connect, !busy && linux_multihop_can_connect_v22(state));
    return G_SOURCE_CONTINUE;
}
static void linux_multihop_dialog_destroy_v1(GtkWidget *widget, gpointer data) {
    (void)widget;
    LinuxMultihopDialogV7 *state = data;
    if (state->progress_poll != 0) { g_source_remove(state->progress_poll); state->progress_poll = 0; }
    state->dialog = NULL;
}
static void linux_multihop_refresh_v7(LinuxMultihopDialogV7 *state) {
    Buffer out = {0};
    char *err = NULL;
    state->platform_supported = FALSE;
    if (state->connect != NULL) gtk_widget_set_sensitive(state->connect, FALSE);
    if (!api_request("/api/multihop/status", "GET", NULL, 5000, &out, &err)) {
        gtk_label_set_text(GTK_LABEL(state->summary), err != NULL ? err : "Multihop status unavailable.");
        g_free(err); free(out.data); return;
    }
    JsonNode *root = parse_json(out.data);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) {
        gtk_label_set_text(GTK_LABEL(state->summary), "Multihop status returned invalid JSON.");
        if (root != NULL) json_node_free(root);
        g_free(err); free(out.data); return;
    }
    JsonObject *obj = json_node_get_object(root);
    g_clear_pointer(&state->entry_modes, json_array_unref);
    JsonNode *entry_modes = json_object_get_member(obj, "supported_entry_modes");
    if (entry_modes != NULL && JSON_NODE_HOLDS_ARRAY(entry_modes)) state->entry_modes = json_array_ref(json_node_get_array(entry_modes));
    char *selected_entry_mode = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry_mode)));
    g_signal_handlers_block_by_func(state->entry_mode, G_CALLBACK(linux_multihop_entry_changed_v23), state);
    linux_multihop_entry_choices_v23(state->entry_mode, state->entry_modes, selected_entry_mode);
    g_signal_handlers_unblock_by_func(state->entry_mode, G_CALLBACK(linux_multihop_entry_changed_v23), state);
    g_free(selected_entry_mode);
    g_clear_pointer(&state->exit_modes, json_array_unref);
    JsonNode *exit_modes = json_object_get_member(obj, "supported_exit_modes");
    if (exit_modes != NULL && JSON_NODE_HOLDS_ARRAY(exit_modes)) state->exit_modes = json_array_ref(json_node_get_array(exit_modes));
    char *old_entry = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry)));
    char *old_exit = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->exit)));
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(state->entry));
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(state->exit));
    g_ptr_array_set_size(state->nodes, 0);
    JsonArray *nodes = json_object_has_member(obj, "nodes") ? json_object_get_array_member(obj, "nodes") : NULL;
    if (nodes != NULL) {
        for (guint i = 0; i < json_array_get_length(nodes); i++) {
            JsonObject *profile = json_array_get_object_element(nodes, i);
            if (profile == NULL) continue;
            const char *id = obj_string(profile, "id");
            if (id[0] == '\0') continue;
            LinuxMultihopNodeV7 *node = g_new0(LinuxMultihopNodeV7, 1);
            node->id = g_strdup(id);
            node->name = g_strdup(obj_string(profile, "name")[0] ? obj_string(profile, "name") : id);
            gboolean has_lat = FALSE, has_lon = FALSE, has_latency = FALSE;
            node->latitude = obj_double(profile, "latitude", &has_lat);
            node->longitude = obj_double(profile, "longitude", &has_lon);
            node->latency_ms = obj_double(profile, "latency_median_ms", &has_latency);
            if (!has_latency) node->latency_ms = 0;
            node->has_coordinates = has_lat && has_lon && isfinite(node->latitude) && isfinite(node->longitude)
                && node->latitude >= -90 && node->latitude <= 90 && node->longitude >= -180 && node->longitude <= 180
                && !(node->latitude == 0 && node->longitude == 0);
            g_ptr_array_add(state->nodes, node);
            gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->entry), node->id, node->name);
            gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->exit), node->id, node->name);
        }
    }
    const char *status_entry = obj_string(obj, "entry_id");
    const char *status_exit = obj_string(obj, "exit_id");
    const char *want_entry = old_entry != NULL && old_entry[0] ? old_entry : status_entry;
    const char *want_exit = old_exit != NULL && old_exit[0] ? old_exit : status_exit;
    if (want_entry != NULL && want_entry[0]) gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->entry), want_entry);
    else if (state->nodes->len > 0) gtk_combo_box_set_active(GTK_COMBO_BOX(state->entry), 0);
    if (want_exit != NULL && want_exit[0]) gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->exit), want_exit);
    else if (state->nodes->len > 1) gtk_combo_box_set_active(GTK_COMBO_BOX(state->exit), 1);

    gboolean supported = json_object_has_member(obj, "platform_supported") && json_object_get_boolean_member(obj, "platform_supported");
    state->platform_supported = supported;
    gboolean connected = json_object_has_member(obj, "connected") && json_object_get_boolean_member(obj, "connected");
    const char *actual_exit = obj_string(obj, "actual_exit_id");
    const char *runtime_mode = obj_string(obj, "runtime_exit_mode");
    char *runtime = g_strdup_printf("Platform supported: %s • connected: %s%s%s%s%s",
        supported ? "yes" : "no", connected ? "yes" : "no",
        actual_exit[0] ? " • actual exit: " : "", actual_exit,
        runtime_mode[0] ? " • runtime: " : "", runtime_mode);
    char *comparison = linux_multihop_progress_text_v1(out.data);
    if (comparison != NULL) {
        char *combined = g_strdup_printf("%s\n%s", runtime, comparison);
        linux_multihop_update_summary_v7(state, combined);
        g_free(combined); g_free(comparison);
    } else linux_multihop_update_summary_v7(state, runtime);
    g_free(runtime); g_free(old_entry); g_free(old_exit);
    json_node_free(root); g_free(err); free(out.data);
}

static void linux_multihop_refresh_button_v7(GtkButton *button, gpointer data) {
    (void)button;
    linux_multihop_refresh_v7((LinuxMultihopDialogV7 *)data);
}

static void linux_multihop_connect_v7(GtkButton *button, gpointer data) {
    (void)button;
    LinuxMultihopDialogV7 *state = data;
    if (!routervpn_require_mutation_idle(state->app, "starting multihop")) { linux_multihop_update_summary_v7(state, "Disconnect AI-Board-VPN or let the active transition finish before changing the live route graph."); return; }
    const char *entry = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry));
    const char *exit = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->exit));
    const char *mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->mode));
    if (entry == NULL || exit == NULL || entry[0] == '\0' || exit[0] == '\0') {
        linux_multihop_update_summary_v7(state, "Select both entry and exit nodes first."); return;
    }
    if (g_strcmp0(entry, exit) == 0) {
        linux_multihop_update_summary_v7(state, "Entry and exit must be different nodes."); return;
    }
    if (!linux_multihop_can_connect_v22(state)) {
        linux_multihop_update_summary_v7(state, "Select supported entry and exit transports and two currently linked nodes; refresh if capabilities changed."); return;
    }
    JsonBuilder *builder = json_builder_new();
    json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "entry_id"); json_builder_add_string_value(builder, entry);
    json_builder_set_member_name(builder, "exit_id"); json_builder_add_string_value(builder, exit);
    json_builder_set_member_name(builder, "exit_mode"); json_builder_add_string_value(builder, mode);
    const char *entry_mode = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->entry_mode));
    json_builder_set_member_name(builder, "entry_mode"); json_builder_add_string_value(builder, entry_mode);
    const char *execution = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->execution));
    if (!linux_multihop_execution_supported_v22(execution)) { g_object_unref(builder); linux_multihop_update_summary_v7(state, "Choose Local, Server or Compare both; the saved execution is unavailable."); return; }
    json_builder_set_member_name(builder, "execution");
    json_builder_add_string_value(builder, execution);
    json_builder_end_object(builder);
    JsonNode *payload_root = json_builder_get_root(builder);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_root(gen, payload_root);
    char *payload = json_generator_to_data(gen, NULL);
    if (!routervpn_require_mutation_idle(state->app, "starting multihop")) {
        g_free(payload); json_node_free(payload_root); g_object_unref(gen); g_object_unref(builder); return;
    }
    guint64 request = linux_async_request_v17(state->app, "/api/multihop/connect", payload, linux_multihop_startup_timeout_v23(entry_mode, mode, execution), "Multihop exact exit-node path proof", FALSE);
    if (request != 0) {
        append_diag(state->app, "Multihop request queued; Connected still requires exact exit-node path proof. Use Disconnect on the map to stop.");
        gtk_dialog_response(GTK_DIALOG(state->dialog), GTK_RESPONSE_CLOSE);
    } else linux_multihop_update_summary_v7(state, "Multihop request refused; another owned operation is pending.");
    g_free(payload); json_node_free(payload_root); g_object_unref(gen); g_object_unref(builder);
}

#include "routervpn-via-entry-candidates-v1.inc"

static void on_linux_multihop_v7(GtkButton *button, gpointer data) {
    (void)button;
    App *app = data;
    LinuxMultihopDialogV7 state = {0};
    state.app = app;
    state.nodes = g_ptr_array_new_with_free_func(linux_multihop_node_free_v7);
    state.dialog = gtk_dialog_new_with_buttons(
        "AI-Board-VPN multihop / map", GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(state.dialog), 760, 650);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(state.dialog));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_set_border_width(GTK_CONTAINER(box), 14);
    GtkWidget *note = gtk_label_new("Local runs the exit tunnel on this device. Server trusts the entry node to run the exit. Compare tests both with the same external target; lowest (last-node + external) / 2 wins, and either timeout disqualifies that candidate. Choose two different nodes. Map click selection is available only for stored real coordinates; coordinate-less nodes remain selectable in the lists. Connected still requires exact exit-node proof.");
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f); gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 0);

    GtkWidget *grid = gtk_grid_new(); gtk_grid_set_row_spacing(GTK_GRID(grid), 7); gtk_grid_set_column_spacing(GTK_GRID(grid), 10);
    state.entry = gtk_combo_box_text_new(); state.exit = gtk_combo_box_text_new(); state.mode = gtk_combo_box_text_new();
    state.entry_mode = gtk_combo_box_text_new();
    char *saved_entry_mode = linux_multihop_entry_choice_v23();
    linux_multihop_entry_choices_v23(state.entry_mode, NULL, saved_entry_mode); g_free(saved_entry_mode);
    g_signal_connect(state.entry_mode, "changed", G_CALLBACK(linux_multihop_entry_changed_v23), &state);
    state.execution = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state.execution), "local", "Local — device-owned exit");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state.execution), "server", "Server — entry-owned exit");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state.execution), "auto", "Compare both — lowest valid average");
    char *saved_execution = linux_multihop_execution_choice_v1();
    linux_multihop_select_preserving_v22(state.execution, saved_execution); g_free(saved_execution);
    g_signal_connect(state.execution, "changed", G_CALLBACK(linux_multihop_execution_changed_v1), &state);
    linux_multihop_exit_choices_v22(state.mode, "shadowsocks");
    profile_settings_grid_row_v7(grid, 0, "Entry node", state.entry);
    profile_settings_grid_row_v7(grid, 1, "Exit node", state.exit);
    profile_settings_grid_row_v7(grid, 2, "Exit transport", state.mode);
    profile_settings_grid_row_v7(grid, 3, "Execution", state.execution);
    profile_settings_grid_row_v7(grid, 4, "Entry transport", state.entry_mode);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);

    GtkWidget *pick = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(pick), make_button("Pick Entry on map", G_CALLBACK(linux_multihop_pick_entry_v7), &state), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pick), make_button("Pick Exit on map", G_CALLBACK(linux_multihop_pick_exit_v7), &state), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pick), make_button("Refresh multihop", G_CALLBACK(linux_multihop_refresh_button_v7), &state), FALSE, FALSE, 0);
    state.connect = make_button("Connect real multihop", G_CALLBACK(linux_multihop_connect_v7), &state);
    gtk_box_pack_start(GTK_BOX(pick), state.connect, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), pick, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), make_button("Measure exits via entry…", G_CALLBACK(on_linux_candidates_v1), &state), FALSE, FALSE, 0);

    state.map = gtk_drawing_area_new(); gtk_widget_set_size_request(state.map, -1, 300);
    gtk_widget_add_events(state.map, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(state.map, "draw", G_CALLBACK(linux_multihop_draw_v7), &state);
    g_signal_connect(state.map, "button-press-event", G_CALLBACK(linux_multihop_map_click_v7), &state);
    gtk_box_pack_start(GTK_BOX(box), state.map, TRUE, TRUE, 0);
    state.summary = gtk_label_new("Loading multihop status…");
    gtk_label_set_xalign(GTK_LABEL(state.summary), 0.0f); gtk_label_set_line_wrap(GTK_LABEL(state.summary), TRUE);
    gtk_box_pack_start(GTK_BOX(box), state.summary, FALSE, FALSE, 0);
    g_signal_connect(state.entry, "changed", G_CALLBACK(linux_multihop_combo_changed_v7), &state);
    g_signal_connect(state.exit, "changed", G_CALLBACK(linux_multihop_combo_changed_v7), &state);
    g_signal_connect(state.mode, "changed", G_CALLBACK(linux_multihop_combo_changed_v7), &state);
    gtk_box_pack_start(GTK_BOX(content), box, TRUE, TRUE, 0);
    linux_multihop_refresh_v7(&state);
    linux_candidates_bind_entry_v1(&state);
    g_signal_connect(state.dialog, "destroy", G_CALLBACK(linux_multihop_dialog_destroy_v1), &state);
    state.progress_poll = g_timeout_add(250, linux_multihop_progress_poll_v1, &state);
    gtk_widget_show_all(state.dialog);
    gtk_dialog_run(GTK_DIALOG(state.dialog));
    if (state.progress_poll != 0) { g_source_remove(state.progress_poll); state.progress_poll = 0; }
    if (state.dialog != NULL) gtk_widget_destroy(state.dialog);
    g_ptr_array_unref(state.nodes);
    g_clear_pointer(&state.exit_modes, json_array_unref);
    g_clear_pointer(&state.entry_modes, json_array_unref);
}

static GtkWidget *profile_settings_combo_v7(const char *const labels[], const char *const ids[], guint count, const char *selected) {
    GtkWidget *combo = gtk_combo_box_text_new();
    for (guint i = 0; i < count; i++) {
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(combo), ids[i], labels[i]);
    }
    if (!gtk_combo_box_set_active_id(GTK_COMBO_BOX(combo), selected != NULL ? selected : "")) {
        gtk_combo_box_set_active(GTK_COMBO_BOX(combo), 0);
    }
    return combo;
}

static void profile_settings_grid_row_v7(GtkWidget *grid, int row, const char *label, GtkWidget *widget) {
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 1.0f);
    gtk_grid_attach(GTK_GRID(grid), l, 0, row, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), widget, 1, row, 1, 1);
}

static void on_linux_forwarding_rules(GtkButton *button, gpointer data) {
    App *app = data;
    GtkWidget *parent = button != NULL ? gtk_widget_get_toplevel(GTK_WIDGET(button)) : app->window;
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Port forwarding", GTK_WINDOW(GTK_IS_WINDOW(parent) ? parent : app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Add rule", 1, "Clear my rules", 2,
        "Refresh connection", 3, "Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 560, 350);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 18); gtk_box_set_spacing(GTK_BOX(box), 10);
    GtkWidget *note = gtk_label_new("Connect a routable AI-Board-VPN path first. Rules belong to this tunnel peer; reserved service ports are rejected. Protected DMZ is managed by an administrator in the private Setup Center.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE); gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 0);
    GtkWidget *grid = gtk_grid_new(); gtk_grid_set_row_spacing(GTK_GRID(grid), 8); gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    static const char *const labels[] = {"TCP", "UDP", "TCP and UDP"};
    static const char *const ids[] = {"tcp", "udp", "both"};
    GtkWidget *protocol = profile_settings_combo_v7(labels, ids, 3, "tcp");
    GtkWidget *from = gtk_spin_button_new_with_range(1, 65535, 1);
    GtkWidget *to = gtk_spin_button_new_with_range(0, 65535, 1);
    GtkWidget *target = gtk_spin_button_new_with_range(0, 65535, 1);
    profile_settings_grid_row_v7(grid, 0, "Protocol", protocol);
    profile_settings_grid_row_v7(grid, 1, "External port / range start", from);
    profile_settings_grid_row_v7(grid, 2, "Range end (0 = same port)", to);
    profile_settings_grid_row_v7(grid, 3, "Target port (0 = preserve)", target);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);
    GtkWidget *status = gtk_label_new(""); gtk_label_set_line_wrap(GTK_LABEL(status), TRUE); gtk_label_set_xalign(GTK_LABEL(status), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), status, FALSE, FALSE, 0); gtk_widget_show_all(dialog);
    char *router = NULL, *path_token = NULL;
    int action = 3;
    do {
        const char *path = action == 3 ? "/api/forwarding/master" : action == 1 ? "/api/forward" : "/api/forward/clear";
        char *payload = NULL;
        int first = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(from));
        int last = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(to));
        int destination = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(target));
        if (last == 0) last = first;
        if (action == 1 && (last < first || last - first > 4096 || (destination != 0 && first != last))) {
            gtk_label_set_text(GTK_LABEL(status), "Use at most 4097 ports. Target 0 preserves a range; remapping requires one external port.");
        } else if (action != 3 && (router == NULL || path_token == NULL)) {
            gtk_label_set_text(GTK_LABEL(status), "Refresh the connected AI-Board-VPN path first.");
        } else {
            if (action == 3) { g_clear_pointer(&router, g_free); g_clear_pointer(&path_token, g_free); }
            else {
                JsonObject *body = json_object_new();
                json_object_set_string_member(body, "router_id", router); json_object_set_string_member(body, "path_token", path_token);
                if (action == 1) {
                    json_object_set_string_member(body, "protocol", gtk_combo_box_get_active_id(GTK_COMBO_BOX(protocol)));
                    json_object_set_int_member(body, "from", first); json_object_set_int_member(body, "to", last);
                    json_object_set_int_member(body, "target_port", destination); json_object_set_boolean_member(body, "dmz", FALSE);
                }
                JsonNode *body_root = json_node_new(JSON_NODE_OBJECT); json_node_take_object(body_root, body);
                payload = json_to_string(body_root, FALSE); json_node_free(body_root);
            }
            Buffer reply = {0}; char *err = NULL;
            gboolean sent = api_request(path, action == 3 ? "GET" : "POST", payload, 10000, &reply, &err);
            JsonNode *root = sent ? parse_json(reply.data) : NULL;
            JsonObject *result = root != NULL && JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
            gboolean ok = FALSE, enabled = FALSE;
            gboolean accepted = linux_device_bool_v1(result, "ok", &ok) && ok;
            if (action == 3) accepted = accepted && linux_device_bool_v1(result, "enabled", &enabled) &&
                obj_string(result, "router_id")[0] != '\0' && linux_device_token_v1(linux_device_string_v1(result, "path_token"));
            else accepted = accepted && g_strcmp0(obj_string(result, "router_id"), router) == 0 &&
                g_strcmp0(obj_string(result, "path_token"), path_token) == 0 && g_strcmp0(obj_string(result, "action"), path) == 0;
            if (!accepted) {
                gtk_label_set_text(GTK_LABEL(status), err != NULL ? err : "The forwarding response could not be verified. Refresh before retrying.");
                g_clear_pointer(&router, g_free); g_clear_pointer(&path_token, g_free);
            } else if (action == 3) {
                router = g_strdup(obj_string(result, "router_id")); path_token = g_strdup(obj_string(result, "path_token"));
                char *message = g_strdup_printf("Connected node: %s. Forwarding master: %s.", obj_string(result, "name"), enabled ? "On" : "Off — enable Forward beside Connect for incoming traffic");
                gtk_label_set_text(GTK_LABEL(status), message); g_free(message);
            } else gtk_label_set_text(GTK_LABEL(status), action == 1
                ? "The router accepted the rule. Enable the Forward master and check reachability from outside your home network."
                : "The router cleared your peer-owned rules. Other clients and administrator rules are unchanged.");
            if (root != NULL) json_node_free(root);
            g_free(payload); free(reply.data); g_free(err);
        }
        gtk_dialog_set_response_sensitive(GTK_DIALOG(dialog), 1, router != NULL);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(dialog), 2, router != NULL);
        action = gtk_dialog_run(GTK_DIALOG(dialog));
    } while (action >= 1 && action <= 3);
    g_free(router); g_free(path_token); gtk_widget_destroy(dialog);
}

// Startup-only payload: retain the captured node revision, never serialize an
// imported protocol or its private credentials through the Router settings UI.
static char *profile_startup_payload_v7(JsonObject *captured, const char *mode, gboolean automatic) {
    const char *id = obj_string(captured, "profile_id");
    const char *token = obj_string(captured, "profile_token");
    if (id[0] == '\0' || token[0] == '\0') return NULL;
    JsonBuilder *builder = json_builder_new();
    json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "profile_id"); json_builder_add_string_value(builder, id);
    json_builder_set_member_name(builder, "profile_token"); json_builder_add_string_value(builder, token);
    json_builder_set_member_name(builder, "startup_mode"); json_builder_add_string_value(builder, mode != NULL ? mode : "manual");
    json_builder_set_member_name(builder, "auto_connect"); json_builder_add_boolean_value(builder, automatic);
    json_builder_end_object(builder);
    JsonNode *root = json_builder_get_root(builder);
    JsonGenerator *generator = json_generator_new();
    json_generator_set_root(generator, root);
    char *payload = json_generator_to_data(generator, NULL);
    g_object_unref(generator); json_node_free(root); g_object_unref(builder);
    return payload;
}

static gboolean profile_external_startup_dialog_v7(App *app) {
    Buffer out = {0}; char *err = NULL;
    if (!api_request("/api/profile/startup", "GET", NULL, 5000, &out, &err)) {
        g_free(err); free(out.data); return FALSE;
    }
    JsonNode *root = parse_json(out.data);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root) ||
        g_strcmp0(obj_string(json_node_get_object(root), "node_kind"), "external") != 0) {
        if (root != NULL) json_node_free(root);
        g_free(err); free(out.data); return FALSE;
    }
    JsonObject *captured = json_node_get_object(root);
    gboolean busy = routervpn_mutation_busy(app);
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Imported node startup", GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Cancel", GTK_RESPONSE_CANCEL,
        "Save startup", GTK_RESPONSE_OK, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 520, 220);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    GtkWidget *note = gtk_label_new(busy ? "Disconnect before changing startup settings."
        : "Saved connection uses this node's protocol and hop settings. Last keeps a still-valid proved Local/Server choice.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 8);
    static const char *const labels[] = {"Saved connection", "Last proven connection", "Manual / stay disconnected"};
    static const char *const ids[] = {"auto", "last", "manual"};
    const char *saved_mode = obj_string(captured, "startup_mode");
    GtkWidget *mode = profile_settings_combo_v7(labels, ids, G_N_ELEMENTS(ids),
        g_strcmp0(saved_mode, "smart-auto") == 0 ? "auto" : saved_mode);
    gtk_box_pack_start(GTK_BOX(box), mode, FALSE, FALSE, 8);
    GtkWidget *automatic = gtk_check_button_new_with_label("Auto-connect when AI-Board-VPN starts");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(automatic), json_object_has_member(captured, "auto_connect") && json_object_get_boolean_member(captured, "auto_connect"));
    gtk_box_pack_start(GTK_BOX(box), automatic, FALSE, FALSE, 8);
    gtk_widget_set_sensitive(mode, !busy); gtk_widget_set_sensitive(automatic, !busy);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(dialog), GTK_RESPONSE_OK, !busy);
    gtk_widget_show_all(dialog);
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_OK && !busy &&
        routervpn_require_mutation_idle(app, "saving imported-node startup")) {
        char *payload = profile_startup_payload_v7(captured, gtk_combo_box_get_active_id(GTK_COMBO_BOX(mode)),
            gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(automatic)));
        Buffer saved = {0}; char *save_err = NULL;
        if (payload != NULL && api_request("/api/profile/startup", "POST", payload, 8000, &saved, &save_err)) {
            append_diag(app, "Startup settings saved for this imported node.");
        } else append_diag(app, save_err != NULL ? save_err : "Reopen Settings to capture the selected node.");
        g_free(payload); free(saved.data); g_free(save_err);
    }
    gtk_widget_destroy(dialog); json_node_free(root); g_free(err); free(out.data);
    refresh_home_summary_v6(app);
    return TRUE;
}

static gboolean profile_router_settings_capture_v7(App *app, JsonObject *settings) {
    const char *id = linux_device_string_v1(settings, "profile_id");
    return id != NULL && id[0] != '\0' && g_strcmp0(id, active_router_id(app)) == 0 &&
        linux_device_token_v1(linux_device_string_v1(settings, "profile_token"));
}

static void on_profile_settings_v7(GtkButton *button, gpointer data) {
    (void)button;
    App *app = data;
    if (linux_device_settings_open_v1(app)) return;
    Buffer out = {0};
    char *err = NULL;
    if (!api_request("/api/profile/settings", "GET", NULL, 5000, &out, &err)) {
        if (profile_external_startup_dialog_v7(app)) { g_free(err); free(out.data); return; }
        append_diag(app, err != NULL ? err : "Profile settings unavailable");
        g_free(err);
        free(out.data);
        return;
    }

    JsonNode *root = parse_json(out.data);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) {
        append_diag(app, "Profile settings returned invalid JSON.");
        if (root != NULL) {
            json_node_free(root);
        }
        g_free(err);
        free(out.data);
        return;
    }
    JsonObject *settings = json_node_get_object(root);
    if (!profile_router_settings_capture_v7(app, settings)) {
        append_diag(app, "The selected node changed while opening Settings. Reopen Settings.");
        json_node_free(root); g_free(err); free(out.data); return;
    }
    gboolean mutation_busy = routervpn_mutation_busy(app);

    GtkWidget *dialog = gtk_dialog_new_with_buttons(
        "AI-Board-VPN profile settings", GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Cancel", GTK_RESPONSE_CANCEL,
        "Save for next connection", GTK_RESPONSE_OK,
        NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 640, 620);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_vexpand(scroll, TRUE);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 9);
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    GtkWidget *note = gtk_label_new("Disconnect before saving. These are persistent selected-node preferences; unsupported runtime features remain unavailable and saved values are not runtime proof.");
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), make_button("Port forwarding rules…", G_CALLBACK(on_linux_forwarding_rules), app), FALSE, FALSE, 0);
    GtkWidget *multihop = gtk_button_new_with_label("Multihop / Map — choose Entry -> Exit");
    g_signal_connect(multihop, "clicked", G_CALLBACK(on_linux_multihop_v7), app);
    gtk_box_pack_start(GTK_BOX(box), multihop, FALSE, FALSE, 0);
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 7);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);

    GtkWidget *lan = gtk_check_button_new_with_label("Allow home LAN access");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(lan), json_object_has_member(settings, "home_lan_access") && json_object_get_boolean_member(settings, "home_lan_access"));
    gtk_box_pack_start(GTK_BOX(box), lan, FALSE, FALSE, 0);

    static const char *const kill_labels[] = {"Off", "On connect", "Always / strict"};
    static const char *const kill_ids[] = {"off", "on-connect", "always"};
    static const char *const ipv6_labels[] = {"Auto", "On", "Off"};
    static const char *const ipv6_ids[] = {"auto", "on", "off"};
    static const char *const base_labels[] = {"Auto", "WireGuard", "AmneziaWG"};
    static const char *const base_ids[] = {"auto", "wg", "awg"};
    static const char *const start_layer_labels[] = {"Off — default", "AES-256-GCM — authenticated", "AES-256-GCM + XOR whitening"};
    static const char *const start_layer_ids[] = {"off", "aes-256-gcm", "aes-256-gcm+xor-whitening"};
    static const char *const mtu_labels[] = {"Default", "Auto measured", "Manual"};
    static const char *const mtu_ids[] = {"default", "auto", "manual"};
    static const char *const startup_labels[] = {"Manual", "AUTO", "SMART AUTO", "Last mode"};
    static const char *const startup_ids[] = {"manual", "auto", "smart-auto", "last"};

    GtkWidget *kill = profile_settings_combo_v7(kill_labels, kill_ids, G_N_ELEMENTS(kill_ids), obj_string(settings, "kill_switch_policy"));
    profile_settings_grid_row_v7(grid, 0, "Kill switch", kill);
    GtkWidget *ipv6 = profile_settings_combo_v7(ipv6_labels, ipv6_ids, G_N_ELEMENTS(ipv6_ids), obj_string(settings, "ipv6_mode"));
    profile_settings_grid_row_v7(grid, 1, "IPv6 policy", ipv6);
    GtkWidget *base = profile_settings_combo_v7(base_labels, base_ids, G_N_ELEMENTS(base_ids), obj_string(settings, "base_tunnel"));
    profile_settings_grid_row_v7(grid, 2, "WG/AWG base", base);

    GtkWidget *fallback = gtk_check_button_new_with_label("Allow WG/AWG base fallback");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(fallback), json_object_has_member(settings, "base_fallback") && json_object_get_boolean_member(settings, "base_fallback"));
    gtk_box_pack_start(GTK_BOX(box), fallback, FALSE, FALSE, 0);

    GtkWidget *start_layer = profile_settings_combo_v7(start_layer_labels, start_layer_ids, G_N_ELEMENTS(start_layer_ids), obj_string(settings, "start_layer"));
    profile_settings_grid_row_v7(grid, 3, "Start Layer", start_layer);
    GtkWidget *start_layer_note = gtk_label_new("AES uses vetted Shadowsocks 2022 BLAKE3 AES-256-GCM. AES+XOR keeps AES as the authenticated security boundary and only whitens the already-encrypted stream; XOR is never counted as encryption. Unsupported direct/multihop graphs fail closed rather than dropping the saved layer.");
    gtk_label_set_xalign(GTK_LABEL(start_layer_note), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(start_layer_note), TRUE);
    gtk_box_pack_start(GTK_BOX(box), start_layer_note, FALSE, FALSE, 0);

    GtkWidget *mtu = profile_settings_combo_v7(mtu_labels, mtu_ids, G_N_ELEMENTS(mtu_ids), obj_string(settings, "mtu_policy"));
    profile_settings_grid_row_v7(grid, 4, "MTU policy", mtu);
    GtkWidget *manual = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(manual), "Manual MTU 576–9000");
    if (json_object_has_member(settings, "manual_mtu")) {
        int current_manual = (int)json_object_get_int_member(settings, "manual_mtu");
        if (current_manual > 0) {
            char tmp[16];
            g_snprintf(tmp, sizeof(tmp), "%d", current_manual);
            gtk_entry_set_text(GTK_ENTRY(manual), tmp);
        }
    }
    profile_settings_grid_row_v7(grid, 5, "Manual MTU", manual);
    linux_device_wide_mtu_button_v1(app, box);

    GtkWidget *daita = gtk_check_button_new_with_label("DAITA-like bounded cover traffic (supported modes only)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(daita), json_object_has_member(settings, "daita_enabled") && json_object_get_boolean_member(settings, "daita_enabled"));
    gtk_box_pack_start(GTK_BOX(box), daita, FALSE, FALSE, 0);
    GtkWidget *jumbo = gtk_check_button_new_with_label("Jumbo TUN (compatible TUN/proxy paths only)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(jumbo), json_object_has_member(settings, "jumbo_tun") && json_object_get_boolean_member(settings, "jumbo_tun"));
    gtk_box_pack_start(GTK_BOX(box), jumbo, FALSE, FALSE, 0);
    GtkWidget *socks = gtk_check_button_new_with_label("Local SOCKS5 TCP utility (127.0.0.1:1080)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(socks), json_object_has_member(settings, "socks_enabled") && json_object_get_boolean_member(settings, "socks_enabled"));
    gtk_box_pack_start(GTK_BOX(box), socks, FALSE, FALSE, 0);

    GtkWidget *startup = profile_settings_combo_v7(startup_labels, startup_ids, G_N_ELEMENTS(startup_ids), obj_string(settings, "startup_mode"));
    profile_settings_grid_row_v7(grid, 6, "Startup behavior", startup);
    GtkWidget *autoconnect = gtk_check_button_new_with_label("Auto-connect when AI-Board-VPN starts");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(autoconnect), json_object_has_member(settings, "auto_connect") && json_object_get_boolean_member(settings, "auto_connect"));
    gtk_box_pack_start(GTK_BOX(box), autoconnect, FALSE, FALSE, 0);

    int effective_mtu = json_object_has_member(settings, "effective_mtu") ? (int)json_object_get_int_member(settings, "effective_mtu") : 0;
    char effective_text[160];
    g_snprintf(effective_text, sizeof(effective_text), "Current effective MTU: %s%d%s%s",
        effective_mtu > 0 ? "" : "default/not measured", effective_mtu > 0 ? effective_mtu : 0,
        effective_mtu > 0 && obj_string(settings, "effective_mtu_source")[0] ? " • " : "",
        effective_mtu > 0 ? obj_string(settings, "effective_mtu_source") : "");
    GtkWidget *effective = gtk_label_new(effective_text);
    gtk_label_set_xalign(GTK_LABEL(effective), 0.0f);
    gtk_box_pack_start(GTK_BOX(box), effective, FALSE, FALSE, 0);

    GtkWidget *save_button = gtk_dialog_get_widget_for_response(GTK_DIALOG(dialog), GTK_RESPONSE_OK);
    GtkWidget *mutable_widgets[] = {multihop, lan, kill, ipv6, base, fallback, mtu, manual, daita, jumbo, socks, startup, autoconnect};
    for (guint i = 0; i < G_N_ELEMENTS(mutable_widgets); i++) gtk_widget_set_sensitive(mutable_widgets[i], !mutation_busy);
    if (save_button != NULL) gtk_widget_set_sensitive(save_button, !mutation_busy);
    if (mutation_busy) gtk_label_set_text(GTK_LABEL(note), "Connected/transitioning: settings are read-only. Disconnect AI-Board-VPN or let the active transition finish before saving persistent node policy.");

    gtk_container_add(GTK_CONTAINER(scroll), box);
    gtk_box_pack_start(GTK_BOX(content), scroll, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);

    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_OK) {
        if (!routervpn_require_mutation_idle(app, "saving persistent node settings")) { gtk_widget_destroy(dialog); json_node_free(root); g_free(err); free(out.data); refresh_home_summary_v6(app); return; }
        const char *mtu_policy = gtk_combo_box_get_active_id(GTK_COMBO_BOX(mtu));
        int manual_mtu = (int)g_ascii_strtoll(gtk_entry_get_text(GTK_ENTRY(manual)), NULL, 10);
        if (g_strcmp0(mtu_policy, "manual") == 0 && (manual_mtu < 576 || manual_mtu > 9000)) {
            append_diag(app, "Profile settings not saved: manual MTU must be 576–9000.");
        } else {
            if (g_strcmp0(mtu_policy, "manual") != 0) {
                manual_mtu = 0;
            }
            JsonBuilder *builder = json_builder_new();
            json_builder_begin_object(builder);
#define ADD_BOOL(name, value) do { json_builder_set_member_name(builder, name); json_builder_add_boolean_value(builder, value); } while (0)
#define ADD_STR(name, value) do { json_builder_set_member_name(builder, name); json_builder_add_string_value(builder, (value) != NULL ? (value) : ""); } while (0)
            ADD_STR("profile_id", linux_device_string_v1(settings, "profile_id"));
            ADD_STR("profile_token", linux_device_string_v1(settings, "profile_token"));
            ADD_BOOL("home_lan_access", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(lan)));
            ADD_STR("kill_switch_policy", gtk_combo_box_get_active_id(GTK_COMBO_BOX(kill)));
            ADD_STR("ipv6_mode", gtk_combo_box_get_active_id(GTK_COMBO_BOX(ipv6)));
            ADD_STR("base_tunnel", gtk_combo_box_get_active_id(GTK_COMBO_BOX(base)));
            ADD_BOOL("base_fallback", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(fallback)));
            ADD_STR("start_layer", gtk_combo_box_get_active_id(GTK_COMBO_BOX(start_layer)));
            ADD_STR("mtu_policy", mtu_policy);
            json_builder_set_member_name(builder, "manual_mtu");
            json_builder_add_int_value(builder, manual_mtu);
            ADD_BOOL("daita_enabled", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(daita)));
            ADD_BOOL("jumbo_tun", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(jumbo)));
            ADD_BOOL("socks_enabled", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(socks)));
            ADD_STR("startup_mode", gtk_combo_box_get_active_id(GTK_COMBO_BOX(startup)));
            ADD_BOOL("auto_connect", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(autoconnect)));
#undef ADD_BOOL
#undef ADD_STR
            json_builder_end_object(builder);

            JsonGenerator *gen = json_generator_new();
            JsonNode *payload_root = json_builder_get_root(builder);
            json_generator_set_root(gen, payload_root);
            char *payload = json_generator_to_data(gen, NULL);
            Buffer saved = {0};
            char *save_err = NULL;
            if (api_request("/api/profile/settings", "POST", payload, 8000, &saved, &save_err)) {
                append_diag(app, "Profile settings saved for the next supported connection; saved preferences are not runtime proof.");
            } else {
                append_diag(app, save_err != NULL ? save_err : "Profile settings save failed.");
            }
            free(saved.data);
            g_free(save_err);
            g_free(payload);
            json_node_free(payload_root);
            g_object_unref(gen);
            g_object_unref(builder);
        }
    }

    gtk_widget_destroy(dialog);
    json_node_free(root);
    g_free(err);
    free(out.data);
    refresh_home_summary_v6(app);
}

/* Safe settings contract: /api/profile/settings only; never redacted full-profile POST.
 * LAN Off / kill switch / IPv6 / WG-AWG base+fallback / authenticated AES/XOR-whitening Start Layer /
 * default-auto-manual MTU / DAITA-like / Jumbo TUN / SOCKS5 / startup/autoconnect.
 * Linux Advanced also exposes real /api/multihop/status + /api/multihop/connect with
 * stored-coordinate map selection/path drawing; absent coordinates are never invented.
 */
