/* CUSTOM choices and selected mode share one checked, atomic file publication.
 * This builder never changes node credentials and never treats Save as Connect. */
#include "routervpn-custom-store-v18.inc"

/* Inspect the authoritative selected node, not a stale combo box or an external
 * fallback. CUSTOM's single-node solver must not silently replace a hop graph. */
static gboolean linux_custom_connect_v18(LinuxUnifiedV8 *state, const char *layers, gboolean ordered, const char *opened_id) {
    if (!routervpn_require_mutation_idle(state->app, "starting the saved CUSTOM preset")) return FALSE;
    if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(state->multihop))) {
        append_diag(state->app, "Preset saved. Save & Connect requires Multihop off; the selected hop graph was not replaced.");
        return FALSE;
    }
    if (!opened_id || !opened_id[0] ||
        g_strcmp0(opened_id, gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node))) != 0) {
        append_diag(state->app, "Preset saved. Select the original AI-Board-VPN node before connecting it.");
        return FALSE;
    }
    Buffer out = {0}; char *error = NULL;
    gboolean linked = FALSE;
    if (api_request("/api/profiles", "GET", NULL, 3500, &out, &error)) {
        g_autoptr(JsonNode) root = parse_json(out.data);
        JsonObject *store = root && JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
        JsonObject *profile = external_source_profile_v24(store, opened_id);
        if (profile && g_strcmp0(external_source_selection_v24(store), opened_id) == 0) {
            JsonNode *kind = json_object_get_member(profile, "node_kind");
            linked = !kind || (JSON_NODE_HOLDS_VALUE(kind) && json_node_get_value_type(kind) == G_TYPE_STRING &&
                     (!json_node_get_string(kind)[0] || g_ascii_strcasecmp(json_node_get_string(kind), "router-vpn") == 0));
        }
    }
    g_free(error); free(out.data);
    if (!linked) {
        append_diag(state->app, "Preset saved. Select the original AI-Board-VPN node before connecting it.");
        return FALSE;
    }
    if (!routervpn_require_mutation_idle(state->app, "starting the saved CUSTOM preset")) return FALSE;
    char *body = strategy_custom_body_kind_v18(layers, opened_id, ordered);
    guint64 request = body ? linux_async_request_v17(state->app, "/api/strategy/custom", body,
        240000, "Saved CUSTOM preset; exact requested graph", FALSE) : 0;
    g_free(body);
    if (request == 0) append_diag(state->app, "Preset saved, but its CUSTOM connection was not started.");
    return request != 0;
}

typedef struct {
    GtkWidget *list, *choice, *kind, *pages;
    GPtrArray *values;
} LinuxCustomOrderV18;
static void linux_custom_order_render_v18(LinuxCustomOrderV18 *order, gint selected) {
    GList *rows = gtk_container_get_children(GTK_CONTAINER(order->list));
    for (GList *it = rows; it; it = it->next) gtk_widget_destroy(GTK_WIDGET(it->data));
    g_list_free(rows);
    for (guint i = 0; i < order->values->len; i++) {
        g_autofree char *text = g_strdup_printf("%u. %s", i + 1, (char *)g_ptr_array_index(order->values, i));
        GtkWidget *label = gtk_label_new(text); gtk_label_set_xalign(GTK_LABEL(label), 0);
        gtk_widget_set_margin_start(label, 8); gtk_widget_set_margin_top(label, 6); gtk_widget_set_margin_bottom(label, 6);
        gtk_list_box_insert(GTK_LIST_BOX(order->list), label, -1);
    }
    gtk_widget_show_all(order->list);
    if (selected >= 0) gtk_list_box_select_row(GTK_LIST_BOX(order->list), gtk_list_box_get_row_at_index(GTK_LIST_BOX(order->list), selected));
}
static void linux_custom_order_add_v18(GtkButton *button, gpointer data) {
    (void)button; LinuxCustomOrderV18 *order = data;
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(order->choice));
    if (!id || order->values->len >= 8) return;
    g_ptr_array_add(order->values, g_strdup(id)); linux_custom_order_render_v18(order, (gint)order->values->len - 1);
}
static void linux_custom_order_move_v18(GtkButton *button, gpointer data) {
    LinuxCustomOrderV18 *order = data;
    GtkListBoxRow *row = gtk_list_box_get_selected_row(GTK_LIST_BOX(order->list));
    if (!row) return;
    gint index = gtk_list_box_row_get_index(row), step = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "custom-step-v18"));
    if (step == 0) { g_ptr_array_remove_index(order->values, index); linux_custom_order_render_v18(order, MIN(index, (gint)order->values->len - 1)); return; }
    gint next = index + step;
    if (next < 0 || next >= (gint)order->values->len) return;
    gpointer value = order->values->pdata[index]; order->values->pdata[index] = order->values->pdata[next]; order->values->pdata[next] = value;
    linux_custom_order_render_v18(order, next);
}
static void linux_custom_kind_changed_v18(GtkComboBox *combo, gpointer data) {
    LinuxCustomOrderV18 *order = data;
    gtk_stack_set_visible_child_name(GTK_STACK(order->pages), gtk_combo_box_get_active(combo) == 1 ? "ordered" : "layers");
}

static void linux_custom_builder_v18(LinuxUnifiedV8 *state) {
    g_autofree char *opened_id = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node)));
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->mode));
    char *selected = g_strdup(id ? id : "smart-auto");
    char *editing = g_str_has_prefix(selected, "custom:") ? g_strdup(selected + 7) : NULL;
    gboolean was_ordered = FALSE;
    char *old_layers = editing ? linux_unified_custom_values_v18(selected, &was_ordered) : NULL;
    g_free(selected);
    GHashTable *old = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    if (old_layers && !was_ordered) {
        char **parts = g_strsplit(old_layers, ",", -1);
        for (guint i = 0; parts[i]; i++) if (g_strstrip(parts[i])[0]) g_hash_table_add(old, g_strdup(parts[i]));
        g_strfreev(parts);
    }
    GtkWidget *dialog = gtk_dialog_new_with_buttons("CUSTOM preset builder", GTK_WINDOW(state->app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Cancel", GTK_RESPONSE_CANCEL,
        "Save", GTK_RESPONSE_ACCEPT, "Save & Connect", GTK_RESPONSE_APPLY, NULL);
    g_object_ref(dialog); g_object_ref(state->app->window);
    if (editing) gtk_dialog_add_button(GTK_DIALOG(dialog), "Delete", GTK_RESPONSE_REJECT);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 620, 620);
    gtk_widget_set_size_request(dialog, 520, 460);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 14);
    GtkWidget *note = gtk_label_new("Choose required layers or complete transports ordered from the application toward the outer network. TLS, PQ and parallel lanes stay within each unit. Invalid chains show the controller reason. Save & Connect requires a Router node with Multihop off.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(note), 60);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 8);
    GtkWidget *name = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(name), "Preset name");
    if (editing) gtk_entry_set_text(GTK_ENTRY(name), editing);
    gtk_box_pack_start(GTK_BOX(box), name, FALSE, FALSE, 6);
    LinuxCustomOrderV18 order = {0}; order.values = g_ptr_array_new_with_free_func(g_free);
    order.kind = gtk_combo_box_text_new(); gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(order.kind), "Required layers (legacy)"); gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(order.kind), "Ordered complete transports");
    gtk_combo_box_set_active(GTK_COMBO_BOX(order.kind), was_ordered ? 1 : 0); gtk_box_pack_start(GTK_BOX(box), order.kind, FALSE, FALSE, 6);
    order.pages = gtk_stack_new(); gtk_box_pack_start(GTK_BOX(box), order.pages, TRUE, TRUE, 6);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL), *flow = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(flow), GTK_SELECTION_NONE);
    gtk_flow_box_set_min_children_per_line(GTK_FLOW_BOX(flow), 1); gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(flow), 3);
    gtk_container_add(GTK_CONTAINER(scroll), flow); gtk_stack_add_named(GTK_STACK(order.pages), scroll, "layers");
    GPtrArray *checks = g_ptr_array_new();
    for (guint i = 0; linux_custom_layers_v8[i]; i++) {
        GtkWidget *check = gtk_check_button_new_with_label(linux_custom_layers_v8[i]);
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(check), g_hash_table_contains(old, linux_custom_layers_v8[i]));
        g_object_set_data_full(G_OBJECT(check), "custom-layer-v18", g_strdup(linux_custom_layers_v8[i]), g_free);
        g_ptr_array_add(checks, check); gtk_container_add(GTK_CONTAINER(flow), check);
    }
    /* Editing on a different catalog must not silently discard required layers.
     * Keep unknown saved layers selected, label them, and let the user remove
     * them explicitly. Connection still requires the exact server solver. */
    GHashTableIter old_iter; gpointer old_layer;
    g_hash_table_iter_init(&old_iter, old);
    while (g_hash_table_iter_next(&old_iter, &old_layer, NULL)) {
        gboolean known = FALSE;
        for (guint i = 0; linux_custom_layers_v8[i]; i++) if (g_strcmp0(old_layer, linux_custom_layers_v8[i]) == 0) known = TRUE;
        if (known) continue;
        char *label = g_strdup_printf("%s — not in this catalog", (const char *)old_layer);
        GtkWidget *check = gtk_check_button_new_with_label(label); g_free(label);
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(check), TRUE);
        g_object_set_data_full(G_OBJECT(check), "custom-layer-v18", g_strdup(old_layer), g_free);
        g_ptr_array_add(checks, check); gtk_container_add(GTK_CONTAINER(flow), check);
    }
    GtkWidget *ordered_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6), *append_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    order.choice = gtk_combo_box_text_new();
    for (guint i = 0; linux_custom_transports_v18[i]; i++) gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(order.choice), linux_custom_transports_v18[i], linux_custom_transports_v18[i]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(order.choice), 0);
    gtk_box_pack_start(GTK_BOX(append_row), order.choice, TRUE, TRUE, 0); gtk_box_pack_start(GTK_BOX(append_row), make_button("Append", G_CALLBACK(linux_custom_order_add_v18), &order), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ordered_box), append_row, FALSE, FALSE, 0);
    GtkWidget *ordered_scroll = gtk_scrolled_window_new(NULL, NULL); order.list = gtk_list_box_new();
    gtk_widget_set_size_request(ordered_scroll, -1, 120);
    gtk_container_add(GTK_CONTAINER(ordered_scroll), order.list); gtk_box_pack_start(GTK_BOX(ordered_box), ordered_scroll, TRUE, TRUE, 0);
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const char *titles[] = {"Move up", "Move down", "Remove"}; const int steps[] = {-1,1,0};
    for (guint i = 0; i < 3; i++) { GtkWidget *button = make_button(titles[i], G_CALLBACK(linux_custom_order_move_v18), &order); g_object_set_data(G_OBJECT(button), "custom-step-v18", GINT_TO_POINTER(steps[i])); gtk_box_pack_start(GTK_BOX(actions), button, FALSE, FALSE, 0); }
    gtk_box_pack_start(GTK_BOX(ordered_box), actions, FALSE, FALSE, 0);
    GtkWidget *limit = gtk_label_new("1–8 complete units • application → outer network"); gtk_box_pack_start(GTK_BOX(ordered_box), limit, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(order.pages), ordered_box, "ordered");
    if (was_ordered && old_layers) { g_auto(GStrv) parts = g_strsplit(old_layers, ",", -1); for (guint i = 0; parts[i]; i++) g_ptr_array_add(order.values, g_strdup(parts[i])); }
    linux_custom_order_render_v18(&order, -1); g_signal_connect(order.kind, "changed", G_CALLBACK(linux_custom_kind_changed_v18), &order);
    /* Stable handles let the shipping UI acceptance drive these actual widgets. */
    g_object_set_data(G_OBJECT(dialog), "custom-name-v18", name);
    g_object_set_data(G_OBJECT(dialog), "custom-checks-v18", checks);
    gtk_widget_show_all(dialog); linux_custom_kind_changed_v18(GTK_COMBO_BOX(order.kind), &order);
    char *connect_layers = NULL; gboolean connect_ordered = FALSE;
    for (;;) {
        int response = gtk_dialog_run(GTK_DIALOG(dialog));
        if (response != GTK_RESPONSE_ACCEPT && response != GTK_RESPONSE_APPLY && response != GTK_RESPONSE_REJECT) break;
        if (!routervpn_require_mutation_idle(state->app, response == GTK_RESPONSE_REJECT ? "deleting a CUSTOM preset" : "saving a CUSTOM preset")) break;
        gboolean deleting = response == GTK_RESPONSE_REJECT;
        char *clean = g_strdup(gtk_entry_get_text(GTK_ENTRY(name))); g_strstrip(clean);
        GString *layers = g_string_new("");
        gboolean ordered = gtk_combo_box_get_active(GTK_COMBO_BOX(order.kind)) == 1;
        if (ordered) { for (guint i = 0; i < order.values->len; i++) { if (i) g_string_append_c(layers, ','); g_string_append(layers, g_ptr_array_index(order.values, i)); } }
        for (guint i = 0; !ordered && i < checks->len; i++) if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(g_ptr_array_index(checks, i)))) {
            if (layers->len) g_string_append_c(layers, ',');
            g_string_append(layers, g_object_get_data(G_OBJECT(g_ptr_array_index(checks, i)), "custom-layer-v18"));
        }
        gboolean valid = deleting ? editing != NULL : layers->len != 0;
        GError *error = NULL;
        gboolean saved = valid && linux_custom_publish_kind_v18(editing, clean, layers->str, ordered, deleting ? LINUX_CUSTOM_DELETE : LINUX_CUSTOM_SAVE, &error);
        if (!saved) {
            const char *message = error ? error->message : "Use a safe 1–64 character name and at least one exact layer.";
            gtk_label_set_text(GTK_LABEL(note), message); append_diag(state->app, message);
        } else {
            append_diag(state->app, deleting ? "CUSTOM preset deleted." : "CUSTOM preset saved; choices only, never private node credentials.");
            if (response == GTK_RESPONSE_APPLY) { connect_layers = g_strdup(layers->str); connect_ordered = ordered; }
        }
        g_clear_error(&error); g_free(clean); g_string_free(layers, TRUE);
        if (saved) break;
    }
    gtk_widget_destroy(dialog); g_ptr_array_unref(order.values); g_ptr_array_unref(checks); g_hash_table_unref(old); g_free(editing); g_free(old_layers);
    LinuxAsyncActionsV16 *owner = linux_async_state_v16(state->app);
    if (owner != NULL && !owner->closed) {
        linux_unified_refresh_mode_combo_v8(state);
        if (connect_layers != NULL) (void)linux_custom_connect_v18(state, connect_layers, connect_ordered, opened_id);
    }
    g_free(connect_layers);
    g_object_unref(dialog); g_object_unref(state->app->window);
}
