#include "routervpn-private-capture-file-v1.h"

typedef struct {
    App *app;
    GtkWidget *window, *picker;
    LinuxAsyncActionsV16 *actions;
    RVHttpJobV16 *request;
    RVPrivateCaptureFile destination;
    guint poll;
    gulong closing;
    gboolean closed, in_picker;
} LinuxPrivateCapture;

static void linux_private_capture_finish(LinuxPrivateCapture *state, const char *message) {
    if (state->poll != 0) g_source_remove(state->poll);
    if (state->closing != 0) g_signal_handler_disconnect(state->window, state->closing);
    rv_http_cancel_v16(state->request);
    if (state->request != NULL) {
        /* Join before clearing its original response allocation. */
        (void)pthread_join(state->request->thread, NULL);
        if (state->request->response != NULL) {
            volatile unsigned char *bytes = (volatile unsigned char *)state->request->response;
            for (size_t i = 0; i < state->request->length; i++) bytes[i] = 0;
        }
        /* Already joined here; do not ask the general reporter/free path to
         * join twice or retain private response text as an action result. */
        free(state->request->url); free(state->request->body); free(state->request->label); free(state->request->response);
        memset(&state->request->authentication, 0, sizeof(state->request->authentication)); free(state->request);
    }
    int closed = rv_private_capture_release(&state->destination);
    if (state->actions->auxiliary_jobs != 0) state->actions->auxiliary_jobs--;
    if (!state->closed && message != NULL) append_diag(state->app, closed ? message : "Private export ended with an unconfirmed folder close.");
    g_object_unref(state->window); g_free(state);
}

static void linux_private_capture_closed(GtkWidget *widget, gpointer data) {
    (void)widget;
    LinuxPrivateCapture *state = data; state->closed = TRUE;
    if (state->in_picker) { if (state->picker != NULL) gtk_dialog_response(GTK_DIALOG(state->picker), GTK_RESPONSE_CANCEL); return; }
    linux_private_capture_finish(state, NULL);
}

static gboolean linux_private_capture_ready(gpointer data) {
    LinuxPrivateCapture *state = data;
    if (!rv_http_ready_v16(state->request)) return G_SOURCE_CONTINUE;
    state->poll = 0;
    RVHttpJobV16 *request = state->request;
    const char *message = "Private capture was not saved. Disconnect, finish pending operations and refresh the original node before reopening Save.";
    if (!state->closed && !atomic_load(&request->cancelled) && request->result == CURLE_OK && request->status == 200 &&
        request->response != NULL && request->length > 0 && request->length <= RV_HTTP_LIMIT_V16 && strlen(request->response) == request->length) {
        JsonNode *root = parse_json(request->response);
        JsonObject *object = root != NULL && JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
        if (object != NULL && json_object_get_size(object) == 2 && obj_string(object, "config")[0] && obj_string(object, "capture")[0]) {
            char *uuid = g_uuid_string_random(); char nonce[33] = {0}; guint position = 0;
            for (const char *p = uuid; *p; p++) if (*p != '-' && position < 32) nonce[position++] = *p;
            int result = rv_private_capture_save(&state->destination, request->response, request->length, nonce);
            g_free(uuid);
            if (result == 0) message = "Private capture saved. Keep it private; it contains the original node credentials.";
            else if (result == 2) message = "Export did not complete. An incomplete private temporary file may remain in the selected folder.";
            else if (result == 3) message = "The private capture was saved, but its folder durability or close could not be confirmed.";
            else message = "Private capture was not saved. Choose a new filename in a private local folder.";
        }
        if (root != NULL) json_node_free(root);
    }
    linux_private_capture_finish(state, message);
    return G_SOURCE_REMOVE;
}

static void on_export_private_capture(GtkButton *button, gpointer data) {
    (void)button; App *app = data;
    if (!routervpn_require_mutation_idle(app, "exporting a private capture")) return;
    LinuxAsyncActionsV16 *actions = linux_async_state_v16(app);
    if (actions == NULL || linux_async_busy_v16(app)) return;
    JsonNode *catalog = copy_public_source_value_v24(g_object_get_data(G_OBJECT(app->window), "router-vpn-source-catalog-v24"));
    JsonObject *store = catalog != NULL && JSON_NODE_HOLDS_OBJECT(catalog) ? json_node_get_object(catalog) : NULL;
    const char *id = active_router_id(app);
    JsonObject *profile = external_source_profile_v24(store, id);
    const char *token = obj_string(profile, "profile_token"), *revision = obj_string(store, "catalog_revision");
    JsonObject *external = external_path_object_v4(profile, "external");
    if (!external_source_id_v24(id) || !external_source_token_v24(token) || !revision[0] || strlen(revision) > 85 ||
        strcmp(obj_string(profile, "node_kind"), "external") || strcmp(obj_string(external, "protocol"), "shadowsocks") ||
        !external_path_flag_v4(external, "ordered_middle_supported") || !g_hostname_is_ip_address(obj_string(profile, "endpoint"))) {
        if (catalog != NULL) json_node_free(catalog);
        append_diag(app, "Select a saved literal, unlayered SS2022 node and refresh its catalog before exporting a private capture."); return;
    }
    JsonObject *payload = json_object_new(); json_object_set_string_member(payload, "profile_id", id);
    json_object_set_string_member(payload, "expected_profile_token", token); json_object_set_string_member(payload, "expected_catalog_revision", revision);
    JsonNode *request = json_node_new(JSON_NODE_OBJECT); json_node_take_object(request, payload);
    char *body = json_to_string(request, FALSE); json_node_free(request); json_node_free(catalog);
    LinuxPrivateCapture *state = g_new0(LinuxPrivateCapture, 1);
    state->app = app; state->actions = actions; state->window = g_object_ref(app->window); state->destination.directory = -1;
    state->closing = g_signal_connect(state->window, "destroy", G_CALLBACK(linux_private_capture_closed), state);
    actions->auxiliary_jobs++;
    state->picker = gtk_file_chooser_dialog_new("Export private capture — contains credentials", GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_SAVE, "_Cancel", GTK_RESPONSE_CANCEL, "_Save private capture", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(state->picker), "router-vpn-private-capture.json");
    gtk_file_chooser_set_local_only(GTK_FILE_CHOOSER(state->picker), TRUE);
    gtk_file_chooser_set_create_folders(GTK_FILE_CHOOSER(state->picker), FALSE);
    GtkWidget *note = gtk_label_new("Save a new private file for your own provisioning plan. Existing files are never replaced.");
    gtk_label_set_line_wrap(GTK_LABEL(note), TRUE); gtk_widget_show(note); gtk_file_chooser_set_extra_widget(GTK_FILE_CHOOSER(state->picker), note);
    state->in_picker = TRUE;
    gint choice = gtk_dialog_run(GTK_DIALOG(state->picker));
    char *filename = choice == GTK_RESPONSE_ACCEPT && !state->closed ? gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(state->picker)) : NULL;
    gtk_widget_destroy(state->picker); state->picker = NULL; state->in_picker = FALSE;
    if (filename == NULL || state->closed) { g_free(filename); g_free(body); linux_private_capture_finish(state, NULL); return; }
    int prepared = rv_private_capture_prepare(&state->destination, filename); g_free(filename);
    if (!prepared) { g_free(body); linux_private_capture_finish(state, "Private capture was not saved. Choose a new filename in a private local folder."); return; }
    state->request = rv_http_start_bounded_v25("/api/external-profile/export-private-capture", body, 15000, 15000, RV_HTTP_LIMIT_V16, "Private capture", 0);
    g_free(body);
    if (state->request == NULL) { linux_private_capture_finish(state, "The original private export could not start. No capture was saved."); return; }
    state->poll = g_timeout_add(50, linux_private_capture_ready, state);
}
