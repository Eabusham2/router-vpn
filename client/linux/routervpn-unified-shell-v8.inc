#include <sys/stat.h>
#include "routervpn-tor-bridge-v13.inc"
#include "routervpn-external-node-wire-v14.inc"

typedef struct {
    App *app;
    GtkWidget *stack;
    GtkWidget *legacy_notebook;
    GtkWidget *connect;
    GtkWidget *kill_switch;
    GtkWidget *multihop;
    GtkWidget *mode;
    GtkWidget *dns;
    GtkWidget *node;
    GtkWidget *status;
    GtkWidget *settings_summary;
    gboolean syncing;
    LinuxShellReadings readings;
} LinuxUnifiedV8; static gboolean linux_protection_mutation_busy_v26(App *app, gboolean enabled);

// Forward declaration: callbacks above the refresh implementation may request an
// immediate UI refresh. Keep this explicit so -Werror never relies on an implicit
// function declaration on either amd64 or arm64 GTK builds.
static gboolean linux_unified_refresh_v8(gpointer data);

static char *linux_protection_payload_v21(JsonObject *captured, const char *displayed, gboolean enabled) {
    const char *id = obj_string(captured, "profile_id"), *token = obj_string(captured, "profile_token");
    if (displayed == NULL || displayed[0] == '\0' || strcmp(id, displayed) != 0 || token[0] == '\0') return NULL;
    JsonBuilder *builder = json_builder_new(); json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "profile_id"); json_builder_add_string_value(builder, displayed);
    json_builder_set_member_name(builder, "profile_token"); json_builder_add_string_value(builder, token);
    json_builder_set_member_name(builder, "kill_switch_policy"); json_builder_add_string_value(builder, enabled ? "on-connect" : "off");
    json_builder_end_object(builder);
    JsonNode *root = json_builder_get_root(builder); JsonGenerator *generator = json_generator_new();
    json_generator_set_root(generator, root); char *body = json_generator_to_data(generator, NULL);
    json_node_free(root); g_object_unref(generator); g_object_unref(builder); return body;
}

static gboolean linux_protection_readings_busy_v1(App *, gboolean, const LinuxShellReadings *);

static void linux_unified_refresh_protection_v21(LinuxUnifiedV8 *state, const LinuxShellReadings *round) {
    Buffer out = {0}; char *err = NULL; gboolean valid = FALSE, enabled = FALSE;
    if (linux_shell_read_v1(round, "/api/profile/protection", "GET", NULL, 3500, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        if (root != NULL && JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *captured = json_node_get_object(root);
            const char *displayed = gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node));
            const char *policy = obj_string(captured, "kill_switch_policy");
            char *validation = linux_protection_payload_v21(captured, displayed, FALSE);
            valid = validation != NULL && (strcmp(policy,"off") == 0 || strcmp(policy,"on-connect") == 0 || strcmp(policy,"always") == 0);
            enabled = strcmp(policy,"off") != 0; g_free(validation);
        }
        if (root != NULL) json_node_free(root);
    }
    g_free(err); free(out.data);
    gtk_toggle_button_set_inconsistent(GTK_TOGGLE_BUTTON(state->kill_switch), !valid);
    gtk_widget_set_sensitive(state->kill_switch, valid && !linux_protection_readings_busy_v1(state->app, !enabled, round));
    if (valid) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(state->kill_switch), enabled);
}


static char *linux_quick_dns_payload_v22(JsonObject *captured, const char *displayed, const char *mode) {
    if (mode == NULL || (strcmp(mode,"home") != 0 && strcmp(mode,"rescue") != 0)) return NULL;
    gboolean retained = strcmp(mode,"home") == 0 && strcmp(obj_string(captured,"mode"),"home") == 0;
    char *port = retained && json_object_has_member(captured,"port") ? g_strdup_printf("%" G_GINT64_FORMAT,json_object_get_int_member(captured,"port")) : g_strdup("0");
    char *body = dns_policy_payload_v5(captured,displayed,mode,
        retained ? obj_string(captured,"protocol") : "", retained ? obj_string(captured,"host") : "", port,
        retained ? obj_string(captured,"server_name") : "", retained ? obj_string(captured,"path") : "");
    g_free(port); return body;
}

static const char *const linux_unified_mode_ids_v8[] = {
    "smart-auto","auto","base-raw","base-pq","awg-strong","shadowsocks","reality-vision","hysteria2",
    "reality-pq-vision","ss-v2ray","naive-h2","naive-h3","split","reality-xhttp","max","max-quic","max-tls","all",NULL
};
static const char *const linux_unified_mode_names_v8[] = {
    "SMART AUTO — recommended","AUTO — first proven path","Raw tunnel","Base tunnel + Rosenpass PQ","AmneziaWG Strong","Shadowsocks 2022","VLESS + REALITY + Vision","Hysteria2 + QUIC + Salamander",
    "PQ VLESS + REALITY + Vision","Shadowsocks + V2Ray TLS","Naive HTTPS HTTP/2","Naive HTTPS HTTP/3 + QUIC","Dual Transport","PQ REALITY + XHTTP + FinalMask","PQ Dual Transport","MAX QUIC","MAX TLS","ALL",NULL
};
static const char *const linux_custom_layers_v8[] = {
    "wireguard","amneziawg2","rosenpass-pq","light-obfuscation","strong-obfuscation","shadowsocks2022","vless","vless-pq","reality","xtls-vision","utls-chrome","hysteria2","quic","salamander","v2ray-plugin","websocket","tls","https","http2","http3","naive","xhttp","finalmask","protocol-split",NULL
};

static const char *const linux_custom_transports_v18[] = {
    "wg","awg2-fast","awg2-strong","wg-pq","awg2-pq","shadowsocks","hysteria2","reality-vision","reality-pq-vision","reality-xhttp","naive-h2","naive-h3","ss-v2ray","split","max","max-quic-wg","max-quic-awg","max-tls-wg","max-tls-awg",NULL
};
static gboolean linux_custom_transports_valid_v18(const char *raw) {
    if (!raw || !*raw) return FALSE;
    g_auto(GStrv) parts = g_strsplit(raw, ",", -1);
    guint count = g_strv_length(parts);
    if (!count || count > 8) return FALSE;
    for (guint i = 0; i < count; i++) {
        gboolean known = FALSE;
        for (guint j = 0; linux_custom_transports_v18[j]; j++) if (!strcmp(parts[i], linux_custom_transports_v18[j])) { known = TRUE; break; }
        if (!known) return FALSE;
    }
    return TRUE;
}

static char *linux_unified_preset_path_v8(void) {
    char *dir = g_build_filename(g_get_user_config_dir(), "router-vpn", NULL);
    g_mkdir_with_parents(dir, 0700);
    char *path = g_build_filename(dir, "linux-custom-presets-v1.ini", NULL);
    g_free(dir);
    return path;
}
static GKeyFile *linux_unified_load_keyfile_v8(void) {
    GKeyFile *key = g_key_file_new();
    char *path = linux_unified_preset_path_v8();
    GError *error = NULL;
    if (!g_key_file_load_from_file(key, path, G_KEY_FILE_KEEP_COMMENTS, &error) && error != NULL) g_error_free(error);
    g_free(path);
    return key;
}
#include "routervpn-profile-load-store-v1.inc"
static void linux_unified_save_keyfile_v8(GKeyFile *key) {
    g_autoptr(GError) error = NULL;
    if (!linux_load_save_ordinary(key, &error)) g_warning("AI-Board-VPN settings: %s", error->message);
}
static char *linux_unified_selected_mode_v8(void) {
    GKeyFile *key = linux_unified_load_keyfile_v8();
    char *value = g_key_file_get_string(key, "state", "selected_mode", NULL);
    g_key_file_unref(key);
    if (value == NULL || value[0] == '\0') { g_free(value); return g_strdup("smart-auto"); }
    return value;
}
static void linux_unified_store_mode_v8(const char *mode) {
    GKeyFile *key = linux_unified_load_keyfile_v8();
    g_key_file_set_string(key, "state", "selected_mode", mode != NULL && mode[0] ? mode : "smart-auto");
    linux_unified_save_keyfile_v8(key); g_key_file_unref(key);
}

static void linux_unified_show_detail_v8(LinuxUnifiedV8 *state, int page) {
    if (state == NULL) return;
    gtk_notebook_set_current_page(GTK_NOTEBOOK(state->legacy_notebook), page);
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "details");
}
static void linux_unified_back_v8(GtkButton *button, gpointer data) {
    (void)button; LinuxUnifiedV8 *state = data;
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "map");
}
static void linux_unified_nodes_v8(GtkButton *button, gpointer data) { (void)button; linux_unified_show_detail_v8(data, 1); }
static void linux_unified_tor_v13(GtkButton *button, gpointer data) { LinuxUnifiedV8 *state = data; if (state != NULL) on_linux_tor_bridge_v13(button, state->app); }
static void linux_unified_modes_v8(GtkButton *button, gpointer data) { (void)button; linux_unified_show_detail_v8(data, 2); }
static void linux_unified_dns_detail_v8(GtkButton *button, gpointer data) { (void)button; linux_unified_show_detail_v8(data, 3); }
static void linux_unified_settings_v8(GtkButton *button, gpointer data) { on_profile_settings_v7(button, ((LinuxUnifiedV8 *)data)->app); }
static void linux_unified_auto_requirements_v8(GtkButton *button, gpointer data) { LinuxUnifiedV8 *state=data; if(state!=NULL)on_linux_auto_requirements_v11(button,state->app); }
static void linux_unified_multihop_v8(GtkButton *button, gpointer data) { on_linux_multihop_v7(button, ((LinuxUnifiedV8 *)data)->app); }
static void linux_unified_external_path_v8(GtkButton *button, gpointer data) { (void)button;linux_external_path_dialog_v4(((LinuxUnifiedV8 *)data)->app,FALSE); }
static void linux_unified_mtu_v8(GtkButton *button, gpointer data) { (void)button; linux_mtu_dialog_v20(((LinuxUnifiedV8 *)data)->app); }

static char *linux_unified_custom_values_v18(const char *mode, gboolean *ordered) {
    if (ordered) *ordered = FALSE;
    if (!mode || !g_str_has_prefix(mode, "custom:")) return NULL;
    g_autoptr(GKeyFile) key = linux_unified_load_keyfile_v8();
    g_autofree char *group = g_strconcat("preset:", mode + 7, NULL);
    g_autofree char *layers = g_key_file_get_string(key, group, "layers", NULL);
    g_autofree char *transports = g_key_file_get_string(key, group, "transports", NULL);
    gboolean has_layers = layers && *layers, has_transports = transports && *transports;
    if (has_layers == has_transports || (has_transports && !linux_custom_transports_valid_v18(transports))) return NULL;
    if (ordered) *ordered = has_transports;
    return g_strdup(has_transports ? transports : layers);
}
static void linux_unified_refresh_mode_combo_v8(LinuxUnifiedV8 *state) {
    if (state == NULL) return;
    char *wanted = linux_unified_selected_mode_v8();
    state->syncing = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(state->mode));
    Buffer out = {0}; char *err = NULL; JsonNode *root = NULL;
    if (api_request("/api/logical-modes", "GET", NULL, 8000, &out, &err)) root = parse_json(out.data);
    for (int i = 0; linux_unified_mode_ids_v8[i] != NULL; i++) {
        const char *id = linux_unified_mode_ids_v8[i]; const char *name = linux_unified_mode_names_v8[i];
        gboolean available = TRUE; const char *reason = "";
        if (strcmp(id, "smart-auto") != 0 && strcmp(id, "auto") != 0 && root != NULL && JSON_NODE_HOLDS_ARRAY(root)) {
            JsonArray *array = json_node_get_array(root); gboolean found = FALSE;
            for (guint j = 0; j < json_array_get_length(array); j++) {
                JsonObject *item = json_array_get_object_element(array, j); if (item == NULL || g_strcmp0(obj_string(item, "id"), id) != 0) continue;
                found = TRUE; available = !json_object_has_member(item, "available") || json_object_get_boolean_member(item, "available"); reason = obj_string(item, "reason"); break;
            }
            if (!found) available = FALSE;
        }
        char *label = available ? g_strdup(name) : g_strdup_printf("%s — unavailable%s%s", name, reason[0] ? ": " : "", reason);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->mode), id, label); g_free(label);
    }
    GKeyFile *key = linux_unified_load_keyfile_v8(); gsize groups_len = 0; char **groups = g_key_file_get_groups(key, &groups_len);
    for (gsize i = 0; groups != NULL && i < groups_len; i++) if (g_str_has_prefix(groups[i], "preset:")) {
        const char *name = groups[i] + strlen("preset:"); char *id = g_strdup_printf("custom:%s", name); char *label = g_strdup_printf("CUSTOM • %s", name);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->mode), id, label); g_free(id); g_free(label);
    }
    g_strfreev(groups); g_key_file_unref(key);
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->mode), "action:create-custom", "New CUSTOM preset…");
    if (!gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->mode), wanted)) {
        if (g_str_has_prefix(wanted, "custom:")) {
            g_autofree char *label = g_strdup_printf("CUSTOM • %s (missing preset)", wanted + strlen("custom:"));
            gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->mode), wanted, label);
            gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->mode), wanted);
        } else gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->mode), "smart-auto");
    }
    state->syncing = FALSE;
    if (root != NULL) {
        json_node_free(root);
    }
    g_free(err);
    free(out.data);
    g_free(wanted);
}

#include "routervpn-custom-builder-v18.inc"

static void linux_unified_custom_builder_v8(LinuxUnifiedV8 *state) {
    if (state == NULL) return;
    if (!routervpn_require_mutation_idle(state->app, "editing CUSTOM presets")) {
        linux_unified_refresh_mode_combo_v8(state); return;
    }
    linux_custom_builder_v18(state);
}
static void linux_unified_mode_changed_v8(GtkComboBox *combo, gpointer data) {
    LinuxUnifiedV8 *state = data; if (state == NULL || state->syncing) return; const char *id = gtk_combo_box_get_active_id(combo); if (id == NULL) return;
    if (!routervpn_require_mutation_idle(state->app, "changing the selected mode")) { linux_unified_refresh_mode_combo_v8(state); return; }
    if (strcmp(id, "action:create-custom") == 0) { linux_unified_custom_builder_v8(state); return; }
    linux_unified_store_mode_v8(id);
}
static void linux_unified_custom_button_v8(GtkButton *button, gpointer data) { (void)button; linux_unified_custom_builder_v8(data); }

static int linux_unified_selected_external_v8(App *app,const char *displayed_id,char **body) {
    *body=NULL;
    JsonNode *displayed=app!=NULL&&app->window!=NULL?g_object_get_data(G_OBJECT(app->window),"router-vpn-source-catalog-v24"):NULL;
    g_autoptr(JsonNode) root=displayed!=NULL?copy_public_source_value_v24(displayed):NULL;
    JsonObject *store=root!=NULL&&JSON_NODE_HOLDS_OBJECT(root)?json_node_get_object(root):NULL;
    const char *selected=external_source_selection_v24(store);
    if(selected==NULL||!selected[0]||g_strcmp0(selected,displayed_id)!=0)return -1;
    JsonObject *profile=external_source_profile_v24(store,selected);
    if(profile==NULL)return -1;
    JsonNode *kind=json_object_has_member(profile,"node_kind")?json_object_get_member(profile,"node_kind"):NULL;
    const char *value=kind==NULL?"router-vpn":JSON_NODE_HOLDS_VALUE(kind)&&json_node_get_value_type(kind)==G_TYPE_STRING?json_node_get_string(kind):NULL;
    if(value!=NULL&&(!value[0]||g_ascii_strcasecmp(value,"router-vpn")==0))return 0;
    if(value==NULL||g_ascii_strcasecmp(value,"external")!=0)return -1;
    *body=external_primary_captured_body_v24(root,selected,FALSE,NULL);
    return *body!=NULL?1:-1;
}
/* The token is an opaque receipt, never inferred from a phase or error text. */
static const char *linux_stop_retry_token_v26(JsonObject *status, gboolean *valid) {
    *valid=FALSE;if(status==NULL)return NULL;
    if(!json_object_has_member(status,"stop_pending")){*valid=TRUE;return NULL;}
    JsonNode *pending=json_object_get_member(status,"stop_pending");
    if(!JSON_NODE_HOLDS_VALUE(pending)||json_node_get_value_type(pending)!=G_TYPE_BOOLEAN)return NULL;
    if(!json_node_get_boolean(pending)){*valid=TRUE;return NULL;}
    JsonNode *value=json_object_has_member(status,"stop_token")?json_object_get_member(status,"stop_token"):NULL;
    if(value==NULL||!JSON_NODE_HOLDS_VALUE(value)||json_node_get_value_type(value)!=G_TYPE_STRING)return NULL;
    const char *token=json_node_get_string(value);if(token==NULL||strlen(token)!=32)return NULL;
    for(size_t i=0;i<32;i++)if(!((token[i]>='0'&&token[i]<='9')||(token[i]>='a'&&token[i]<='f')))return NULL;
    *valid=TRUE;return token;
}
static gboolean linux_protection_readings_busy_v1(App *app, gboolean enabled, const LinuxShellReadings *round) {
    if(enabled && round==NULL)return routervpn_mutation_busy(app);
    if(linux_async_busy_v16(app))return TRUE;
    Buffer out={0};char *err=NULL;gboolean busy=TRUE;
    if(linux_shell_read_v1(round, "/api/status","GET",NULL,3500,&out,&err)){
        JsonNode *root=parse_json(out.data);
        if(root!=NULL&&JSON_NODE_HOLDS_OBJECT(root)){
            JsonObject *obj=json_node_get_object(root);gboolean valid=FALSE;
            (void)linux_stop_retry_token_v26(obj,&valid);
            if(enabled){gboolean blocked=!valid || routervpn_mutation_busy_from_status(obj) || g_object_get_data(G_OBJECT(app->window),"linux-ordered-candidates-pending")!=NULL;json_node_free(root);g_free(err);free(out.data);return blocked;}
            busy=!valid || (json_object_has_member(obj,"connected")&&json_object_get_boolean_member(obj,"connected")) || routervpn_phase_busy(obj_string(obj,"phase"));
        }
        if(root!=NULL)json_node_free(root);
    }
    g_free(err);free(out.data);return busy;
}

static gboolean linux_protection_mutation_busy_v26(App *app, gboolean enabled) {
    return linux_protection_readings_busy_v1(app, enabled, NULL);
}
static void linux_unified_retry_stop_v26(LinuxUnifiedV8 *state, const char *token) {
    /* This request deliberately uses the non-preempting async lane. A stale
     * Retry must never cancel a replacement before server owner validation. */
    if(linux_async_busy_v16(state->app)){append_diag(state->app,"Another owned action is pending; refresh before retrying Disconnect.");return;}
    char *body=json_string_body("stop_token",token);
    post_and_log(state->app,"/api/disconnect/retry",body,30000,"Retry Disconnect");
    g_free(body);
}
static void linux_unified_swipe_options(GtkGestureSwipe *gesture, double vx, double vy, gpointer data) {
    (void)gesture;
    if (fabs(vy) > fabs(vx) && fabs(vy) > 80)
        gtk_expander_set_expanded(GTK_EXPANDER(data), vy < 0);
}

static void linux_unified_connect_v8(GtkButton *button, gpointer data) {
    (void)button; LinuxUnifiedV8 *state=data; Buffer out={0}; char *err=NULL; gboolean status_ok=FALSE, active=FALSE, disconnecting=FALSE; g_autofree char *retry_token=NULL;
    const char *captured_retry=g_object_get_data(G_OBJECT(state->connect),"routervpn-stop-retry-token");
    if(captured_retry!=NULL){g_autofree char *token=g_strdup(captured_retry);linux_unified_retry_stop_v26(state,token);return;}
    if (linux_async_stopping_v16(state->app)) return;
    if (linux_async_connecting_v16(state->app)) {
        post_and_log(state->app, "/api/disconnect", "{}", 30000, "Disconnect");
        return;
    }
    if(api_request("/api/status","GET",NULL,4000,&out,&err)){JsonNode *root=parse_json(out.data);if(root!=NULL&&JSON_NODE_HOLDS_OBJECT(root)){JsonObject *obj=json_node_get_object(root);const char *phase=obj_string(obj,"phase");const char *retry=linux_stop_retry_token_v26(obj,&status_ok);retry_token=g_strdup(retry);active=routervpn_mutation_busy_from_status(obj)||g_object_get_data(G_OBJECT(state->app->window),"linux-ordered-candidates-pending")!=NULL;disconnecting=routervpn_phase_disconnecting(phase);json_node_free(root);}}g_free(err);free(out.data);
    if(!status_ok){append_diag(state->app,"Status unavailable; refusing to change the live session.");return;}
    if(disconnecting){append_diag(state->app,"Disconnect already in progress.");return;}
    if(retry_token!=NULL){linux_unified_retry_stop_v26(state,retry_token);return;}
    if(active){post_and_log(state->app,"/api/disconnect","{}",30000,"Disconnect");return;}
    if(!routervpn_require_mutation_idle(state->app,"starting a new connection"))return;
    char *external_body=NULL;int selected_kind=linux_unified_selected_external_v8(state->app,gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node)),&external_body);if(selected_kind<0){append_diag(state->app,"The selected node or captured revision is unavailable. Refresh the node list and local controller.");return;}if(selected_kind==1){if(!routervpn_require_mutation_idle(state->app,"starting a Custom/external exit")){g_free(external_body);return;}post_and_log(state->app,"/api/external-profile/connect",external_body,180000,"Custom/external exit");g_free(external_body);return;}g_free(external_body);
    if(gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(state->multihop))){on_linux_multihop_v7(NULL,state->app);return;}
    const char *mode=gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->mode));if(mode==NULL||mode[0]=='\0')mode="smart-auto";
    if(!routervpn_require_mutation_idle(state->app,"starting the selected mode"))return;
    if(strcmp(mode,"smart-auto")==0)post_and_log(state->app,"/api/strategy/smart-auto","{}",240000,"SMART AUTO");
    else if(strcmp(mode,"auto")==0)post_and_log(state->app,"/api/strategy/auto","{}",200000,"AUTO");
    else if(g_str_has_prefix(mode,"custom:")){gboolean ordered=FALSE;char *values=linux_unified_custom_values_v18(mode,&ordered);char *body=strategy_custom_body_kind_v18(values,gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node)),ordered);if(body==NULL)append_diag(state->app,"Restore the original CUSTOM preset with required layers or 1–8 complete transports.");else{post_and_log(state->app,"/api/strategy/custom",body,240000,"CUSTOM preset");g_free(body);}g_free(values);}
    else{JsonBuilder *builder=json_builder_new();json_builder_begin_object(builder);json_builder_set_member_name(builder,"mode");json_builder_add_string_value(builder,mode);json_builder_set_member_name(builder,"base");json_builder_add_string_value(builder,"auto");json_builder_end_object(builder);JsonNode *payload=json_builder_get_root(builder);JsonGenerator *gen=json_generator_new();json_generator_set_root(gen,payload);char *body=json_generator_to_data(gen,NULL);post_and_log(state->app,"/api/connect-logical",body,180000,"Logical mode");g_free(body);json_node_free(payload);g_object_unref(gen);g_object_unref(builder);}
}
static void linux_unified_kill_changed_v8(GtkToggleButton *toggle, gpointer data) {
    LinuxUnifiedV8 *state = data;
    if (state == NULL || state->syncing) return;
    gboolean enabled = gtk_toggle_button_get_active(toggle); if (linux_protection_mutation_busy_v26(state->app,enabled)) { append_diag(state->app,"Wait for the active connection or owned Stop cleanup before changing protection."); linux_unified_refresh_v8(state); return; }
    char *displayed = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node)));
    /* Preserve the captured toggle through its exact protection request. */
    Buffer out = {0}; char *err = NULL;
    if (displayed != NULL && api_request("/api/profile/protection", "GET", NULL, 5000, &out, &err)) {
        JsonNode *root = parse_json(out.data);
        char *body = root != NULL && JSON_NODE_HOLDS_OBJECT(root) ? linux_protection_payload_v21(json_node_get_object(root), displayed, enabled) : NULL;
        if (body != NULL) post_and_log(state->app,"/api/profile/protection",body,8000,"Kill switch");
        else append_diag(state->app,"The selected node changed. Refresh before changing protection.");
        g_free(body); if (root != NULL) json_node_free(root);
    } else append_diag(state->app,err != NULL ? err : "Select a node before changing protection.");
    g_free(displayed); g_free(err); free(out.data); linux_unified_refresh_v8(state);
}
static void linux_unified_dns_changed_v8(GtkComboBox *combo, gpointer data) {
    LinuxUnifiedV8 *state=data;
    if(state==NULL||state->syncing)return;
    const char *selected=gtk_combo_box_get_active_id(combo);
    if(selected==NULL)return;
    if(strcmp(selected,"fastest")==0||strcmp(selected,"custom")==0||strcmp(selected,"dot")==0||strcmp(selected,"doh")==0||strcmp(selected,"doh3")==0){linux_unified_show_detail_v8(state,3);refresh_dns_page_v5(state->app);return;}
    if(!routervpn_require_mutation_idle(state->app,"changing DNS policy")){linux_unified_refresh_v8(state);return;}
    char *mode=g_strdup(selected), *displayed=g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(state->node)));
    Buffer out={0}; char *err=NULL;
    if(displayed!=NULL && api_request("/api/dns/policy","GET",NULL,5000,&out,&err)){
        JsonNode *root=parse_json(out.data);
        char *body=root!=NULL && JSON_NODE_HOLDS_OBJECT(root) ? linux_quick_dns_payload_v22(json_node_get_object(root),displayed,mode) : NULL;
        if(body!=NULL)post_and_log(state->app,"/api/dns/policy",body,10000,"DNS policy");
        else append_diag(state->app,"The selected node changed. Refresh DNS before saving.");
        g_free(body);if(root!=NULL)json_node_free(root);
    }else append_diag(state->app,err!=NULL?err:"Select a node before changing DNS.");
    g_free(mode);g_free(displayed);g_free(err);free(out.data);refresh_dns_page_v5(state->app);linux_unified_refresh_v8(state);
}
static void linux_unified_node_changed_v8(GtkComboBox *combo, gpointer data) {
    LinuxUnifiedV8 *state=data;if(state==NULL||state->syncing)return;if(!routervpn_require_mutation_idle(state->app,"selecting another AI-Board-VPN node")){linux_unified_refresh_v8(state);return;}const char *id=gtk_combo_box_get_active_id(combo);if(id==NULL||id[0]=='\0')return;char *body=json_string_body("id",id);post_and_log(state->app,"/api/profile/select",body,12000,"Node selection");g_free(body);refresh_all(state->app);
}
static gboolean linux_unified_render_v1(gpointer data, const LinuxShellReadings *round) {
    LinuxUnifiedV8 *state=data;if(state==NULL)return G_SOURCE_REMOVE;if(linux_async_busy_v16(state->app))return G_SOURCE_CONTINUE;state->syncing=TRUE;
    gboolean status_ok=FALSE,busy=TRUE,disconnecting=FALSE;Buffer out={0};char *err=NULL;if(linux_shell_read_v1(round, "/api/status","GET",NULL,3500,&out,&err)){JsonNode *root=parse_json(out.data);if(root!=NULL&&JSON_NODE_HOLDS_OBJECT(root)){JsonObject *obj=json_node_get_object(root);const char *phase=obj_string(obj,"phase");const char *retry=linux_stop_retry_token_v26(obj,&status_ok);g_object_set_data_full(G_OBJECT(state->connect),"routervpn-stop-retry-token",g_strdup(retry),g_free);busy=routervpn_mutation_busy_from_status(obj)||retry!=NULL||!status_ok||g_object_get_data(G_OBJECT(state->app->window),"linux-ordered-candidates-pending")!=NULL;disconnecting=routervpn_phase_disconnecting(phase);gtk_button_set_label(GTK_BUTTON(state->connect),disconnecting?"Disconnecting…":retry!=NULL?"Retry Disconnect":busy?"Disconnect":"Connect");char *text=g_strdup_printf("%s • logical %s • runtime %s • base %s",g_str_has_prefix(phase,"candidate:")?"Testing saved path":phase[0]?phase:"disconnected",obj_string(obj,"logical_mode"),obj_string(obj,"runtime_mode"),obj_string(obj,"base"));gtk_label_set_text(GTK_LABEL(state->status),text);g_free(text);json_node_free(root);}}g_free(err);free(out.data);if(!status_ok){g_object_set_data(G_OBJECT(state->connect),"routervpn-stop-retry-token",NULL);gtk_button_set_label(GTK_BUTTON(state->connect),"Checking…");gtk_label_set_text(GTK_LABEL(state->status),"Controller/status unavailable • session mutation locked");busy=TRUE;}gboolean pending=linux_async_busy_v16(state->app), local_connect=linux_async_connecting_v16(state->app), local_stop=linux_async_stopping_v16(state->app);
    if(local_stop)gtk_button_set_label(GTK_BUTTON(state->connect),"Disconnecting…");
    else if(local_connect)gtk_button_set_label(GTK_BUTTON(state->connect),"Disconnect");
    gtk_widget_set_sensitive(state->connect,!local_stop&&!disconnecting&&(local_connect||(status_ok&&(!pending||busy))));
    busy=busy||pending;gtk_widget_set_sensitive(state->node,!busy);gtk_widget_set_sensitive(state->kill_switch,!busy);gtk_widget_set_sensitive(state->multihop,!busy);gtk_widget_set_sensitive(state->mode,!busy);gtk_widget_set_sensitive(state->dns,!busy);
    out=(Buffer){0};err=NULL;if(linux_shell_read_v1(round, "/api/profile/settings","GET",NULL,3500,&out,&err)){JsonNode *root=parse_json(out.data);if(root!=NULL&&JSON_NODE_HOLDS_OBJECT(root)){JsonObject *obj=json_node_get_object(root);gchar *requirements[4] = {NULL};
        guint count = 0;
        if (json_object_get_boolean_member_with_default(obj, "auto_require_encrypted", FALSE)) requirements[count++] = "Encrypted";
        if (json_object_get_boolean_member_with_default(obj, "auto_require_obfuscation", FALSE)) requirements[count++] = "Obfuscation";
        if (json_object_get_boolean_member_with_default(obj, "auto_require_pq", FALSE)) requirements[count++] = "Post-quantum";
        g_autofree char *enabled = g_strjoinv(" + ", requirements);
        g_autofree char *summary = g_strdup_printf("AUTO requirements: %s", count ? enabled : "Off");
        if (state->settings_summary) gtk_label_set_text(GTK_LABEL(state->settings_summary), summary);
        json_node_free(root);}}g_free(err);free(out.data);
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(state->node));for(guint i=0;i<state->app->router_ids->len;i++){const char *id=g_ptr_array_index(state->app->router_ids,i);gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->node),id,id);}const char *active=active_router_id(state->app);if(active!=NULL)gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->node),active);
    linux_unified_refresh_protection_v21(state,round);
    state->syncing=FALSE;refresh_home_summary_readings_v1(state->app,round);if(state->app->map!=NULL)gtk_widget_queue_draw(state->app->map);return G_SOURCE_CONTINUE;
}

#include "routervpn-shell-poll-v1.inc"

static GtkWidget *linux_unified_row_v8(const char *label, GtkWidget *control) {
    GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);GtkWidget *title=gtk_label_new(label);gtk_widget_set_size_request(title,72,-1);gtk_label_set_xalign(GTK_LABEL(title),1.0f);gtk_box_pack_start(GTK_BOX(row),title,FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(row),control,TRUE,TRUE,0);return row;
}
static void linux_async_controls_v16(App *app) {
    LinuxUnifiedV8 *state=g_object_get_data(G_OBJECT(app->window),"linux-unified-v8");
    if(state==NULL)return;
    if(linux_async_busy_v16(app)) {
        GtkWidget *controls[]={state->node,state->mode,state->dns,state->kill_switch,state->multihop};
        for(guint i=0;i<G_N_ELEMENTS(controls);i++)gtk_widget_set_sensitive(controls[i],FALSE);
        if(linux_async_stopping_v16(app)) {gtk_button_set_label(GTK_BUTTON(state->connect),"Disconnecting…");gtk_widget_set_sensitive(state->connect,FALSE);}
        else if(linux_async_connecting_v16(app)) {gtk_button_set_label(GTK_BUTTON(state->connect),"Disconnect");gtk_widget_set_sensitive(state->connect,TRUE);}
        else gtk_widget_set_sensitive(state->connect, g_strcmp0(gtk_button_get_label(GTK_BUTTON(state->connect)), "Disconnect") == 0);
        const char *comparison = g_object_get_data(G_OBJECT(app->window), "linux-multihop-progress");
        gtk_label_set_text(GTK_LABEL(state->status), comparison != NULL ? comparison : "Operation pending • configuration locked • live status refresh paused");
    } else linux_unified_refresh_v8(state);
}

static void build_ui_v5(App *app) {
    build_ui_legacy_v5(app);
    GList *children=gtk_container_get_children(GTK_CONTAINER(app->window));if(children==NULL)return;GtkWidget *notebook=GTK_WIDGET(children->data);g_object_ref(notebook);g_list_free(children);gtk_container_remove(GTK_CONTAINER(app->window),notebook);
    if(app->map!=NULL&&gtk_widget_get_parent(app->map)!=NULL){g_object_ref(app->map);GtkWidget *parent=gtk_widget_get_parent(app->map);gtk_container_remove(GTK_CONTAINER(parent),app->map);}
    LinuxUnifiedV8 *state=g_new0(LinuxUnifiedV8,1);state->app=app;state->legacy_notebook=notebook;state->stack=gtk_stack_new();gtk_stack_set_transition_type(GTK_STACK(state->stack),GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    GtkWidget *main=gtk_box_new(GTK_ORIENTATION_VERTICAL,8);gtk_container_set_border_width(GTK_CONTAINER(main),10);
    GtkWidget *top=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);state->node=gtk_combo_box_text_new();gtk_widget_set_hexpand(state->node,TRUE);gtk_box_pack_start(GTK_BOX(top),state->node,TRUE,TRUE,0);gtk_box_pack_start(GTK_BOX(top),make_button("Add / manage nodes",G_CALLBACK(linux_unified_nodes_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(top),make_button("Tor bridges…",G_CALLBACK(linux_unified_tor_v13),state),FALSE,FALSE,0);state->status=gtk_label_new("Disconnected • selected-path proof pending");gtk_label_set_xalign(GTK_LABEL(state->status),1.0f);gtk_box_pack_end(GTK_BOX(top),state->status,FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(main),top,FALSE,FALSE,0);
    GtkWidget *map_frame=gtk_frame_new(NULL);if(app->map!=NULL){gtk_widget_set_size_request(app->map,-1,280);gtk_container_add(GTK_CONTAINER(map_frame),app->map);g_object_unref(app->map);}else gtk_container_add(GTK_CONTAINER(map_frame),gtk_label_new("No map widget available."));gtk_box_pack_start(GTK_BOX(main),map_frame,TRUE,TRUE,0);
    GtkWidget *dock=gtk_frame_new(NULL);GtkWidget *dock_box=gtk_box_new(GTK_ORIENTATION_VERTICAL,7);gtk_container_set_border_width(GTK_CONTAINER(dock_box),12);gtk_container_add(GTK_CONTAINER(dock),dock_box);
    GtkWidget *connect_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);state->connect=make_button("Connect",G_CALLBACK(linux_unified_connect_v8),state);gtk_widget_set_hexpand(state->connect,TRUE);gtk_box_pack_start(GTK_BOX(connect_row),state->connect,TRUE,TRUE,0);state->kill_switch=gtk_check_button_new_with_label("Kill switch");g_signal_connect(state->kill_switch,"toggled",G_CALLBACK(linux_unified_kill_changed_v8),state);gtk_box_pack_start(GTK_BOX(connect_row),state->kill_switch,FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(dock_box),connect_row,FALSE,FALSE,0);
    GtkWidget *options = gtk_expander_new("Connection options");
    gtk_box_pack_start(GTK_BOX(dock_box), options, FALSE, FALSE, 0);
    dock_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 7);
    gtk_container_add(GTK_CONTAINER(options), dock_box);
    GtkGesture *swipe = gtk_gesture_swipe_new(options);
    gtk_gesture_single_set_touch_only(GTK_GESTURE_SINGLE(swipe), TRUE);
    g_signal_connect(swipe, "swipe", G_CALLBACK(linux_unified_swipe_options), options);
    g_object_set_data_full(G_OBJECT(options), "options-swipe", swipe, g_object_unref);
    GtkWidget *multi_box=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);state->multihop=gtk_check_button_new_with_label("Multihop");gtk_box_pack_start(GTK_BOX(multi_box),state->multihop,FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(multi_box),gtk_label_new("Entry → Exit → Internet • color-coded real-coordinate map in hop editor"),TRUE,TRUE,0);gtk_box_pack_end(GTK_BOX(multi_box),make_button("Choose hops",G_CALLBACK(linux_unified_multihop_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(dock_box),multi_box,FALSE,FALSE,0);
    gtk_box_pack_start(GTK_BOX(dock_box),linux_unified_row_v8("External path",make_button("Direct / entry · Local / Server / Compare…",G_CALLBACK(linux_unified_external_path_v8),state)),FALSE,FALSE,0);
    GtkWidget *settings_buttons=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);gtk_box_pack_start(GTK_BOX(settings_buttons),make_button("Open settings",G_CALLBACK(linux_unified_settings_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(settings_buttons),make_button("AUTO requirements",G_CALLBACK(linux_unified_auto_requirements_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(settings_buttons),make_button("Retest MTU",G_CALLBACK(linux_unified_mtu_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(dock_box),linux_unified_row_v8("Settings",settings_buttons),FALSE,FALSE,0);state->settings_summary=gtk_label_new("AUTO requirements: Off • Off by default • SMART never simplifies below enabled requirements");gtk_label_set_xalign(GTK_LABEL(state->settings_summary),0.0f);gtk_label_set_ellipsize(GTK_LABEL(state->settings_summary),PANGO_ELLIPSIZE_END);gtk_widget_set_tooltip_text(state->settings_summary,"Enabled AUTO requirements filter candidates before attempts and bound SMART simplification.");gtk_box_pack_start(GTK_BOX(dock_box),state->settings_summary,FALSE,FALSE,0);
    GtkWidget *mode_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);state->mode=gtk_combo_box_text_new();gtk_widget_set_hexpand(state->mode,TRUE);gtk_box_pack_start(GTK_BOX(mode_row),state->mode,TRUE,TRUE,0);gtk_box_pack_start(GTK_BOX(mode_row),make_button("Presets / CUSTOM",G_CALLBACK(linux_unified_custom_button_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(mode_row),make_button("Details",G_CALLBACK(linux_unified_modes_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(dock_box),linux_unified_row_v8("Mode",mode_row),FALSE,FALSE,0);
    state->dns=gtk_combo_box_text_new();gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"home","Home AdGuard");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"fastest","Fastest measured");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"custom","Custom…");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"dot","DoT…");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"doh","DoH…");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"doh3","DoH3…");gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(state->dns),"rescue","Rescue");gtk_combo_box_set_active_id(GTK_COMBO_BOX(state->dns),"home");GtkWidget *dns_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);gtk_box_pack_start(GTK_BOX(dns_row),state->dns,TRUE,TRUE,0);gtk_box_pack_start(GTK_BOX(dns_row),make_button("DNS details",G_CALLBACK(linux_unified_dns_detail_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(dock_box),linux_unified_row_v8("DNS",dns_row),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(main),dock,FALSE,FALSE,0);
    GtkWidget *details=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);gtk_box_pack_start(GTK_BOX(details),make_button("← Back to map",G_CALLBACK(linux_unified_back_v8),state),FALSE,FALSE,0);gtk_box_pack_start(GTK_BOX(details),notebook,TRUE,TRUE,0);g_object_unref(notebook);
    gtk_stack_add_named(GTK_STACK(state->stack),main,"map");gtk_stack_add_named(GTK_STACK(state->stack),details,"details");gtk_stack_set_visible_child_name(GTK_STACK(state->stack),"map");gtk_container_add(GTK_CONTAINER(app->window),state->stack);
    linux_unified_refresh_mode_combo_v8(state);g_signal_connect(state->mode,"changed",G_CALLBACK(linux_unified_mode_changed_v8),state);g_signal_connect(state->dns,"changed",G_CALLBACK(linux_unified_dns_changed_v8),state);g_signal_connect(state->node,"changed",G_CALLBACK(linux_unified_node_changed_v8),state);g_object_set_data_full(G_OBJECT(app->window),"linux-unified-v8",state,g_free);linux_async_ensure_v16(app)->changed=linux_async_controls_v16;g_signal_connect(app->window,"destroy",G_CALLBACK(linux_shell_destroy_v1),state);state->readings.timer=g_timeout_add(100,linux_shell_tick_v1,state);linux_unified_refresh_v8(state);
}

/* Unified Linux shipping contract:
 * map-first actual GTK drawing area; real stored coordinates only; bottom control dock;
 * Connect/Disconnect + quick kill switch; real multihop editor/path proof; Settings -> Mode -> DNS;
 * SMART AUTO default; AUTO first-class; all logical presets stay discoverable with readiness text;
 * saved GUI CUSTOM presets with exact required layers and delete/edit-by-name behavior;
 * IPv6 On / Auto MTU / DAITA-like / Jumbo live in profile settings; AUTO requirements are directly reachable from the map-first Settings row;
 * hidden mature notebook remains drill-in detail only, never the daily top navigation.
 */
