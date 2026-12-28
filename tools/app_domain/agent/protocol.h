/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Linux App-Domain Guest Agent (`rustic-app-agent`) Wire Protocol
 * (`APP-CTRL v1`) and Internal Subsystem APIs.
 *
 * Byte-for-byte compatible with `apps/driver-vm-srv/src/app_ctrl.rs`.
 */
#ifndef RUSTIC_APP_PROTOCOL_H
#define RUSTIC_APP_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* =========================================================================
 * APP-CTRL v1 wire constants (little-endian)
 * ========================================================================= */
#define APP_CTRL_MAGIC_0 0x52u /* 'R' */
#define APP_CTRL_MAGIC_1 0x41u /* 'A' */
#define APP_CTRL_MAGIC_2 0x50u /* 'P' */
#define APP_CTRL_MAGIC_3 0x50u /* 'P' */

#define APP_CTRL_VERSION     1u
#define APP_CTRL_HEADER_LEN  16u
#define APP_CTRL_CRC_LEN     4u
#define APP_CTRL_OVERHEAD    (APP_CTRL_HEADER_LEN + APP_CTRL_CRC_LEN)
#define APP_CTRL_MAX_PAYLOAD 65536u
#define APP_CTRL_MAX_FRAME   (APP_CTRL_OVERHEAD + APP_CTRL_MAX_PAYLOAD)

/* Power-of-two streaming ring buffer capacity (128 KiB, > APP_CTRL_MAX_FRAME). */
#define APP_STREAM_CAP 131072u

/* VirtIO-vsock ports & CIDs */
#define APP_VMADDR_CID_HOST   2u
#define VSOCK_PORT_APP_CTRL   5100u
#define VSOCK_PORT_CLIPBOARD  5101u
#define VSOCK_PORT_WAYLAND    5102u

/* App-Domain capability bitflags */
#define APP_CAP_WAYDROID_ANDROID (1u << 6) /* 0x40 */
#define APP_CAP_IOS_COMPAT       (1u << 7) /* 0x80 */

/* Opcodes (u16 LE) */
enum app_opcode {
    APP_OP_HELLO           = 0x0001u,
    APP_OP_READY           = 0x0002u,
    APP_OP_LIST_APPS_REQ   = 0x0010u,
    APP_OP_LIST_APPS_RESP  = 0x0011u,
    APP_OP_LAUNCH_REQ      = 0x0012u,
    APP_OP_LAUNCH_RESP     = 0x0013u,
    APP_OP_LIST_PROCS_REQ  = 0x0014u,
    APP_OP_LIST_PROCS_RESP = 0x0015u,
    APP_OP_KILL_REQ        = 0x0016u,
    APP_OP_KILL_RESP       = 0x0017u,
    APP_OP_CLIPBOARD_SYNC        = 0x0020u,
    APP_OP_WINE_PREFIX_LIST_REQ  = 0x0030u,
    APP_OP_WINE_PREFIX_LIST_RESP = 0x0031u,
    APP_OP_WINE_PREFIX_RESET_REQ = 0x0032u,
    APP_OP_WINE_PREFIX_RESET_RESP = 0x0033u,
    APP_OP_MAC_PREFIX_LIST_REQ   = 0x0040u,
    APP_OP_MAC_PREFIX_LIST_RESP  = 0x0041u,
    APP_OP_MAC_PREFIX_RESET_REQ  = 0x0042u,
    APP_OP_MAC_PREFIX_RESET_RESP = 0x0043u,
    APP_OP_ANDROID_PROFILE_LIST_REQ   = 0x0050u,
    APP_OP_ANDROID_PROFILE_LIST_RESP  = 0x0051u,
    APP_OP_ANDROID_PROFILE_RESET_REQ  = 0x0052u,
    APP_OP_ANDROID_PROFILE_RESET_RESP = 0x0053u,
    APP_OP_IOS_PREFIX_LIST_REQ        = 0x0060u,
    APP_OP_IOS_PREFIX_LIST_RESP       = 0x0061u,
    APP_OP_IOS_PREFIX_RESET_REQ       = 0x0062u,
    APP_OP_IOS_PREFIX_RESET_RESP      = 0x0063u,
    APP_OP_PING                  = 0x00FEu,
    APP_OP_PONG                  = 0x00FFu,
    APP_OP_SHUTDOWN_REQ          = 0x0100u
};

/* Codec error codes */
enum app_error {
    APP_OK                    = 0,
    APP_ERR_TOO_SHORT         = -1,
    APP_ERR_BAD_MAGIC         = -2,
    APP_ERR_BAD_VERSION       = -3,
    APP_ERR_PAYLOAD_TOO_LARGE = -4,
    APP_ERR_BAD_CRC           = -5,
    APP_ERR_BUF_TOO_SMALL     = -6,
    APP_ERR_INVALID_ARG       = -7
};

typedef struct app_frame {
    uint16_t opcode;
    uint32_t seq;
    uint32_t payload_len;
    /* Extra trailing NUL byte so text payloads are always safe C strings. */
    uint8_t payload[APP_CTRL_MAX_PAYLOAD + 1u];
} app_frame_t;

typedef struct app_stream {
    uint8_t buf[APP_STREAM_CAP];
    size_t head;
    size_t len;
    uint64_t frames_decoded;
    uint64_t crc_errors;
    uint64_t header_errors;
    uint64_t bytes_resynced;
    uint64_t bytes_dropped_overflow;
} app_stream_t;

uint32_t app_crc32(const uint8_t *data, size_t len);
uint32_t app_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len);

int app_ctrl_encode(uint16_t opcode,
                    uint32_t seq,
                    const uint8_t *payload,
                    uint32_t payload_len,
                    uint8_t *out_buf,
                    size_t out_cap,
                    size_t *out_len);

int app_ctrl_decode(const uint8_t *buf, size_t len, app_frame_t *out_frame);

void app_stream_init(app_stream_t *s);
void app_stream_push(app_stream_t *s, const uint8_t *data, size_t len);
/* Returns 1 if a complete validated frame was popped into *out_frame, 0 otherwise. */
int app_stream_pop(app_stream_t *s, app_frame_t *out_frame);

bool app_opcode_is_known(uint16_t opcode);

int app_ctrl_parse_wine_prefix_reset_req(const char *payload,
                                         size_t len,
                                         char *out_prefix,
                                         size_t out_cap);

size_t app_ctrl_format_wine_prefix_reset_resp(bool ok,
                                              const char *prefix,
                                              const char *error,
                                              char *out,
                                              size_t cap);

int app_ctrl_parse_mac_prefix_reset_req(const char *payload,
                                        size_t len,
                                        char *out_prefix,
                                        size_t out_cap);

size_t app_ctrl_format_mac_prefix_reset_resp(bool ok,
                                             const char *prefix,
                                             const char *error,
                                             char *out,
                                             size_t cap);

int app_ctrl_parse_android_profile_reset_req(const char *payload,
                                             size_t len,
                                             char *out_profile,
                                             size_t out_cap);

size_t app_ctrl_format_android_profile_reset_resp(bool ok,
                                                  const char *profile,
                                                  const char *error,
                                                  char *out,
                                                  size_t cap);

int app_ctrl_parse_ios_prefix_reset_req(const char *payload,
                                        size_t len,
                                        char *out_prefix,
                                        size_t out_cap);

size_t app_ctrl_format_ios_prefix_reset_resp(bool ok,
                                             const char *prefix,
                                             const char *error,
                                             char *out,
                                             size_t cap);

/* =========================================================================
 * XDG `.desktop` Scanner (`desktop_scan.c`)
 * ========================================================================= */
#define APP_MAX_DESKTOP_APPS 128u

typedef struct desktop_app {
    char id[64];
    char name[128];
    char exec[256];
    char icon[128];
    char categories[128];
    char domain[16];
} desktop_app_t;

typedef struct desktop_catalog {
    size_t count;
    desktop_app_t apps[APP_MAX_DESKTOP_APPS];
    bool firefox_available;
    bool wine_available;
} desktop_catalog_t;

void desktop_strip_exec_field_codes(const char *raw, char *out, size_t cap);

void desktop_scan_all(desktop_catalog_t *cat,
                      const char *sysroot,
                      const char *home_dir,
                      const char *path_override);

size_t desktop_catalog_format_tsv(const desktop_catalog_t *cat, char *out, size_t cap);

const desktop_app_t *desktop_catalog_find(const desktop_catalog_t *cat, const char *app_id);

/* =========================================================================
 * Bounded Child Process Manager (`proc_mgr.c`)
 * ========================================================================= */
#define APP_MAX_PROCS       64u
#define APP_MAX_LAUNCH_ARGV 32u

typedef struct proc_entry {
    pid_t pid;
    char app_id[64];
    bool alive;
    int exit_code;
    bool used;
} proc_entry_t;

typedef struct wine_mgr wine_mgr_t;
typedef struct mac_mgr mac_mgr_t;
typedef struct android_mgr android_mgr_t;
typedef struct ios_mgr ios_mgr_t;

typedef struct proc_mgr {
    proc_entry_t entries[APP_MAX_PROCS];
    size_t count;
    char home_dir[256];
    char wayland_display[64];
    wine_mgr_t *wine;
    mac_mgr_t *mac;
    android_mgr_t *android;
    ios_mgr_t *ios;
} proc_mgr_t;

typedef struct app_launch_req {
    char app_id[64];
    char exec[256];
    char args[512];
    char url[512];
    char domain[16];
    char prefix[256];
} app_launch_req_t;

void proc_mgr_init(proc_mgr_t *pm, const char *home_dir);

void proc_mgr_set_wine(proc_mgr_t *pm, wine_mgr_t *wm);

void proc_mgr_set_mac(proc_mgr_t *pm, mac_mgr_t *mm);

void proc_mgr_set_android(proc_mgr_t *pm, android_mgr_t *am);

void proc_mgr_set_ios(proc_mgr_t *pm, ios_mgr_t *im);

int proc_mgr_parse_launch_req(const char *payload, size_t len, app_launch_req_t *out);

int proc_mgr_spawn(proc_mgr_t *pm,
                   const app_launch_req_t *req,
                   const desktop_catalog_t *cat,
                   pid_t *out_pid,
                   char *err_buf,
                   size_t err_cap);

size_t proc_mgr_reap(proc_mgr_t *pm);

size_t proc_mgr_format_tsv(const proc_mgr_t *pm, char *out, size_t cap);

int proc_mgr_kill(proc_mgr_t *pm, pid_t pid, int sig, char *err_buf, size_t err_cap);

void proc_mgr_terminate_all(proc_mgr_t *pm);

/* =========================================================================
 * Isolated Wine64/WoW64 + DXVK/Proton Prefix Manager (`wine_mgr.c`)
 * ========================================================================= */
#define WINE_MAX_PREFIXES    64u
#define WINE_PREFIX_NAME_MAX 48u
#define WINE_DEFAULT_ROOT    "/var/apps/wine"

typedef struct wine_runtime_info {
    bool available;
    char runtime[32];      /* "wine-wow64", "proton-ge", or "none" */
    bool dxvk_available;
    char wine_bin[512];    /* resolved wine64/wine/proton executable */
    char msiexec_bin[512]; /* resolved msiexec executable */
} wine_runtime_info_t;

typedef struct wine_prefix_entry {
    char prefix[WINE_PREFIX_NAME_MAX + 1u];
    char runtime[32];
    bool dxvk;
    uint32_t exe_count;
    char status[16];
} wine_prefix_entry_t;

typedef struct wine_prefix_list {
    size_t count;
    wine_prefix_entry_t entries[WINE_MAX_PREFIXES];
} wine_prefix_list_t;

struct wine_mgr {
    char sysroot[512];
    char wine_root[512];
    char home_dir[512];
    wine_runtime_info_t info;
};

typedef struct wine_launch_plan {
    char prefix_name[WINE_PREFIX_NAME_MAX + 1u];
    char prefix_path[768];
    char dxvk_cache_path[800];
    char bin_path[512];
    bool is_msi;
} wine_launch_plan_t;

bool wine_prefix_name_valid(const char *name);

void wine_derive_prefix_name(const char *app_id,
                             const char *exec_path,
                             char *out,
                             size_t cap);

void wine_detect_runtime(const char *sysroot,
                         const char *path_override,
                         wine_runtime_info_t *out);

void wine_mgr_init(wine_mgr_t *wm,
                   const char *sysroot,
                   const char *wine_root,
                   const char *home_dir);

void wine_mgr_refresh(wine_mgr_t *wm);

int wine_prefix_ensure(wine_mgr_t *wm,
                       const char *prefix_name,
                       char *out_prefix_path,
                       size_t prefix_cap,
                       char *out_dxvk_path,
                       size_t dxvk_cap,
                       char *err_buf,
                       size_t err_cap);

int wine_prefix_list(const wine_mgr_t *wm, wine_prefix_list_t *out);

size_t wine_prefix_list_format_tsv(const wine_prefix_list_t *list, char *out, size_t cap);

int wine_prefix_reset(const wine_mgr_t *wm,
                      const char *prefix_name,
                      char *err_buf,
                      size_t err_cap);

int wine_prepare_launch(wine_mgr_t *wm,
                        const app_launch_req_t *req,
                        const char *exec_cmd,
                        wine_launch_plan_t *out_plan,
                        char *storage,
                        size_t storage_cap,
                        char **argv,
                        size_t max_argv,
                        size_t *out_argc,
                        char *err_buf,
                        size_t err_cap);

size_t wine_scan_desktop_apps(const wine_mgr_t *wm, desktop_catalog_t *cat);

/* =========================================================================
 * Isolated Darling/macOS Prefix, .app Bundle & Mach-O Manager (`mac_mgr.c`)
 * ========================================================================= */
#define MAC_MAX_PREFIXES    64u
#define MAC_PREFIX_NAME_MAX 48u
#define MAC_DEFAULT_ROOT    "/var/apps/mac"

typedef enum mac_macho_kind {
    MAC_MACHO_ERR_IO           = -1,
    MAC_MACHO_NOT_MACHO        = 0,
    MAC_MACHO_X86_64           = 1,
    MAC_MACHO_I386             = 2,
    MAC_MACHO_ARM64_ONLY       = 3,
    MAC_MACHO_UNSUPPORTED_ARCH = 4
} mac_macho_kind_t;

typedef enum mac_launch_kind {
    MAC_LAUNCH_BIN = 0,
    MAC_LAUNCH_APP = 1,
    MAC_LAUNCH_DMG = 2,
    MAC_LAUNCH_PKG = 3
} mac_launch_kind_t;

typedef struct mac_plist_info {
    char bundle_executable[128];
    char bundle_name[128];
    char bundle_identifier[128];
} mac_plist_info_t;

typedef struct mac_runtime_info {
    bool available;
    char runtime[32];      /* "darling" or "none" */
    bool gui_available;    /* XWayland / AppKit / Wayland GUI support ready */
    char darling_bin[512]; /* resolved darling executable */
} mac_runtime_info_t;

typedef struct mac_prefix_entry {
    char prefix[MAC_PREFIX_NAME_MAX + 1u];
    char runtime[32];
    bool gui;
    uint32_t app_count;
    char status[16];
} mac_prefix_entry_t;

typedef struct mac_prefix_list {
    size_t count;
    mac_prefix_entry_t entries[MAC_MAX_PREFIXES];
} mac_prefix_list_t;

struct mac_mgr {
    char sysroot[512];
    char mac_root[512];
    char home_dir[512];
    mac_runtime_info_t info;
};

typedef struct mac_launch_plan {
    char prefix_name[MAC_PREFIX_NAME_MAX + 1u];
    char prefix_path[768];
    char bin_path[512];
    char resolved_target[1024];
    mac_launch_kind_t kind;
    mac_macho_kind_t macho_kind;
} mac_launch_plan_t;

bool mac_prefix_name_valid(const char *name);

void mac_derive_prefix_name(const char *app_id,
                            const char *target_path,
                            char *out,
                            size_t cap);

bool mac_bundle_exec_name_valid(const char *name);

int mac_plist_parse_buf(const char *xml, size_t len, mac_plist_info_t *out);

int mac_plist_parse_file(const char *plist_path, mac_plist_info_t *out);

int mac_resolve_app_bundle(const char *bundle_dir,
                           char *out_exec_path,
                           size_t exec_cap,
                           char *out_name,
                           size_t name_cap,
                           char *err_buf,
                           size_t err_cap);

mac_macho_kind_t mac_inspect_macho_buf(const uint8_t *buf, size_t len);

mac_macho_kind_t mac_inspect_macho_file(const char *path);

void mac_detect_runtime(const char *sysroot,
                        const char *path_override,
                        mac_runtime_info_t *out);

void mac_mgr_init(mac_mgr_t *mm,
                  const char *sysroot,
                  const char *mac_root,
                  const char *home_dir);

void mac_mgr_refresh(mac_mgr_t *mm);

int mac_prefix_ensure(mac_mgr_t *mm,
                      const char *prefix_name,
                      char *out_prefix_path,
                      size_t prefix_cap,
                      char *err_buf,
                      size_t err_cap);

int mac_prefix_list(const mac_mgr_t *mm, mac_prefix_list_t *out);

size_t mac_prefix_list_format_tsv(const mac_prefix_list_t *list, char *out, size_t cap);

int mac_prefix_reset(const mac_mgr_t *mm,
                     const char *prefix_name,
                     char *err_buf,
                     size_t err_cap);

int mac_prepare_launch(mac_mgr_t *mm,
                       const app_launch_req_t *req,
                       const char *exec_cmd,
                       mac_launch_plan_t *out_plan,
                       char *storage,
                       size_t storage_cap,
                       char **argv,
                       size_t max_argv,
                       size_t *out_argc,
                       char *err_buf,
                       size_t err_cap);

size_t mac_scan_desktop_apps(const mac_mgr_t *mm, desktop_catalog_t *cat);

/* =========================================================================
 * Isolated Waydroid/Android Profile, APK/XAPK/AAB Inspector (`android_mgr.c`)
 * ========================================================================= */
#define ANDROID_MAX_PROFILES     64u
#define ANDROID_PROFILE_NAME_MAX 48u
#define ANDROID_DEFAULT_ROOT     "/var/apps/android"

typedef enum android_pkg_kind {
    ANDROID_PKG_UNKNOWN = 0,
    ANDROID_PKG_APK     = 1,
    ANDROID_PKG_XAPK    = 2,
    ANDROID_PKG_AAB     = 3
} android_pkg_kind_t;

typedef enum android_launch_kind {
    ANDROID_LAUNCH_APK     = 0,
    ANDROID_LAUNCH_XAPK    = 1,
    ANDROID_LAUNCH_PACKAGE = 2,
    ANDROID_LAUNCH_DIRECT  = 3
} android_launch_kind_t;

typedef struct android_apk_info {
    bool valid_zip;
    android_pkg_kind_t pkg_kind;
    bool has_manifest;
    bool manifest_axml_ok;
    bool has_dex;
    bool has_xapk_manifest;
    bool has_xapk_apk;
    bool has_x86_64;
    bool has_x86;
    bool has_arm64_v8a;
    bool has_armeabi_v7a;
    bool is_noarch;
    bool path_traversal;
    uint32_t entry_count;
    char primary_abi[32];
} android_apk_info_t;

typedef struct android_runtime_info {
    bool available;
    char runtime[32];          /* "waydroid" or "none" */
    char abi[32];              /* "x86_64+arm64", "x86_64", or "none" */
    bool binder_available;     /* /dev/binderfs or /dev/binder */
    bool translator_available; /* libndk_translation / libhoudini / env */
    char translator_name[32];  /* "libndk_translation", "libhoudini", "none" */
    char waydroid_bin[512];    /* resolved waydroid executable */
} android_runtime_info_t;

typedef struct android_profile_entry {
    char profile[ANDROID_PROFILE_NAME_MAX + 1u];
    char runtime[32];
    char abi[32];
    uint32_t app_count;
    char status[16];
} android_profile_entry_t;

typedef struct android_profile_list {
    size_t count;
    android_profile_entry_t entries[ANDROID_MAX_PROFILES];
} android_profile_list_t;

struct android_mgr {
    char sysroot[512];
    char android_root[512];
    char home_dir[512];
    android_runtime_info_t info;
};

typedef struct android_launch_plan {
    char profile_name[ANDROID_PROFILE_NAME_MAX + 1u];
    char profile_path[768];
    char bin_path[512];
    char target_path[1024];
    android_launch_kind_t kind;
    android_apk_info_t apk_info;
} android_launch_plan_t;

bool android_profile_name_valid(const char *name);

void android_derive_profile_name(const char *app_id,
                                 const char *target_path,
                                 char *out,
                                 size_t cap);

bool android_is_package_path(const char *path);

int android_inspect_apk_buf(const uint8_t *buf,
                            size_t len,
                            android_pkg_kind_t kind_hint,
                            android_apk_info_t *out,
                            char *err_buf,
                            size_t err_cap);

int android_inspect_apk_file(const char *path,
                             android_apk_info_t *out,
                             char *err_buf,
                             size_t err_cap);

int android_check_apk_abi(const android_apk_info_t *info,
                          const android_runtime_info_t *rt,
                          char *err_buf,
                          size_t err_cap);

void android_detect_runtime(const char *sysroot,
                            const char *path_override,
                            android_runtime_info_t *out);

void android_mgr_init(android_mgr_t *am,
                      const char *sysroot,
                      const char *android_root,
                      const char *home_dir);

void android_mgr_refresh(android_mgr_t *am);

int android_profile_ensure(android_mgr_t *am,
                           const char *profile_name,
                           char *out_profile_path,
                           size_t profile_cap,
                           char *err_buf,
                           size_t err_cap);

int android_profile_list(const android_mgr_t *am, android_profile_list_t *out);

size_t android_profile_list_format_tsv(const android_profile_list_t *list,
                                       char *out,
                                       size_t cap);

int android_profile_reset(const android_mgr_t *am,
                          const char *profile_name,
                          char *err_buf,
                          size_t err_cap);

int android_prepare_launch(android_mgr_t *am,
                           const app_launch_req_t *req,
                           const char *exec_cmd,
                           android_launch_plan_t *out_plan,
                           char *storage,
                           size_t storage_cap,
                           char **argv,
                           size_t max_argv,
                           size_t *out_argc,
                           char *err_buf,
                           size_t err_cap);

size_t android_scan_desktop_apps(const android_mgr_t *am, desktop_catalog_t *cat);

/* =========================================================================
 * Experimental Honest iOS App-Domain Manager (`.ipa` ZIP + `Info.plist` +
 * Mach-O + FairPlay DRM `LC_ENCRYPTION_INFO(_64)`, `touchHLE` & `Darling`)
 * (`ios_mgr.c`)
 * ========================================================================= */
#define IOS_MAX_PREFIXES    64u
#define IOS_PREFIX_NAME_MAX 48u
#define IOS_DEFAULT_ROOT    "/var/apps/ios"

typedef enum ios_ipa_class {
    IOS_IPA_INVALID            = 0,
    IOS_IPA_ARMV7_TOUCHHLE     = 1,
    IOS_IPA_X86_64_SIMULATOR   = 2,
    IOS_IPA_ARM64_UNSUPPORTED  = 3,
    IOS_IPA_FAIRPLAY_ENCRYPTED = 4
} ios_ipa_class_t;

typedef enum ios_launch_backend {
    IOS_BACKEND_NONE     = 0,
    IOS_BACKEND_TOUCHHLE = 1,
    IOS_BACKEND_DARLING  = 2
} ios_launch_backend_t;

typedef struct ios_ipa_info {
    bool valid_zip;
    bool path_traversal;
    bool has_info_plist;
    bool plist_is_binary;
    bool has_macho;
    bool fairplay_encrypted;
    bool has_armv7;
    bool has_x86_64;
    bool has_i386;
    bool has_arm64;
    uint32_t entry_count;
    uint32_t cryptid;
    ios_ipa_class_t ipa_class;
    char bundle_dir[160];
    char bundle_executable[128];
    char bundle_name[128];
    char bundle_identifier[128];
    char macho_entry[256];
    char arch[32];
} ios_ipa_info_t;

typedef struct ios_runtime_info {
    bool available;
    bool touchhle_available;
    bool sim_darling_available;
    char runtime[32];      /* "touchhle+darling", "touchhle", "darling", or "none" */
    char touchhle_bin[512];
    char darling_bin[512];
} ios_runtime_info_t;

typedef struct ios_prefix_entry {
    char prefix[IOS_PREFIX_NAME_MAX + 1u];
    char runtime[32];
    char arch[32];
    uint32_t app_count;
    char status[16];
} ios_prefix_entry_t;

typedef struct ios_prefix_list {
    size_t count;
    ios_prefix_entry_t entries[IOS_MAX_PREFIXES];
} ios_prefix_list_t;

struct ios_mgr {
    char sysroot[512];
    char ios_root[512];
    char home_dir[512];
    ios_runtime_info_t info;
};

typedef struct ios_launch_plan {
    char prefix_name[IOS_PREFIX_NAME_MAX + 1u];
    char prefix_path[768];
    char touchhle_usr_dir[800];
    char darling_dprefix[800];
    char bin_path[512];
    char target_path[1024];
    ios_launch_backend_t backend;
    ios_ipa_info_t ipa_info;
} ios_launch_plan_t;

bool ios_prefix_name_valid(const char *name);

void ios_derive_prefix_name(const char *app_id,
                            const char *target_path,
                            char *out,
                            size_t cap);

bool ios_is_ipa_path(const char *path);

ios_ipa_class_t ios_inspect_macho_buf(const uint8_t *buf,
                                      size_t len,
                                      ios_ipa_info_t *out,
                                      char *err_buf,
                                      size_t err_cap);

ios_ipa_class_t ios_inspect_ipa_buf(const uint8_t *buf,
                                    size_t len,
                                    ios_ipa_info_t *out,
                                    char *err_buf,
                                    size_t err_cap);

ios_ipa_class_t ios_inspect_ipa_file(const char *path,
                                     ios_ipa_info_t *out,
                                     char *err_buf,
                                     size_t err_cap);

int ios_select_launch_backend(const ios_ipa_info_t *info,
                              const ios_runtime_info_t *rt,
                              ios_launch_backend_t *out_backend,
                              char *err_buf,
                              size_t err_cap);

void ios_detect_runtime(const char *sysroot,
                        const char *path_override,
                        ios_runtime_info_t *out);

void ios_mgr_init(ios_mgr_t *im,
                  const char *sysroot,
                  const char *ios_root,
                  const char *home_dir);

void ios_mgr_refresh(ios_mgr_t *im);

int ios_prefix_ensure(ios_mgr_t *im,
                      const char *prefix_name,
                      const char *runtime_tag,
                      const char *arch_tag,
                      char *out_prefix_path,
                      size_t prefix_cap,
                      char *err_buf,
                      size_t err_cap);

int ios_prefix_list(const ios_mgr_t *im, ios_prefix_list_t *out);

size_t ios_prefix_list_format_tsv(const ios_prefix_list_t *list,
                                  char *out,
                                  size_t cap);

int ios_prefix_reset(const ios_mgr_t *im,
                     const char *prefix_name,
                     char *err_buf,
                     size_t err_cap);

int ios_prepare_launch(ios_mgr_t *im,
                       const app_launch_req_t *req,
                       const char *exec_cmd,
                       ios_launch_plan_t *out_plan,
                       char *storage,
                       size_t storage_cap,
                       char **argv,
                       size_t max_argv,
                       size_t *out_argc,
                       char *err_buf,
                       size_t err_cap);

size_t ios_scan_desktop_apps(const ios_mgr_t *im, desktop_catalog_t *cat);

#endif /* RUSTIC_APP_PROTOCOL_H */
