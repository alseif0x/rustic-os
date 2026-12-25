/* SPDX-License-Identifier: Apache-2.0 */
/* RusticOS Ring-3 QuickJS ES2023+ Interpreter CLI (strict W^X bytecode VM, zero JIT).
 * Routes file I/O strictly through `rustic-libc` v3 (`RBus`-scoped RusticFS). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "quickjs.h"
#include "rustic_qjs_dom.h"

static JSValue js_print(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    for (int i = 0; i < argc; ++i) {
        if (i > 0) {
            fputc(' ', stdout);
        }
        const char *str = JS_ToCString(ctx, argv[i]);
        if (!str) {
            return JS_EXCEPTION;
        }
        fputs(str, stdout);
        JS_FreeCString(ctx, str);
    }
    fputc('\n', stdout);
    fflush(stdout);
    return JS_UNDEFINED;
}

static JSValue js_rustic_read_file(
    JSContext *ctx,
    JSValueConst this_val,
    int argc,
    JSValueConst *argv
) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "readFile requires a path");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }
    FILE *fp = fopen(path, "rb");
    JS_FreeCString(ctx, path);
    if (!fp) {
        return JS_NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return JS_NULL;
    }
    long len = ftell(fp);
    if (len < 0 || len > 512 * 1024) {
        fclose(fp);
        return JS_NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)len + 1u);
    if (!buf) {
        fclose(fp);
        return JS_ThrowOutOfMemory(ctx);
    }
    size_t got = fread(buf, 1u, (size_t)len, fp);
    fclose(fp);
    JSValue ret = JS_NewStringLen(ctx, buf, got);
    free(buf);
    return ret;
}

static JSValue js_rustic_write_file(
    JSContext *ctx,
    JSValueConst this_val,
    int argc,
    JSValueConst *argv
) {
    (void)this_val;
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "writeFile requires (path, content)");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (!path) {
        return JS_EXCEPTION;
    }
    size_t len = 0u;
    const char *data = JS_ToCStringLen(ctx, &len, argv[1]);
    if (!data) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }
    FILE *fp = fopen(path, "wb");
    JS_FreeCString(ctx, path);
    if (!fp) {
        JS_FreeCString(ctx, data);
        return JS_FALSE;
    }
    size_t wrote = fwrite(data, 1u, len, fp);
    int closed = fclose(fp);
    JS_FreeCString(ctx, data);
    return JS_NewBool(ctx, wrote == len && closed == 0);
}

static void dump_exception(JSContext *ctx) {
    JSValue exc = JS_GetException(ctx);
    const char *str = JS_ToCString(ctx, exc);
    if (str) {
        fprintf(stderr, "Uncaught %s\n", str);
        JS_FreeCString(ctx, str);
    } else {
        fprintf(stderr, "Uncaught [exception]\n");
    }
    JSValue stack = JS_GetPropertyStr(ctx, exc, "stack");
    if (!JS_IsUndefined(stack)) {
        const char *st = JS_ToCString(ctx, stack);
        if (st) {
            fprintf(stderr, "%s\n", st);
            JS_FreeCString(ctx, st);
        }
    }
    JS_FreeValue(ctx, stack);
    JS_FreeValue(ctx, exc);
}

static int drain_jobs(JSRuntime *rt) {
    JSContext *ctx1 = NULL;
    for (;;) {
        int err = JS_ExecutePendingJob(rt, &ctx1);
        if (err == 0) {
            return 0;
        }
        if (err < 0) {
            if (ctx1) {
                dump_exception(ctx1);
            }
            return -1;
        }
    }
}

static char *read_script_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long len = ftell(fp);
    if (len < 0 || len > 512 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)len + 1u);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t got = fread(buf, 1u, (size_t)len, fp);
    buf[got] = '\0';
    fclose(fp);
    *out_len = got;
    return buf;
}

static void install_rustic_globals(JSContext *ctx, int argc, char **argv, int first_arg) {
    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "print", JS_NewCFunction(ctx, js_print, "print", 1));

    JSValue console_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, console_obj, "log", JS_NewCFunction(ctx, js_print, "log", 1));
    JS_SetPropertyStr(ctx, global, "console", console_obj);

    JSValue rustic_obj = JS_NewObject(ctx);
    JS_SetPropertyStr(
        ctx, rustic_obj, "readFile", JS_NewCFunction(ctx, js_rustic_read_file, "readFile", 1)
    );
    JS_SetPropertyStr(
        ctx, rustic_obj, "writeFile", JS_NewCFunction(ctx, js_rustic_write_file, "writeFile", 2)
    );
    JS_SetPropertyStr(ctx, rustic_obj, "version", JS_NewString(ctx, CONFIG_VERSION));
    JS_SetPropertyStr(ctx, global, "rustic", rustic_obj);

    JSValue args_arr = JS_NewArray(ctx);
    for (int i = first_arg; i < argc; ++i) {
        JS_SetPropertyUint32(
            ctx, args_arr, (uint32_t)(i - first_arg), JS_NewString(ctx, argv[i])
        );
    }
    JS_SetPropertyStr(ctx, global, "scriptArgs", args_arr);
    JS_FreeValue(ctx, global);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("QuickJS %s (RusticOS Ring-3 W^X interpreter, zero JIT)\n", CONFIG_VERSION);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--dom-bridge") == 0) {
        uint64_t job_id = (uint64_t)strtoull(argv[2], NULL, 10);
        if (job_id == 0u) {
            return 1;
        }
        return run_dom_bridge_job(job_id);
    }

    const char *eval_expr = NULL;
    const char *script_path = NULL;
    int first_arg = 1;
    if (argc >= 3 && (strcmp(argv[1], "-e") == 0 || strcmp(argv[1], "--eval") == 0)) {
        eval_expr = argv[2];
        first_arg = 3;
    } else if (argc >= 2) {
        script_path = argv[1];
        first_arg = 1;
    } else {
        fprintf(stderr, "usage: qjs [--version] [-e <expr> | <script.js> [args...]]\n");
        return 2;
    }

    JSRuntime *rt = JS_NewRuntime();
    if (!rt) {
        fprintf(stderr, "qjs: failed to create JSRuntime\n");
        return 1;
    }
    /* Strict bounded heap (12 MiB) & Ring-3 stack limit (192 KiB). */
    JS_SetMemoryLimit(rt, 12u * 1024u * 1024u);
    JS_SetMaxStackSize(rt, 192u * 1024u);

    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        fprintf(stderr, "qjs: failed to create JSContext\n");
        JS_FreeRuntime(rt);
        return 1;
    }
    install_rustic_globals(ctx, argc, argv, first_arg);

    int rc = 0;
    if (eval_expr != NULL) {
        JSValue val = JS_Eval(ctx, eval_expr, strlen(eval_expr), "<eval>", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(val)) {
            dump_exception(ctx);
            rc = 1;
        }
        JS_FreeValue(ctx, val);
    } else {
        size_t len = 0u;
        char *src = read_script_file(script_path, &len);
        if (!src) {
            fprintf(stderr, "qjs: cannot read script '%s'\n", script_path);
            rc = 1;
        } else {
            JSValue val = JS_Eval(ctx, src, len, script_path, JS_EVAL_TYPE_GLOBAL);
            free(src);
            if (JS_IsException(val)) {
                dump_exception(ctx);
                rc = 1;
            }
            JS_FreeValue(ctx, val);
        }
    }

    if (rc == 0 && drain_jobs(rt) != 0) {
        rc = 1;
    }

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return rc;
}
