#include <jni.h>
#include <android/log.h>
#include <sys/system_properties.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "zygisk.hpp"
#include "logging.h"
#include "config.h"
#include "java_hooks.h"
#include "dobby.h"

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::Option;
using zygisk::ServerSpecializeArgs;

// ============================ process-global state ============================

static Config *g_config = nullptr;

using sp_get_t = int (*)(const char *, char *);
using sp_read_cb_fn = void (*)(void * /*cookie*/, const char * /*name*/,
                               const char * /*value*/, uint32_t /*serial*/);
using sp_read_cb_t = void (*)(const prop_info *, sp_read_cb_fn, void *);

static sp_get_t orig_sp_get = nullptr;            // Dobby trampoline to real libc fn
static sp_read_cb_t orig_sp_read_callback = nullptr;

// ============================ native property hooks ============================
// __system_property_get : used by most native (C/C++) callers directly.
// __system_property_read_callback : the chokepoint used on Android O+ by both
//   libc's GetProperty() and the Java android.os.SystemProperties path. Hooking
//   it spoofs native AND Java property reads in the target process.

static int my_sp_get(const char *name, char *value) {
    std::string out;
    if (g_config && g_config->spoof_value(name, out)) {
        size_t n = out.size();
        if (n > PROP_VALUE_MAX - 1) n = PROP_VALUE_MAX - 1;
        if (value) {
            memcpy(value, out.data(), n);
            value[n] = '\0';
        }
        return static_cast<int>(n);
    }
    if (orig_sp_get) return orig_sp_get(name, value);
    if (value) value[0] = '\0';
    return 0;
}

struct FwdCtx {
    sp_read_cb_fn cb;
    void *cookie;
};

// Synchronous trampoline: receives the real (name,value) from libc, applies the
// spoof, then forwards to the caller's original callback.
static void fwd_trampoline(void *cookie, const char *name, const char *value, uint32_t serial) {
    auto *ctx = reinterpret_cast<FwdCtx *>(cookie);
    std::string out;
    if (g_config && g_config->spoof_value(name, out)) {
        ctx->cb(ctx->cookie, name, out.c_str(), serial);
    } else {
        ctx->cb(ctx->cookie, name, value, serial);
    }
}

static void my_sp_read_callback(const prop_info *pi, sp_read_cb_fn cb, void *cookie) {
    if (!orig_sp_read_callback) return;
    FwdCtx ctx{cb, cookie};
    orig_sp_read_callback(pi, fwd_trampoline, &ctx);
}

// Inline-hook the libc property functions with Dobby. More robust than Zygisk's
// PLT-hook API (which ReZygisk doesn't reliably commit) and catches every caller
// process-wide, including intra-libc calls. __system_property_read_callback is the
// chokepoint for both native reads and the Java SystemProperties path on API 26+.
static void install_prop_hooks() {
    void *p_get = dlsym(RTLD_DEFAULT, "__system_property_get");
    void *p_rcb = dlsym(RTLD_DEFAULT, "__system_property_read_callback");
    int ok = 0;
    if (p_get) {
        void *o = nullptr;
        if (DobbyHook(p_get, (void *) my_sp_get, &o) == RS_SUCCESS) {
            orig_sp_get = (sp_get_t) o;
            ok++;
        }
    }
    if (p_rcb) {
        void *o = nullptr;
        if (DobbyHook(p_rcb, (void *) my_sp_read_callback, &o) == RS_SUCCESS) {
            orig_sp_read_callback = (sp_read_cb_t) o;
            ok++;
        }
    }
    LOGI("native prop inline-hooks (dobby): %d/2", ok);
}

// ============================ Build.* field spoofing ============================

static std::vector<std::string> split_csv(const char *s) {
    std::vector<std::string> v;
    if (!s) return v;
    std::string cur;
    for (const char *p = s; *p; ++p) {
        if (*p == ',') {
            if (!cur.empty()) v.push_back(cur);
            cur.clear();
        } else {
            cur += *p;
        }
    }
    if (!cur.empty()) v.push_back(cur);
    return v;
}

static void set_str(JNIEnv *env, jclass cls, const char *field, const char *val) {
    if (!val) return;
    jfieldID fid = env->GetStaticFieldID(cls, field, "Ljava/lang/String;");
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    if (!fid) return;
    jstring s = env->NewStringUTF(val);
    env->SetStaticObjectField(cls, fid, s);  // JNI set bypasses 'final' checks
    env->DeleteLocalRef(s);
    LOGD("Build field %s = %s", field, val);
}

static void set_abi(JNIEnv *env, jclass cls, const char *field, const char *csv) {
    if (!csv) return;
    auto vals = split_csv(csv);
    if (vals.empty()) return;
    jfieldID fid = env->GetStaticFieldID(cls, field, "[Ljava/lang/String;");
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    if (!fid) return;
    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray((jsize) vals.size(), strCls, nullptr);
    for (size_t i = 0; i < vals.size(); ++i) {
        jstring s = env->NewStringUTF(vals[i].c_str());
        env->SetObjectArrayElement(arr, (jsize) i, s);
        env->DeleteLocalRef(s);
    }
    env->SetStaticObjectField(cls, fid, arr);
    env->DeleteLocalRef(arr);
    env->DeleteLocalRef(strCls);
    LOGD("Build field %s = [%s]", field, csv);
}

static void spoof_build_fields(JNIEnv *env) {
    if (!g_config) return;
    jclass build = env->FindClass("android/os/Build");
    if (env->ExceptionCheck()) { env->ExceptionClear(); }
    if (build) {
        set_str(env, build, "MODEL", g_config->get("ro.product.model"));
        set_str(env, build, "BRAND", g_config->get("ro.product.brand"));
        set_str(env, build, "MANUFACTURER", g_config->get("ro.product.manufacturer"));
        set_str(env, build, "DEVICE", g_config->get("ro.product.device"));
        set_str(env, build, "PRODUCT", g_config->get("ro.product.name"));
        set_str(env, build, "BOARD", g_config->get("ro.product.board"));
        set_str(env, build, "HARDWARE", g_config->get("ro.hardware"));
        set_str(env, build, "FINGERPRINT", g_config->get("ro.build.fingerprint"));
        set_str(env, build, "ID", g_config->get("ro.build.id"));
        set_str(env, build, "DISPLAY", g_config->get("ro.build.display.id"));
        set_str(env, build, "TAGS", g_config->get("ro.build.tags"));
        set_str(env, build, "TYPE", g_config->get("ro.build.type"));
        set_str(env, build, "BOOTLOADER", g_config->get("ro.bootloader"));
        // API 31+ only; harmless no-op on older platforms.
        set_str(env, build, "SOC_MODEL", g_config->get("ro.soc.model"));
        set_str(env, build, "SOC_MANUFACTURER", g_config->get("ro.soc.manufacturer"));
        // String[] fields — closes the x86 SUPPORTED_ABIS leak.
        set_abi(env, build, "SUPPORTED_ABIS", g_config->get("ro.product.cpu.abilist"));
        set_abi(env, build, "SUPPORTED_64_BIT_ABIS", g_config->get("ro.product.cpu.abilist64"));
        set_abi(env, build, "SUPPORTED_32_BIT_ABIS", g_config->get("ro.product.cpu.abilist32"));
        env->DeleteLocalRef(build);
    }
    jclass ver = env->FindClass("android/os/Build$VERSION");
    if (env->ExceptionCheck()) { env->ExceptionClear(); }
    if (ver) {
        // NB: deliberately NOT spoofing SDK_INT / RELEASE here (apps branch on
        // them to decide which APIs exist; lying crashes them). Those are spoofed
        // only at the property layer via ro.build.version.*.
        set_str(env, ver, "SECURITY_PATCH", g_config->get("ro.build.version.security_patch"));
        set_str(env, ver, "INCREMENTAL", g_config->get("ro.build.version.incremental"));
        env->DeleteLocalRef(ver);
    }
}

// ============================ targeting helpers ============================

static std::string read_module_file(int dirfd, const char *name) {
    if (dirfd < 0) return "";
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[4096];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) out.append(buf, r);
    close(fd);
    return out;
}

static std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

// targets.txt: one package per line. A line of "*" enables all apps.
static bool is_target_package(const std::string &targets, const char *pkg) {
    if (!pkg) return false;
    std::istringstream in(targets);
    std::string line;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        if (t == "*" || t == pkg) return true;
    }
    return false;
}

// ============================ Zygisk module ============================

class SpooferModule : public zygisk::ModuleBase {
public:
    void onLoad(Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(AppSpecializeArgs *args) override {
        is_target_ = false;
        if (!args || !args->nice_name) {
            api_->setOption(Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const char *pkg = env_->GetStringUTFChars(args->nice_name, nullptr);
        int dirfd = api_->getModuleDir();
        std::string targets = read_module_file(dirfd, "targets.txt");
        if (is_target_package(targets, pkg)) {
            std::string raw = read_module_file(dirfd, "profile.conf");
            g_config = new Config();
            g_config->load(raw);
            is_target_ = true;
            LOGI("spoofing %s (%zu props resolved)", pkg ? pkg : "?", g_config->size());
            // Pre-open the abi-matched LSPlant lib + read the callback DEX while
            // we still have the (privileged) module-dir fd; used in post.
#if defined(__x86_64__)
            lsplant_fd_ = openat(dirfd, "liblsplant_x86_64.so", O_RDONLY);
#elif defined(__aarch64__)
            lsplant_fd_ = openat(dirfd, "liblsplant_arm64.so", O_RDONLY);
#endif
            // Zygote closes non-exempt fds during specialization; keep this one
            // alive so android_dlopen_ext can load it in postAppSpecialize.
            if (lsplant_fd_ >= 0) api_->exemptFd(lsplant_fd_);
            dex_ = read_module_file(dirfd, "spoof.dex");
        }
        if (pkg) env_->ReleaseStringUTFChars(args->nice_name, pkg);
        if (dirfd >= 0) close(dirfd);
        if (!is_target_) api_->setOption(Option::DLCLOSE_MODULE_LIBRARY);
    }

    void postAppSpecialize(const AppSpecializeArgs *) override {
        if (!is_target_) return;
        spoof_build_fields(env_);
        install_prop_hooks();
        // Java-method hooks (telephony IMEI/IMSI/ICCID/MEID/phone + ANDROID_ID)
        // via LSPlant. Only on 64-bit abis (where liblsplant is shipped).
        if (lsplant_fd_ >= 0 && !dex_.empty()) {
            java_hooks::install(env_, lsplant_fd_, std::move(dex_), g_config);
        }
        LOGI("hooks installed");
    }

    void preServerSpecialize(ServerSpecializeArgs *) override {
        api_->setOption(Option::DLCLOSE_MODULE_LIBRARY);
    }

private:
    Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool is_target_ = false;
    int lsplant_fd_ = -1;
    std::string dex_;
};

REGISTER_ZYGISK_MODULE(SpooferModule)
