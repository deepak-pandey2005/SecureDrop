#include "securedrop/ffi.h"

#include <jni.h>

#include <array>
#include <string>

namespace {

struct JniProgressCtx {
    JNIEnv* env = nullptr;
    jobject callback = nullptr;
    jmethodID on_progress = nullptr;
};

void jni_progress_trampoline(uint64_t bytes_transferred, uint64_t total_bytes, void* user_data) {
    auto* ctx = static_cast<JniProgressCtx*>(user_data);
    if (!ctx || !ctx->callback || !ctx->on_progress) {
        return;
    }
    ctx->env->CallVoidMethod(
        ctx->callback,
        ctx->on_progress,
        static_cast<jlong>(bytes_transferred),
        static_cast<jlong>(total_bytes));
}

void throw_runtime(JNIEnv* env, const char* msg) {
    jclass cls = env->FindClass("java/lang/RuntimeException");
    if (cls) {
        env->ThrowNew(cls, msg && msg[0] ? msg : "SecureDrop native error");
    }
}

class JStringUtf {
public:
    JStringUtf(JNIEnv* env, jstring js)
        : env_(env), js_(js), ptr_(js ? env->GetStringUTFChars(js, nullptr) : nullptr) {}
    ~JStringUtf() {
        if (js_ && ptr_) {
            env_->ReleaseStringUTFChars(js_, ptr_);
        }
    }
    JStringUtf(const JStringUtf&) = delete;
    JStringUtf& operator=(const JStringUtf&) = delete;

    const char* c_str() const noexcept { return ptr_ ? ptr_ : ""; }

private:
    JNIEnv* env_;
    jstring js_;
    const char* ptr_;
};

JniProgressCtx make_progress_ctx(JNIEnv* env, jobject cb) {
    JniProgressCtx ctx{env, cb, nullptr};
    if (cb) {
        jclass cls = env->GetObjectClass(cb);
        ctx.on_progress = env->GetMethodID(cls, "onProgress", "(JJ)V");
    }
    return ctx;
}

} // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_com_securedrop_core_SecureDropJni_discoverLan(
    JNIEnv* env,
    jobject,
    jint timeout_ms) {
    std::array<char, 512> err{};
    char* json = sd_discover_lan(
        static_cast<uint32_t>(timeout_ms),
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (!json) {
        throw_runtime(env, err.data());
        return nullptr;
    }
    jstring out = env->NewStringUTF(json);
    sd_free_string(json);
    return out;
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_sendFile(
    JNIEnv* env,
    jobject,
    jstring host,
    jint port,
    jstring pin,
    jstring file_path,
    jboolean use_tcp,
    jobject callback) {
    JStringUtf h(env, host);
    JStringUtf p(env, pin);
    JStringUtf f(env, file_path);
    auto ctx = make_progress_ctx(env, callback);
    std::array<char, 512> err{};
    const int rc = sd_send_file(
        h.c_str(),
        static_cast<uint16_t>(port),
        p.c_str(),
        f.c_str(),
        use_tcp ? 1 : 0,
        callback ? jni_progress_trampoline : nullptr,
        &ctx,
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_receiveFile(
    JNIEnv* env,
    jobject,
    jint port,
    jstring pin,
    jstring output_dir,
    jboolean use_tcp,
    jobject callback) {
    JStringUtf p(env, pin);
    JStringUtf o(env, output_dir);
    auto ctx = make_progress_ctx(env, callback);
    std::array<char, 512> err{};
    const int rc = sd_receive_file(
        static_cast<uint16_t>(port),
        p.c_str(),
        o.c_str(),
        use_tcp ? 1 : 0,
        callback ? jni_progress_trampoline : nullptr,
        &ctx,
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_wanSend(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint server_port,
    jstring my_id,
    jstring peer_id,
    jstring pin,
    jstring file_path,
    jobject callback) {
    JStringUtf sh(env, server_host);
    JStringUtf my(env, my_id);
    JStringUtf pr(env, peer_id);
    JStringUtf p(env, pin);
    JStringUtf f(env, file_path);
    auto ctx = make_progress_ctx(env, callback);
    std::array<char, 512> err{};
    const int rc = sd_wan_send(
        sh.c_str(),
        static_cast<uint16_t>(server_port),
        my.c_str(),
        pr.c_str(),
        p.c_str(),
        f.c_str(),
        callback ? jni_progress_trampoline : nullptr,
        &ctx,
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_wanReceive(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint server_port,
    jstring my_id,
    jstring peer_id,
    jstring pin,
    jstring output_dir,
    jobject callback) {
    JStringUtf sh(env, server_host);
    JStringUtf my(env, my_id);
    JStringUtf pr(env, peer_id);
    JStringUtf p(env, pin);
    JStringUtf o(env, output_dir);
    auto ctx = make_progress_ctx(env, callback);
    std::array<char, 512> err{};
    const int rc = sd_wan_receive(
        sh.c_str(),
        static_cast<uint16_t>(server_port),
        my.c_str(),
        pr.c_str(),
        p.c_str(),
        o.c_str(),
        callback ? jni_progress_trampoline : nullptr,
        &ctx,
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT jstring JNICALL
Java_com_securedrop_core_SecureDropJni_stunProbe(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint stun_port) {
    JStringUtf sh(env, server_host);
    std::array<char, 512> err{};
    char* ep = sd_stun_probe(
        sh.c_str(),
        static_cast<uint16_t>(stun_port),
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (!ep) {
        throw_runtime(env, err.data());
        return nullptr;
    }
    jstring out = env->NewStringUTF(ep);
    sd_free_string(ep);
    return out;
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_dropUpload(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint server_port,
    jstring username,
    jstring password,
    jstring drop_id,
    jstring pin,
    jstring file_path,
    jint ttl_seconds,
    jboolean burn_after_download) {
    JStringUtf sh(env, server_host);
    JStringUtf u(env, username);
    JStringUtf pw(env, password);
    JStringUtf id(env, drop_id);
    JStringUtf p(env, pin);
    JStringUtf f(env, file_path);
    std::array<char, 512> err{};
    const int rc = sd_drop_upload(
        sh.c_str(),
        static_cast<uint16_t>(server_port),
        u.c_str(),
        pw.c_str(),
        id.c_str(),
        p.c_str(),
        f.c_str(),
        static_cast<uint32_t>(ttl_seconds),
        burn_after_download ? 1 : 0,
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT void JNICALL
Java_com_securedrop_core_SecureDropJni_dropFetch(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint server_port,
    jstring drop_id,
    jstring pin,
    jstring output_path) {
    JStringUtf sh(env, server_host);
    JStringUtf id(env, drop_id);
    JStringUtf p(env, pin);
    JStringUtf o(env, output_path);
    std::array<char, 512> err{};
    const int rc = sd_drop_fetch(
        sh.c_str(),
        static_cast<uint16_t>(server_port),
        id.c_str(),
        p.c_str(),
        o.c_str(),
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (rc != 0) {
        throw_runtime(env, err.data());
    }
}

JNIEXPORT jstring JNICALL
Java_com_securedrop_core_SecureDropJni_historyQuery(
    JNIEnv* env,
    jobject,
    jstring server_host,
    jint server_port,
    jstring username,
    jstring password) {
    JStringUtf sh(env, server_host);
    JStringUtf u(env, username);
    JStringUtf pw(env, password);
    std::array<char, 512> err{};
    char* json = sd_history_query(
        sh.c_str(),
        static_cast<uint16_t>(server_port),
        u.c_str(),
        pw.c_str(),
        err.data(),
        static_cast<uint32_t>(err.size()));
    if (!json) {
        throw_runtime(env, err.data());
        return nullptr;
    }
    jstring out = env->NewStringUTF(json);
    sd_free_string(json);
    return out;
}

} // extern "C"
