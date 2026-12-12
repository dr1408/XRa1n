/*
 * l8_acmdaemon - the daemon-side credential read-back server (build 13g).
 *
 * The set-passcode flow's verify phase asks the daemon to read the
 * just-stored credential back: LAContext credentialOfType:-9 ->
 * -[ContextPluginACM credentialOfType:originator:reply:] -> ACM C calls
 * through the kernel user client, whose SEP-bound decrypt fails SEP-less
 * (measured: "returned (null) when attempting to decode credential" ->
 * PASSCODE_CHANGE_FAILED_TITLE). The kernel store itself is a plain
 * key-value store - SetData stored our blob verbatim and GetData returns it
 * verbatim - so the blob is intact; only the daemon's decrypt step dies.
 *
 * This section swizzles the two ObjC entry points around that C path:
 *  - setCredential:type:options:originator:reply: keeps a copy of the blob
 *    bytes it receives (keyed by credential type);
 *  - credentialOfType:originator:reply: serves the stored blob back as an
 *    XPC-safe NSData without touching the kernel or the C crypto.  The
 *    callback is on the daemon/XPC boundary; LACSecureData is an internal
 *    byte container and is not NSSecureCoding on XR.
 * The client then decodes the blob through its own hooked LACACMHelper
 * decode (l8_acm.m, with the master-only retry) - the full path stays in
 * shim-controlled software.
 *
 * Everything forwards untouched when the marker is off.
 */
#import "l8_hooking.h"
#import "l8_acm_core.h"
#import <CoreFoundation/CoreFoundation.h>
#import <os/log.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdatomic.h>
#import <fcntl.h>
#import <errno.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <limits.h>
#import <unistd.h>

#define L8_ACMD_MAX_BLOB 1024
#define L8_ACMD_TYPES 4

/* The credential envelope is best-effort. The state path matches Liter8's
 * proven same-boot implementation; the client-side change hook publishes it
 * because coreauthd may be denied the write by its sandbox. */
#define L8_ACM_PREFS_DOMAIN CFSTR("com.apple.coreauthd")
#define L8_ACM_PREFS_KEY    CFSTR("L8ACMCredentialEnvelope")

static pthread_mutex_t gStoreLock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    int live;
    long type;
    uint8_t bytes[L8_ACMD_MAX_BLOB];
    size_t len;
} gStored[L8_ACMD_TYPES];

static IMP gOriginalDaemonSetCredential;
static IMP gOriginalDaemonCredentialOfType;

static BOOL l8_acmdaemon_fetch(long type, uint8_t *out, size_t *outLen);
static const void *l8_acmdaemon_bytes_of(id data, size_t *len);

static atomic_bool gDaemonInstalled = ATOMIC_VAR_INIT(false);
static atomic_int gDaemonLastMask = ATOMIC_VAR_INIT(-1);

BOOL l8_acmdaemon_installed(void) {
    return atomic_load(&gDaemonInstalled);
}

void l8_acmdaemon_mark_state(void) {
    int fd = open(LITER8_PASSCODE_STATE, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) {
        fchmod(fd, 0600);
        close(fd);
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: state published path=%{public}s pid=%d",
                     LITER8_PASSCODE_STATE, getpid());
    } else {
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: state publish failed errno=%d path=%{public}s pid=%d",
                     errno, LITER8_PASSCODE_STATE, getpid());
    }
}

void l8_acmdaemon_clear_state(void) {
    if (unlink(LITER8_PASSCODE_STATE) == 0 || errno == ENOENT) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: state cleared path=%{public}s pid=%d",
                     LITER8_PASSCODE_STATE, getpid());
    } else {
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: state clear failed errno=%d path=%{public}s pid=%d",
                     errno, LITER8_PASSCODE_STATE, getpid());
    }
}

static BOOL l8_acmdaemon_write_prefs(const void *bytes, size_t len) {
    if (bytes == NULL || len == 0 || len > LONG_MAX) return NO;
    CFDataRef envelope = CFDataCreate(kCFAllocatorDefault, bytes, (CFIndex)len);
    if (envelope == NULL) return NO;
    CFPreferencesSetAppValue(L8_ACM_PREFS_KEY, envelope, L8_ACM_PREFS_DOMAIN);
    Boolean ok = CFPreferencesAppSynchronize(L8_ACM_PREFS_DOMAIN);
    CFRelease(envelope);
    os_log_error(OS_LOG_DEFAULT,
                 "l8acmdaemon: credential persist via CFPreferences result=%{public}s "
                 "sourceLength=%zu domain=com.apple.coreauthd pid=%d",
                 ok ? "ok" : "failed", len, getpid());
    return ok == true;
}

BOOL l8_acmdaemon_clear_credential(void) {
    CFPreferencesSetAppValue(L8_ACM_PREFS_KEY, NULL, L8_ACM_PREFS_DOMAIN);
    Boolean ok = CFPreferencesAppSynchronize(L8_ACM_PREFS_DOMAIN);
    os_log_error(OS_LOG_DEFAULT,
                 "l8acmdaemon: credential clear via CFPreferences result=%{public}s "
                 "domain=com.apple.coreauthd pid=%d",
                 ok ? "ok" : "failed", getpid());
    return ok == true;
}

static BOOL l8_acmdaemon_read_prefs(uint8_t *out, size_t cap, size_t *len) {
    if (out == NULL || len == NULL) return NO;
    CFPropertyListRef value = CFPreferencesCopyAppValue(L8_ACM_PREFS_KEY,
                                                         L8_ACM_PREFS_DOMAIN);
    if (value == NULL || CFGetTypeID(value) != CFDataGetTypeID()) {
        if (value != NULL) CFRelease(value);
        return NO;
    }
    CFDataRef data = (CFDataRef)value;
    CFIndex n = CFDataGetLength(data);
    if (n <= 0 || (size_t)n > cap) {
        CFRelease(data);
        return NO;
    }
    memcpy(out, CFDataGetBytePtr(data), (size_t)n);
    *len = (size_t)n;
    CFRelease(data);
    return YES;
}

static BOOL l8_acmdaemon_equal(const uint8_t *a, size_t alen,
                               const uint8_t *b, size_t blen) {
    size_t max = alen > blen ? alen : blen;
    uint8_t diff = (uint8_t)(alen ^ blen);
    for (size_t i = 0; i < max; i++) {
        uint8_t av = i < alen ? a[i] : 0;
        uint8_t bv = i < blen ? b[i] : 0;
        diff |= (uint8_t)(av ^ bv);
    }
    return diff == 0;
}

static BOOL l8_acmdaemon_verify_passcode(const void *bytes, size_t len,
                                         int *result) {
    uint8_t blob[L8_ACMD_MAX_BLOB];
    size_t blobLen = 0;
    BOOL persisted = l8_acmdaemon_read_prefs(blob, sizeof(blob), &blobLen);
    if (!persisted) {
        BOOL found = l8_acmdaemon_fetch(-9, blob, &blobLen);
        if (!found) return NO;
        /* Before the first successful publish, the process-local copy is the
         * exact XR credential bytes received by type -9.  Use it only for the
         * current daemon transaction; future processes require the envelope. */
        *result = l8_acmdaemon_equal((const uint8_t *)bytes, len, blob, blobLen) ? 0 : -1;
        return YES;
    }
    uint8_t *plain = NULL;
    size_t plainLen = 0;
    int rc = l8_acm_software_decode(blob, blobLen, &plain, &plainLen);
    if (rc != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: software verifier decode failed rc=%d blobLength=%zu",
                     rc, blobLen);
        return NO;
    }
    *result = l8_acmdaemon_equal((const uint8_t *)bytes, len, plain, plainLen) ? 0 : -1;
    memset(plain, 0, plainLen);
    free(plain);
    return YES;
}

BOOL l8_acmdaemon_verify_passcode_object(id passcode, id *result) {
    if (result != NULL) *result = nil;
    if (!l8_marker_enabled() || passcode == nil || result == NULL) return NO;

    const char *className = class_getName(object_getClass(passcode));
    SEL dataSelector = sel_registerName("data");
    size_t len = 0;
    const void *bytes = NULL;
    if ([passcode respondsToSelector:dataSelector]) {
        id data = ((id (*)(id, SEL))objc_msgSend)(passcode, dataSelector);
        bytes = l8_acmdaemon_bytes_of(data, &len);
    } else {
        SEL bytesSelector = sel_registerName("bytes");
        SEL utf8Selector = sel_registerName("UTF8String");
        SEL lengthSelector = sel_registerName("length");
        /* The live XR adapter passes an NSData object directly. Treat it as
         * the verifier input when its bytes/length ABI is present. */
        if ([passcode respondsToSelector:bytesSelector] &&
            [passcode respondsToSelector:lengthSelector]) {
            bytes = l8_acmdaemon_bytes_of(passcode, &len);
            os_log_error(OS_LOG_DEFAULT,
                         "l8diag: software verify input class=%{public}s "
                         "object-bytes=1 sourceLength=%zu pid=%d",
                         className, len, getpid());
        } else if ([passcode respondsToSelector:utf8Selector] &&
                   [passcode respondsToSelector:lengthSelector]) {
            /* NSString-like fallback. Do not guess at private fields or log
             * the entered value. */
            const char *text = ((const char *(*)(id, SEL))objc_msgSend)(passcode,
                                                                         utf8Selector);
            NSUInteger count = ((NSUInteger (*)(id, SEL))objc_msgSend)(passcode,
                                                                         lengthSelector);
            if (text != NULL && count > 0) {
                bytes = text;
                len = strlen(text);
            }
            os_log_error(OS_LOG_DEFAULT,
                         "l8diag: software verify input class=%{public}s data-selector=0 "
                         "string-selector=1 sourceLength=%zu pid=%d",
                         className, len, getpid());
        } else {
            os_log_error(OS_LOG_DEFAULT,
                         "l8diag: software verify unavailable class=%{public}s "
                         "data-selector=0 string-selector=0 pid=%d",
                         className, getpid());
        }
    }
    if (bytes == NULL || len == 0 || len > L8_ACMD_MAX_BLOB) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8diag: software verify unavailable sourceLength=%zu pid=%d", len,
                     getpid());
        return NO;
    }

    int verifyResult = -2;
    BOOL handled = l8_acmdaemon_verify_passcode(bytes, len, &verifyResult);
    os_log_error(OS_LOG_DEFAULT,
                 "l8diag: passcode verification route=software sourceLength=%zu "
                 "result=%d handled=%d pid=%d",
                 len, handled ? verifyResult : -2, handled ? 1 : 0, getpid());
    if (!handled) return NO;
    if (verifyResult == 0) return YES;

    *result = l8_make_lac_error(-1, @"Software passcode rejected");
    return YES;
}

/* credentialOfType:-9 is a client read-back operation.  The client still
 * expects the credential bytes, not our private L8CM envelope, so unwrap the
 * persisted verifier only at this boundary. */
static BOOL l8_acmdaemon_plain_credential(uint8_t *out, size_t cap, size_t *len) {
    uint8_t blob[L8_ACMD_MAX_BLOB];
    size_t blobLen = 0;
    if (l8_acmdaemon_read_prefs(blob, sizeof(blob), &blobLen)) {
        uint8_t *plain = NULL;
        size_t plainLen = 0;
        int rc = l8_acm_software_decode(blob, blobLen, &plain, &plainLen);
        if (rc == 0 && plainLen <= cap) {
            memcpy(out, plain, plainLen);
            *len = plainLen;
            memset(plain, 0, plainLen);
            free(plain);
            return YES;
        }
        if (plain != NULL) {
            memset(plain, 0, plainLen);
            free(plain);
        }
    }
    return l8_acmdaemon_fetch(-9, out, len);
}

static void l8_acmdaemon_store(long type, const void *bytes, size_t len) {
    if (bytes == NULL || len == 0 || len > L8_ACMD_MAX_BLOB) return;
    pthread_mutex_lock(&gStoreLock);
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (gStored[i].live && gStored[i].type == type) {
            memcpy(gStored[i].bytes, bytes, len);
            gStored[i].len = len;
            pthread_mutex_unlock(&gStoreLock);
            return;
        }
    }
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (!gStored[i].live) {
            gStored[i].live = 1;
            gStored[i].type = type;
            memcpy(gStored[i].bytes, bytes, len);
            gStored[i].len = len;
            break;
        }
    }
    pthread_mutex_unlock(&gStoreLock);
}

static BOOL l8_acmdaemon_fetch(long type, uint8_t *out, size_t *outLen) {
    pthread_mutex_lock(&gStoreLock);
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (gStored[i].live && gStored[i].type == type) {
            memcpy(out, gStored[i].bytes, gStored[i].len);
            *outLen = gStored[i].len;
            pthread_mutex_unlock(&gStoreLock);
            return YES;
        }
    }
    pthread_mutex_unlock(&gStoreLock);
    return NO;
}

/* Same byte accessors as the client section: the credential data object is
 * the LACSecureData-shaped externalization, bytes + length by msgSend. */
static const void *l8_acmdaemon_bytes_of(id data, size_t *len) {
    if (data == nil) {
        *len = 0;
        return NULL;
    }
    const void *bytes = ((const void *(*)(id, SEL))objc_msgSend)(
        data, sel_registerName("bytes"));
    *len = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(data,
                                                              sel_registerName("length"));
    return bytes;
}

static id l8_acmdaemon_xpc_data(const void *bytes, size_t len) {
    Class nsData = NSClassFromString(@"NSData");
    if (nsData == Nil) return nil;
    /* This object crosses the ContextPluginACM reply block and can therefore
     * be encoded by XR's NSXPC encoder.  LACSecureData has bytes/length but
     * does not implement NSSecureCoding in the corrected XR image; returning
     * it here caused the measured "does not conform to NSSecureCoding"
     * exception and coreauthd termination.  NSData's factory is autoreleased
     * and is retained by the reply/XPC transaction. */
    return ((id (*)(id, SEL, const void *, unsigned long))objc_msgSend)(
        (id)nsData, sel_registerName("dataWithBytes:length:"), bytes,
        (unsigned long)len);
}

/* v56@0:8@16q24@32@40@?48 */
static void l8_daemon_setCredential(id self, SEL sel, id data, long type, id options,
                                    id originator, id reply) {
    size_t len = 0;
    const void *bytes = l8_acmdaemon_bytes_of(data, &len);
    /* ModuleACM type -1 is AKS passcode verification, not credential blob
     * insertion. Do not mark a failed verification as stored passcode state. */
    if (l8_marker_enabled() && type == -1 && bytes != NULL && len > 0) {
        int verifyResult = -1;
        BOOL haveVerifier = l8_acmdaemon_verify_passcode(bytes, len, &verifyResult);
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: operation=passcode-verification type=-1 "
                     "sourceLength=%zu verifier=%{public}s result=%d pid=%d", len,
                     haveVerifier ? "software" : "unavailable", haveVerifier ? verifyResult : -2,
                     getpid());
        if (haveVerifier && reply != nil) {
            if (verifyResult == 0) {
                ((void (^)(id, id))reply)(@{ @"Result": @YES }, nil);
            } else {
                NSError *error = l8_make_lac_error(-1, @"Password rejected");
                ((void (^)(id, id))reply)(nil, error);
            }
            return;
        }
        /* No stored verifier is not a successful verification. Forwarding is
         * retained only for migration/marker-off compatibility. */
    } else if (l8_marker_enabled() && type == -9 && bytes != NULL && len > 0) {
        /* Keep the client-visible read-back in the XR credential shape.  The
         * persisted copy is the authenticated L8CM envelope; plaintext only
         * exists briefly in this process and is never logged. */
        l8_acmdaemon_store(type, bytes, len);
        uint8_t *encoded = NULL;
        size_t encodedLen = 0;
        int rc = l8_acm_software_encode(bytes, len, &encoded, &encodedLen);
        if (rc == 0 && encodedLen <= L8_ACMD_MAX_BLOB) {
            BOOL persisted = l8_acmdaemon_write_prefs(encoded, encodedLen);
            /* The client owns the passcode-state marker.  coreauthd is
             * sandboxed from /var/mobile/Library and must only persist the
             * credential envelope through its authorized preferences domain. */
            os_log_error(OS_LOG_DEFAULT,
                         "l8acmdaemon: operation=passcode-store type=-9 "
                         "sourceLength=%zu destinationLength=%zu result=0 persist=%{public}s pid=%d",
                         len, encodedLen, persisted ? "ok" : "failed", getpid());
            memset(encoded, 0, encodedLen);
            free(encoded);
        } else {
            os_log_error(OS_LOG_DEFAULT,
                         "l8acmdaemon: operation=passcode-store type=-9 "
                         "sourceLength=%zu result=0 persist=memory-only "
                         "encodeResult=%d pid=%d",
                         len, rc, getpid());
        }
    } else if (l8_marker_enabled() && bytes != NULL && len > 0) {
        l8_acmdaemon_store(type, bytes, len);
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: stored %zu-byte blob for type %{public}ld (pid %d)", len,
                     type, getpid());
    }
    ((void (*)(id, SEL, id, long, id, id, id))gOriginalDaemonSetCredential)(
        self, sel, data, type, options, originator, reply);
}

/* v40@0:8q16@24@?32 */
static void l8_daemon_credentialOfType(id self, SEL sel, long type, id originator,
                                       id reply) {
    if (l8_marker_enabled()) {
        uint8_t blob[L8_ACMD_MAX_BLOB];
        size_t len = 0;
        BOOL found = (type == -9) ? l8_acmdaemon_plain_credential(blob, sizeof(blob), &len)
                                  : l8_acmdaemon_fetch(type, blob, &len);
        if (reply != nil && found) {
            id data = l8_acmdaemon_xpc_data(blob, len);
            if (data != nil) {
                os_log_error(OS_LOG_DEFAULT,
                             "l8acmdaemon: serving %zu-byte blob for type %{public}ld "
                             "replyClass=NSData xpcSafe=1 (pid %d)",
                             len, type, getpid());
                ((void (^)(id, id))reply)(data, nil);
                return;
            }
        }
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: no stored blob for type %{public}ld, forwarding (pid %d)",
                     type, getpid());
    }
    ((void (*)(id, SEL, long, id, id))gOriginalDaemonCredentialOfType)(self, sel, type,
                                                                       originator, reply);
}

void l8_acmdaemon_install_if_ready(void) {
    if (atomic_load(&gDaemonInstalled)) return;
    Class plugin = objc_lookUpClass("ContextPluginACM");
    if (plugin == Nil) return;
    static const char *const setEncodings[] = {"v@:@q@@@?"};
    static const char *const ofTypeEncodings[] = {"v@:q@@?"};
    int hooked = 0;
    hooked |= l8_swap_any(
        class_getInstanceMethod(plugin, sel_registerName("setCredential:type:options:"
                                                         "originator:reply:")),
        "ContextPluginACM setCredential:type:options:originator:reply:", 7,
        setEncodings, 1, (IMP)l8_daemon_setCredential,
        &gOriginalDaemonSetCredential) << 0;
    hooked |= l8_swap_any(class_getInstanceMethod(plugin,
                                                  sel_registerName("credentialOfType:"
                                                                   "originator:reply:")),
                          "ContextPluginACM credentialOfType:originator:reply:", 5,
                          ofTypeEncodings, 1, (IMP)l8_daemon_credentialOfType,
                          &gOriginalDaemonCredentialOfType) << 1;
    int previous = atomic_exchange(&gDaemonLastMask, hooked);
    if (previous != hooked || hooked != 0x3)
        os_log_error(OS_LOG_DEFAULT,
                     "l8acmdaemon: daemon blob store mask 0x%x required=0x3 "
                     "retry=%d pid=%d",
                     hooked, hooked != 0x3, getpid());
    if (hooked == 0x3) atomic_store(&gDaemonInstalled, true);
}
