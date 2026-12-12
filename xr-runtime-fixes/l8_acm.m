/*
 * l8_acm - the software credential crypto section of l8localauth.
 *
 * The previous implementation assumed that passcode credential crypto
 * funnels through two class methods on
 * LACACMHelper (LocalAuthenticationCore), each a thin two-phase wrapper over
 * the ACM C API (decoded 24B119):
 *   +encodeData:seed:externalizedContext:error:  -> ACMEncryptDataEx
 *   +decodeData:seed:externalizedContext:error:  -> ACMDecryptDataEx
 * The corrected XR 22H390 binaries do not contain those class methods or the
 * old LAClient seed selector. The software codec remains a standalone,
 * testable helper for the client-side framework path. On XR, the proven
 * daemon-side ContextPluginACM ABI is the bridge: l8_acmdaemon uses the same
 * codec for the persistent type -9 verifier and unwraps only at credential
 * read-back. We do not install the absent iOS-27 class-method selectors.
 *
 * Everything above this layer (LACContextCredentialCoder, LAContext
 * _encodeCredential/_decodeCredential, LACS, LAPSPasscode, Settings' flows)
 * keep their stock ABI; the XR daemon bridge replaces only the SEP-bound
 * verification result when the software verifier is available.
 *
 * Master key: 32 bytes at /var/mobile/Library/l8acm.master (0600, created
 * from SecRandomCopyBytes by the first process that needs it). Settings and
 * SpringBoard run as mobile and can create it; root daemons read it fine.
 * A daemon sandbox that denies the read logs clearly and forwards to the
 * original (which fails -3 as it would have). The usual stance applies:
 * software keys protect nothing against the device operator.
 *
 * Class methods swizzle through class_getClassMethod (the metaclass-owned
 * Method); the helpers take the Method directly so instance and class hooks
 * share one code path.
 */
#import "l8_hooking.h"
#import "l8_acm_core.h"
#import <CommonCrypto/CommonCrypto.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <fcntl.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef LITER8_ACM_MASTER
#define LITER8_ACM_MASTER "/var/mobile/Library/l8acm.master"
#endif

#define L8_ACM_PREFS_DOMAIN CFSTR("com.apple.coreauthd")
#define L8_ACM_MASTER_PREFS_KEY CFSTR("L8ACMMasterKey")

static IMP gOriginalEncode;
static IMP gOriginalDecode;
static IMP gOriginalSeedWithReply;
static uint8_t gMasterKey[L8_ACM_MASTER_LEN];
static BOOL gMasterLoaded = NO;
static BOOL l8_acm_load_master(void);

/* Preferences is the permitted handoff between the client and coreauthd.
 * The client remains the sole master creator; it publishes the same 32-byte
 * key after loading/creating it so the daemon does not need direct access to
 * /var/mobile/Library under its sandbox. */
static BOOL l8_acm_publish_master_preferences(void) {
    if (!gMasterLoaded) return NO;
    CFDataRef key = CFDataCreate(kCFAllocatorDefault, gMasterKey,
                                 L8_ACM_MASTER_LEN);
    if (key == NULL) return NO;
    CFPreferencesSetAppValue(L8_ACM_MASTER_PREFS_KEY, key, L8_ACM_PREFS_DOMAIN);
    Boolean synced = CFPreferencesAppSynchronize(L8_ACM_PREFS_DOMAIN);
    CFRelease(key);
    os_log_error(OS_LOG_DEFAULT,
                 "l8acm: client master preference publish=%{public}s length=%d pid=%d",
                 synced ? "ok" : "failed", L8_ACM_MASTER_LEN, getpid());
    return synced == true;
}

/* The credential-encoding seed comes over a synchronous XPC to coreauthd,
 * which derives it from the SEP-bound ACM context. The reply payload carries
 * a malformed object on this boot and the autorelease pop of the XPC
 * transaction SIGSEGVs the caller (measured: crash right after the encode
 * succeeded). Serving the seed locally keeps the reply pool clean, and a
 * deterministic derivation keeps encode/decode HKDF-consistent. The reply
 * block is ^(NSData *seed, NSError *error). */
static void l8_acm_seedWithReply(id self, SEL sel, id reply) {
    if (!l8_marker_enabled() || !l8_acm_load_master()) {
        ((void (*)(id, SEL, id))gOriginalSeedWithReply)(self, sel, reply);
        return;
    }
    uint8_t seed[32];
    CC_SHA256(gMasterKey, L8_ACM_MASTER_LEN, seed);
    /* Autoreleased factory object, never explicitly released: the ARC machinery
     * across the reply block owns the lifetime, and an explicit release here
     * over-releases once the pool also drains its reference (measured: delayed
     * SIGSEGV in AutoreleasePoolPage::releaseUntil on the freed chunk). */
    id seedData = [NSData dataWithBytes:seed length:sizeof seed];
    memset(seed, 0, sizeof seed);
    os_log_error(OS_LOG_DEFAULT, "l8acm: serving deterministic encoding seed (pid %d)",
                 getpid());
    if (reply != nil) {
        ((void (^)(id, id))reply)(seedData, nil);
    }
}

/* The master key loads once per process. A failed load is remembered as an
 * empty key so every call takes the same forward path instead of retrying
 * the filesystem per credential. */

static BOOL l8_acm_read_random(uint8_t out[L8_ACM_MASTER_LEN]) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NO;
    BOOL ok = YES;
    size_t got = 0;
    while (got < L8_ACM_MASTER_LEN) {
        ssize_t n = read(fd, out + got, L8_ACM_MASTER_LEN - got);
        if (n <= 0) {
            ok = NO;
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    return ok;
}

static void l8_acm_load_master_once(void) {
    CFPropertyListRef pref = CFPreferencesCopyAppValue(L8_ACM_MASTER_PREFS_KEY,
                                                        L8_ACM_PREFS_DOMAIN);
    if (pref != NULL && CFGetTypeID(pref) == CFDataGetTypeID()) {
        CFDataRef key = (CFDataRef)pref;
        if (CFDataGetLength(key) == L8_ACM_MASTER_LEN) {
            memcpy(gMasterKey, CFDataGetBytePtr(key), L8_ACM_MASTER_LEN);
            gMasterLoaded = YES;
            CFRelease(pref);
            os_log_error(OS_LOG_DEFAULT,
                         "l8acm: master source=preferences length=%d pid=%d",
                         L8_ACM_MASTER_LEN, getpid());
            return;
        }
    }
    if (pref != NULL) CFRelease(pref);

    int fd = open(LITER8_ACM_MASTER, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t got = 0;
        while (got < L8_ACM_MASTER_LEN) {
            ssize_t n = read(fd, gMasterKey + got, (size_t)(L8_ACM_MASTER_LEN - got));
            if (n <= 0) break;
            got += n;
        }
        close(fd);
        if (got == L8_ACM_MASTER_LEN) {
            gMasterLoaded = YES;
            os_log_error(OS_LOG_DEFAULT,
                         "l8acm: master source=file length=%d pid=%d",
                         L8_ACM_MASTER_LEN, getpid());
            return;
        }
        memset(gMasterKey, 0, sizeof gMasterKey);
        os_log_error(OS_LOG_DEFAULT,
                     "l8acm: master key at %{public}s short-read (%zd), forwarding to ACM",
                     LITER8_ACM_MASTER, got);
        return;
    }
    /* Create it: exclusive, private, filled from the system RNG, and
     * published by rename so the path never exists half-written. The write
     * goes to <master>.new; a racing creator loses the O_EXCL race on that
     * temp path and then waits briefly for the winner's rename to land
     * rather than giving up - this whole function runs under pthread_once,
     * so "come back later" would permanently disable software crypto in
     * this process. */
    const char *temp = LITER8_ACM_MASTER ".new";
    fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        BOOL ok = l8_acm_read_random(gMasterKey);
        if (ok) {
            size_t put = 0;
            while (put < L8_ACM_MASTER_LEN) {
                ssize_t n = write(fd, gMasterKey + put, L8_ACM_MASTER_LEN - put);
                if (n <= 0) { ok = NO; break; }
                put += (size_t)n;
            }
        }
        if (ok) fsync(fd);
        close(fd);
        if (ok && rename(temp, LITER8_ACM_MASTER) == 0) {
            gMasterLoaded = YES;
            os_log_error(OS_LOG_DEFAULT, "l8acm: created master key %{public}s",
                         LITER8_ACM_MASTER);
            return;
        }
        unlink(temp);
        if (!ok) {
            memset(gMasterKey, 0, sizeof gMasterKey);
            os_log_error(OS_LOG_DEFAULT,
                         "l8acm: could not write %{public}s, forwarding to ACM", temp);
            return;
        }
        /* The rename failed (a concurrent creator won the publish); fall
         * through to the retry read below, which picks up their key. */
        memset(gMasterKey, 0, sizeof gMasterKey);
    } else if (errno != EEXIST) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8acm: cannot read or create %{public}s (%{public}i), forwarding to ACM",
                     LITER8_ACM_MASTER, errno);
        return;
    }
    /* Lost the creation race: the winner is between open() and rename().
     * Bounded wait for the published file, then a fresh full read. */
    for (int attempt = 0; attempt < 100; attempt++) {
        fd = open(LITER8_ACM_MASTER, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t got = 0;
            while (got < L8_ACM_MASTER_LEN) {
                ssize_t n = read(fd, gMasterKey + got, (size_t)(L8_ACM_MASTER_LEN - got));
                if (n <= 0) break;
                got += n;
            }
            close(fd);
            if (got == L8_ACM_MASTER_LEN) {
                gMasterLoaded = YES;
                return;
            }
        }
        usleep(10000); /* 10 ms; the publish is microseconds away */
    }
    memset(gMasterKey, 0, sizeof gMasterKey);
    os_log_error(OS_LOG_DEFAULT,
                 "l8acm: %{public}s never appeared after the creation race, forwarding to ACM",
                 LITER8_ACM_MASTER);
}

static BOOL l8_acm_load_master(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, l8_acm_load_master_once);
    return gMasterLoaded;
}

BOOL l8_acm_ensure_master(void) {
    if (!l8_marker_enabled()) return NO;
    BOOL ok = l8_acm_load_master();
    if (ok) l8_acm_publish_master_preferences();
    os_log_error(OS_LOG_DEFAULT,
                 "l8acm: client master readiness=%{public}s path=%{public}s pid=%d",
                 ok ? "ready" : "failed", LITER8_ACM_MASTER, getpid());
    return ok;
}

/* Fixed domain for the daemon's passcode verifier.  It is deliberately
 * different from the framework seed/context path: this is a local verifier,
 * not an attempt to impersonate an Apple/SEP ACM context. */
static const uint8_t kL8SoftwarePasscodeSeed[] = "xra1n-acm-passcode-v1";
static const uint8_t kL8SoftwarePasscodeContext[] = "passcode";

int l8_acm_software_encode(const void *data, size_t data_len,
                           uint8_t **out, size_t *out_len) {
    if (!l8_marker_enabled() || !l8_acm_load_master()) return -4;
    return l8_acm_core_encode(gMasterKey,
                              kL8SoftwarePasscodeSeed,
                              sizeof(kL8SoftwarePasscodeSeed) - 1,
                              kL8SoftwarePasscodeContext,
                              sizeof(kL8SoftwarePasscodeContext) - 1,
                              data, data_len, out, out_len);
}

int l8_acm_software_decode(const void *blob, size_t blob_len,
                           uint8_t **out, size_t *out_len) {
    if (!l8_marker_enabled() || !l8_acm_load_master()) return -4;
    return l8_acm_core_decode(gMasterKey,
                              kL8SoftwarePasscodeSeed,
                              sizeof(kL8SoftwarePasscodeSeed) - 1,
                              kL8SoftwarePasscodeContext,
                              sizeof(kL8SoftwarePasscodeContext) - 1,
                              blob, blob_len, out, out_len);
}

/* The inputs and outputs are NSData/LACSecureData-shaped (the stock methods
 * call bytes/length on the inputs and build the output with
 * +[LACSecureData secureDataWithBytes:length:]). Access stays behind
 * objc_msgSend casts: nothing here links LocalAuthenticationCore. */
static BOOL l8_acm_bytes_of(id data, const void **bytes, size_t *len) {
    if (data == nil) {
        *bytes = NULL;
        *len = 0;
        return YES;
    }
    *bytes = ((const void *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
    *len = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
    return YES;
}

static id l8_acm_secure_data(const void *bytes, size_t len) {
    Class secureData = NSClassFromString(@"LACSecureData");
    if (secureData == Nil) return nil;
    id result = ((id (*)(id, SEL, const void *, unsigned long))objc_msgSend)(
        (id)secureData, sel_registerName("secureDataWithBytes:length:"), bytes,
        (unsigned long)len);
    /* The class factory already returns autoreleased: releasing here (MRC
     * habit) over-releases by one, and the blob frees while still queued in
     * the caller's autorelease pool — measured as two stale pool entries and
     * the deferred releaseUntil crash. Return it untouched. */
    return result;
}

static id l8_acm_encode(id self, SEL sel, id data, id seed, id ctx, id *error) {
    if (!l8_marker_enabled() || !l8_acm_load_master()) {
        return ((id (*)(id, SEL, id, id, id, id *))gOriginalEncode)(self, sel, data, seed, ctx,
                                                                    error);
    }
    const void *dataBytes, *seedBytes, *ctxBytes;
    size_t dataLen, seedLen, ctxLen;
    l8_acm_bytes_of(data, &dataBytes, &dataLen);
    l8_acm_bytes_of(seed, &seedBytes, &seedLen);
    l8_acm_bytes_of(ctx, &ctxBytes, &ctxLen);

    uint8_t *blob = NULL;
    size_t blobLen = 0;
    int rc = l8_acm_core_encode(gMasterKey, seedBytes, seedLen, ctxBytes, ctxLen, dataBytes,
                                dataLen, &blob, &blobLen);
    if (rc != 0) {
        os_log_error(OS_LOG_DEFAULT, "l8acm: encode failed rc=%d (pid %d)", rc, getpid());
        if (error != NULL) {
            *error = l8_make_lac_error(-1000, @"l8acm: encode failed");
        }
        return nil;
    }
    os_log_error(OS_LOG_DEFAULT, "l8acm: encoded %zu bytes -> %zu-byte blob (pid %d)", dataLen,
                 blobLen, getpid());
    id result = l8_acm_secure_data(blob, blobLen);
    memset(blob, 0, blobLen);
    free(blob);
    return result;
}

static id l8_acm_decode(id self, SEL sel, id blobObj, id seed, id ctx, id *error) {
    /* A blob that is not ours belongs to the real ACM (a pre-Liter8
     * credential, or another process that ran with the marker off): forward
     * and let the original answer. */
    const void *blobBytes;
    size_t blobLen;
    l8_acm_bytes_of(blobObj, &blobBytes, &blobLen);
    if (!l8_marker_enabled() || !l8_acm_core_is_our_blob(blobBytes, blobLen)) {
        return ((id (*)(id, SEL, id, id, id, id *))gOriginalDecode)(self, sel, blobObj, seed, ctx,
                                                                    error);
    }
    if (!l8_acm_load_master()) {
        return ((id (*)(id, SEL, id, id, id, id *))gOriginalDecode)(self, sel, blobObj, seed, ctx,
                                                                    error);
    }
    const void *seedBytes, *ctxBytes;
    size_t seedLen, ctxLen;
    l8_acm_bytes_of(seed, &seedBytes, &seedLen);
    l8_acm_bytes_of(ctx, &ctxBytes, &ctxLen);

    uint8_t *plain = NULL;
    size_t plainLen = 0;
    int rc = l8_acm_core_decode(gMasterKey, seedBytes, seedLen, ctxBytes, ctxLen, blobBytes,
                                blobLen, &plain, &plainLen);
    if (rc == -2) {
        return ((id (*)(id, SEL, id, id, id, id *))gOriginalDecode)(self, sel, blobObj, seed, ctx,
                                                                    error);
    }
    if (rc == -3) {
        /* The blob is ours but the (seed, ctx) binding failed - the daemon
         * side decodes with the seed its own context carries, which is not
         * the client's encoding seed (its fetch goes to the real kernel and
         * the contexts differ across processes). Retry master-only: the tag
         * still authenticates the ciphertext, only the cross-process binding
         * is dropped. Mirrors the stock -7 mapping on a genuine mismatch. */
        rc = l8_acm_core_decode(gMasterKey, NULL, 0, NULL, 0, blobBytes, blobLen, &plain,
                                &plainLen);
        if (rc == -3) {
            os_log_error(OS_LOG_DEFAULT, "l8acm: decode refused (tag mismatch, pid %d)",
                         getpid());
            if (error != NULL) *error = l8_make_lac_error(-1008, @"Not found.");
            return nil;
        }
    }
    if (rc != 0) {
        os_log_error(OS_LOG_DEFAULT, "l8acm: decode failed rc=%d (pid %d)", rc, getpid());
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: decode failed");
        return nil;
    }
    os_log_error(OS_LOG_DEFAULT, "l8acm: decoded %zu-byte blob -> %zu bytes (pid %d)", blobLen,
                 plainLen, getpid());
    id result = l8_acm_secure_data(plain, plainLen);
    memset(plain, 0, plainLen);
    free(plain);
    return result;
}

/* Type letters for both methods (offsets stripped), read from the live
 * runtime on 24B119: the return is an object, then self, SEL, data, seed,
 * context (objects) and the error out-pointer. */
static const char *const kAcmEncodings[] = {"@@:@@@^@"};

static atomic_bool gAcmDone = ATOMIC_VAR_INIT(false);

BOOL l8_acm_installed(void) {
    return atomic_load(&gAcmDone);
}

void l8_acm_install_if_ready(void) {
    if (atomic_load(&gAcmDone)) return;
    Class core = objc_lookUpClass("LACACMHelper");
    Class client = objc_lookUpClass("LAClient");
    if (core == Nil && client == Nil) return;
    atomic_store(&gAcmDone, true);
}
