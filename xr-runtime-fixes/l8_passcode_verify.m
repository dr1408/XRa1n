/*
 * Pure client-side verifier for the SpringBoard bridge.
 *
 * This is deliberately separate from l8_acmdaemon.m.  The daemon source also
 * contains ContextPluginACM/XPC hooks and process-local storage; loading that
 * code into SpringBoard would be the wrong ABI and would recreate the XPC
 * crash this port is avoiding.
 */
#import "l8_passcode_verify.h"
#import "l8_hooking.h"
#import "l8_acm_core.h"
#import <CoreFoundation/CoreFoundation.h>
#import <objc/message.h>
#import <os/log.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define L8_VERIFY_MAX_BLOB 1024
#define L8_ACM_PREFS_DOMAIN CFSTR("com.apple.coreauthd")
#define L8_ACM_PREFS_KEY CFSTR("L8ACMCredentialEnvelope")

static BOOL l8_verify_equal(const uint8_t *a, size_t alen,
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

static BOOL l8_verify_read_envelope(uint8_t out[L8_VERIFY_MAX_BLOB], size_t *length) {
    if (out == NULL || length == NULL) return NO;
    *length = 0;
    CFPropertyListRef value = CFPreferencesCopyAppValue(L8_ACM_PREFS_KEY,
                                                         L8_ACM_PREFS_DOMAIN);
    if (value == NULL || CFGetTypeID(value) != CFDataGetTypeID()) {
        if (value != NULL) CFRelease(value);
        return NO;
    }
    CFDataRef data = (CFDataRef)value;
    CFIndex count = CFDataGetLength(data);
    if (count <= 0 || (size_t)count > L8_VERIFY_MAX_BLOB) {
        CFRelease(data);
        return NO;
    }
    memcpy(out, CFDataGetBytePtr(data), (size_t)count);
    *length = (size_t)count;
    CFRelease(data);
    return YES;
}

static BOOL l8_verify_bytes_of(id object, const void **bytes, size_t *length) {
    if (bytes == NULL || length == NULL || object == nil) return NO;
    SEL bytesSelector = sel_registerName("bytes");
    SEL lengthSelector = sel_registerName("length");
    if (![object respondsToSelector:bytesSelector] ||
        ![object respondsToSelector:lengthSelector]) {
        return NO;
    }
    const void *value = ((const void *(*)(id, SEL))objc_msgSend)(object, bytesSelector);
    NSUInteger count = ((NSUInteger (*)(id, SEL))objc_msgSend)(object, lengthSelector);
    if (value == NULL || count == 0 || count > L8_VERIFY_MAX_BLOB) return NO;
    *bytes = value;
    *length = (size_t)count;
    return YES;
}

static BOOL l8_verify_input(id object, const void **bytes, size_t *length) {
    if (object == nil || bytes == NULL || length == NULL) return NO;

    SEL dataSelector = sel_registerName("data");
    if ([object respondsToSelector:dataSelector]) {
        id data = ((id (*)(id, SEL))objc_msgSend)(object, dataSelector);
        if (l8_verify_bytes_of(data, bytes, length)) return YES;
    }
    if (l8_verify_bytes_of(object, bytes, length)) return YES;

    SEL utf8Selector = sel_registerName("UTF8String");
    if ([object respondsToSelector:utf8Selector]) {
        const char *text = ((const char *(*)(id, SEL))objc_msgSend)(object, utf8Selector);
        if (text != NULL && text[0] != '\0') {
            size_t count = strlen(text);
            if (count <= L8_VERIFY_MAX_BLOB) {
                *bytes = text;
                *length = count;
                return YES;
            }
        }
    }
    return NO;
}

L8PasscodeVerifyResult l8_passcode_verify_object(id passcode, NSError **error) {
    if (error != NULL) *error = nil;
    BOOL marker = l8_marker_enabled();
    BOOL state = l8_passcode_state_on();
    if (!marker || !state || passcode == nil) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: verifier unavailable marker=%d state=%d input=%d pid=%d",
                     marker ? 1 : 0, state ? 1 : 0, passcode != nil ? 1 : 0, getpid());
        return L8PasscodeVerifyUnavailable;
    }

    const void *input = NULL;
    size_t inputLength = 0;
    if (!l8_verify_input(passcode, &input, &inputLength)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: verifier input unavailable pid=%d", getpid());
        return L8PasscodeVerifyUnavailable;
    }

    uint8_t envelope[L8_VERIFY_MAX_BLOB];
    size_t envelopeLength = 0;
    if (!l8_verify_read_envelope(envelope, &envelopeLength)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: verifier envelope unavailable inputLength=%zu pid=%d",
                     inputLength, getpid());
        return L8PasscodeVerifyUnavailable;
    }

    uint8_t *plain = NULL;
    size_t plainLength = 0;
    int decodeResult = l8_acm_software_decode(envelope, envelopeLength,
                                               &plain, &plainLength);
    BOOL accepted = decodeResult == 0 && plain != NULL &&
                    l8_verify_equal((const uint8_t *)input, inputLength,
                                    plain, plainLength);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: verifier route=software inputLength=%zu "
                 "envelopeLength=%zu decodeResult=%d result=%{public}s pid=%d",
                 inputLength, envelopeLength, decodeResult,
                 accepted ? "accepted" : "rejected", getpid());
    if (plain != NULL) {
        memset(plain, 0, plainLength);
        free(plain);
    }
    memset(envelope, 0, sizeof envelope);

    if (accepted) return L8PasscodeVerifyAccepted;
    if (error != NULL) *error = l8_make_lac_error(-1, @"Software passcode rejected");
    return L8PasscodeVerifyRejected;
}
