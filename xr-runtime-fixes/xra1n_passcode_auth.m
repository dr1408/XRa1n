/*
 * Preferences-only compatibility fallback for the SEP-less XR boot.
 *
 * Passcode setup asks LocalAuthentication to evaluate private policy 1026
 * (BiometricRatchetAuthentication).  On the measured iPhone11,8 22H374
 * boot, ACM cannot provide that SEP proof and returns -3.  Preserve Apple's
 * evaluation first and replace only that exact result.  This is deliberately
 * separate from l8localauth (nehelper/VPN) and xra1n-coreauth (ratchet-state
 * parsing in coreauthd).
 *
 * This fallback only reaches the passcode UI.  It does not emulate AKS or
 * claim that the later keybag/passcode write will succeed.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <mach-o/loader.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    kBiometricRatchetAuthenticationPolicy = 1026,
    kACMNoCredential = -3,
};

static NSString *const kLocalAuthenticationDomain =
    @"com.apple.LocalAuthentication";
static NSString *const kPasscodeChangeIdentifier =
    @"com.apple.LocalAuthentication.passcode.change";
static const char *kMarker = "/private/var/jb/.xra1n-passcode-fallback";

typedef void (^PolicyReply)(id result, NSError *error);
typedef void (*EvaluatePolicyIMP)(id, SEL, NSInteger, NSDictionary *,
                                  PolicyReply);

static EvaluatePolicyIMP gOriginalEvaluatePolicy;
static atomic_bool gInstalled;

static BOOL is_preferences(void)
{
    const char *program = getprogname();
    return program != NULL && strcmp(program, "Preferences") == 0;
}

static BOOL marker_enabled(void)
{
    struct stat status;
    if (lstat(kMarker, &status) != 0) return NO;
    return S_ISREG(status.st_mode) && status.st_uid == 0 &&
           (status.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static BOOL is_passcode_change_options(NSDictionary *options)
{
    if (![options isKindOfClass:[NSDictionary class]]) return NO;
    id identifier = options[@1066];
    return [identifier isKindOfClass:[NSString class]] &&
           [(NSString *)identifier isEqualToString:kPasscodeChangeIdentifier];
}

static BOOL is_expected_ratchet_failure(NSError *error)
{
    if (error == nil || error.code != -1000 ||
        ![error.domain isEqualToString:kLocalAuthenticationDomain]) {
        return NO;
    }

    id value = error.userInfo[NSDebugDescriptionErrorKey];
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *detail = (NSString *)value;
    if (![detail containsString:@"BiometricRatchetAuthentication"] ||
        ![detail containsString:@"ACM verification"]) {
        return NO;
    }

    NSRange marker = [detail rangeOfString:@"failed: "];
    if (marker.location == NSNotFound) return NO;
    NSScanner *scanner =
        [NSScanner scannerWithString:[detail substringFromIndex:NSMaxRange(marker)]];
    NSInteger status = 0;
    return [scanner scanInteger:&status] && status == kACMNoCredential;
}

static void xra1n_evaluatePolicy(id self, SEL command, NSInteger policy,
                                 NSDictionary *options, PolicyReply reply)
{
    if (reply == nil || !marker_enabled()) {
        gOriginalEvaluatePolicy(self, command, policy, options, reply);
        return;
    }

    gOriginalEvaluatePolicy(
        self, command, policy, options, ^(id result, NSError *error) {
            if (policy == kBiometricRatchetAuthenticationPolicy &&
                result == nil && is_passcode_change_options(options) &&
                is_expected_ratchet_failure(error)) {
                os_log_error(OS_LOG_DEFAULT,
                             "xra1n-passcode-auth: accepted measured policy "
                             "1026 ACM -3 fallback in pid %d",
                             getpid());
                reply(@{}, nil);
                return;
            }
            reply(result, error);
        });
}

static void encoding_letters(const char *encoding, char *output, size_t size)
{
    size_t length = 0;
    for (const char *cursor = encoding;
         cursor != NULL && *cursor != '\0' && length + 1 < size;
         cursor++) {
        if (*cursor < '0' || *cursor > '9') output[length++] = *cursor;
    }
    output[length] = '\0';
}

static void install_if_ready(void)
{
    if (!is_preferences() || atomic_load(&gInstalled)) return;
    Class context = objc_lookUpClass("LAContext");
    if (context == Nil) return;

    SEL selector = sel_registerName("evaluatePolicy:options:reply:");
    Method method = class_getInstanceMethod(context, selector);
    if (method == NULL || method_getNumberOfArguments(method) != 5) {
        os_log_error(OS_LOG_DEFAULT,
                     "xra1n-passcode-auth: policy method unavailable");
        return;
    }

    char types[80];
    encoding_letters(method_getTypeEncoding(method), types, sizeof(types));
    if (strcmp(types, "v@:q@@?") != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "xra1n-passcode-auth: unexpected policy method ABI "
                     "%{public}s; not hooked", types);
        return;
    }

    bool expected = false;
    if (!atomic_compare_exchange_strong(&gInstalled, &expected, true)) return;
    gOriginalEvaluatePolicy =
        (EvaluatePolicyIMP)method_getImplementation(method);
    if (gOriginalEvaluatePolicy == NULL) {
        atomic_store(&gInstalled, false);
        return;
    }
    method_setImplementation(method, (IMP)xra1n_evaluatePolicy);
    os_log_error(OS_LOG_DEFAULT,
                 "xra1n-passcode-auth: installed Preferences policy guard");
}

static BOOL is_localauth_image(const struct mach_header *header)
{
    if (header == NULL || header->magic != MH_MAGIC_64) return NO;
    const struct load_command *command =
        (const struct load_command *)((const char *)header +
                                     sizeof(struct mach_header_64));
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if (command->cmd == LC_ID_DYLIB) {
            const struct dylib_command *dylib =
                (const struct dylib_command *)command;
            const char *name =
                (const char *)command + dylib->dylib.name.offset;
            return strstr(name, "/LocalAuthentication.framework/") != NULL;
        }
        command = (const struct load_command *)((const char *)command +
                                                command->cmdsize);
    }
    return NO;
}

static void deferred_install(void *context)
{
    (void)context;
    @autoreleasepool { install_if_ready(); }
}

static void image_loaded(const struct mach_header *header)
{
    if (atomic_load(&gInstalled) || !is_localauth_image(header)) return;
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
                     NULL, deferred_install);
}

__attribute__((constructor))
static void install(void)
{
    if (!is_preferences()) return;
    os_log_error(OS_LOG_DEFAULT,
                 "xra1n-passcode-auth: loaded Preferences marker=%d pid=%d",
                 marker_enabled(), getpid());
    @autoreleasepool {
        install_if_ready();
        if (!atomic_load(&gInstalled)) objc_addLoadImageFunc(image_loaded);
    }
}
