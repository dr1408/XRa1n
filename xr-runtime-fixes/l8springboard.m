/*
 * XR SpringBoard lock-screen bridge.
 *
 * Marker/state absent -> all hooks call the original implementations.
 * Marker/state present -> the existing XR software verifier controls only
 * SpringBoard's process-local lock/auth state.  No kernel, keybagd, AKS, or
 * native LocalAuthentication ABI is modified.
 */
#import "l8_hooking.h"
#import "l8_passcode_verify.h"
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>

static IMP gOriginalUnlockWithOptions;
static IMP gOriginalUnlockWithPasscode;
static IMP gOriginalVerifyWithOptions;
static IMP gOriginalLockState;
static IMP gOriginalHasPasscodeSet;
static IMP gOriginalIsAuthenticated;
static IMP gOriginalIsAuthenticatedCached;
static IMP gOriginalLockUI;
static IMP gOriginalUnlockUI;
static IMP gOriginalAttemptUnlockWithPasscode;
static IMP gOriginalAttemptUnlockWithPasscodeMesa;
static IMP gOriginalPasscodeLockViewForStyle;
static IMP gOriginalPasscodeLockViewForStylePublic;
static IMP gOriginalLightPasscodeLockViewForStyle;

static atomic_bool gInstalled = ATOMIC_VAR_INIT(false);
static atomic_bool gUnlocked = ATOMIC_VAR_INIT(true);
static atomic_bool gInstallLogged = ATOMIC_VAR_INIT(false);

static const char *const kL8PasscodeTypePath =
    "/var/mobile/Library/l8acm.passcode-type";

static BOOL l8spring_enabled(void) {
    return l8_marker_enabled() && l8_passcode_state_on();
}

/*
 * SpringBoardUIServices' SBUIPasscodeLockViewFactory selects the concrete
 * lock-screen keyboard from a style integer:
 *
 *   0  fixed four-digit keypad
 *   1  fixed six-digit keypad
 *   2  long/custom numeric keypad
 *   3  full keyboard
 *
 * The type file is written by l8localauth after the native passcode type has
 * been validated.  Keep this bridge read-only and marker-gated: if the file
 * is absent, malformed, or the shim is disabled, the native style is passed
 * through unchanged.
 */
static BOOL l8spring_read_passcode_type(int64_t *identifier, uint64_t *length) {
    if (identifier == NULL || length == NULL) return NO;

    FILE *file = fopen(kL8PasscodeTypePath, "r");
    if (file == NULL) return NO;

    long long parsedIdentifier = -1;
    unsigned long long parsedLength = 0;
    char tail = 0;
    int fields = fscanf(file, " id=%lld len=%llu %c",
                        &parsedIdentifier, &parsedLength, &tail);
    fclose(file);

    if (fields != 2 || parsedIdentifier < 1 || parsedIdentifier > 4)
        return NO;
    if (parsedIdentifier == 1 && parsedLength != 4) return NO;
    if (parsedIdentifier == 2 && parsedLength != 6) return NO;
    /* LAPSPasscodeType uses UINT64_MAX for an open-ended custom length.
     * Custom numeric codes therefore must still select the long numeric
     * keypad even though their stored length is not finite. */
    if ((parsedIdentifier == 3 || parsedIdentifier == 4) &&
        parsedLength != ULLONG_MAX &&
        (parsedLength == 0 || parsedLength > 64)) return NO;

    *identifier = (int64_t)parsedIdentifier;
    *length = (uint64_t)parsedLength;
    return YES;
}

static int l8spring_style_for_passcode_type(int64_t identifier) {
    switch (identifier) {
        case 1: return 0; /* four-digit numeric */
        case 2: return 1; /* six-digit numeric */
        case 3: return 2; /* custom numeric / long numeric */
        case 4: return 3; /* custom alphanumeric / keyboard */
        default: return -1;
    }
}

static int l8spring_mapped_style(int nativeStyle, int64_t *identifier,
                                 uint64_t *length) {
    if (identifier == NULL || length == NULL || !l8spring_enabled() ||
        !l8spring_read_passcode_type(identifier, length)) return nativeStyle;

    int mapped = l8spring_style_for_passcode_type(*identifier);
    return mapped >= 0 ? mapped : nativeStyle;
}

static id l8_sb_passcodeLockViewForStyle(id self, SEL sel, int style,
                                         int lightStyle) {
    int64_t identifier = 0;
    uint64_t length = 0;
    int mappedStyle = l8spring_mapped_style(style, &identifier, &length);
    if (mappedStyle != style || (identifier != 0 && length != 0)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: passcode-view nativeStyle=%d "
                     "softwareStyle=%d id=%lld len=%llu light=%d pid=%d",
                     style, mappedStyle, (long long)identifier,
                     (unsigned long long)length, lightStyle, getpid());
    }

    return ((id (*)(id, SEL, int, int))gOriginalPasscodeLockViewForStyle)(
        self, sel, mappedStyle, lightStyle);
}

static id l8_sb_passcodeLockViewForStylePublic(id self, SEL sel, int style) {
    int64_t identifier = 0;
    uint64_t length = 0;
    int mappedStyle = l8spring_mapped_style(style, &identifier, &length);
    if (mappedStyle != style || (identifier != 0 && length != 0)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: passcode-view-public nativeStyle=%d "
                     "softwareStyle=%d id=%lld len=%llu pid=%d",
                     style, mappedStyle, (long long)identifier,
                     (unsigned long long)length, getpid());
    }
    return ((id (*)(id, SEL, int))gOriginalPasscodeLockViewForStylePublic)(
        self, sel, mappedStyle);
}

static id l8_sb_lightPasscodeLockViewForStyle(id self, SEL sel, int style) {
    int64_t identifier = 0;
    uint64_t length = 0;
    int mappedStyle = l8spring_mapped_style(style, &identifier, &length);
    if (mappedStyle != style || (identifier != 0 && length != 0)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: light-passcode-view nativeStyle=%d "
                     "softwareStyle=%d id=%lld len=%llu pid=%d",
                     style, mappedStyle, (long long)identifier,
                     (unsigned long long)length, getpid());
    }
    return ((id (*)(id, SEL, int))gOriginalLightPasscodeLockViewForStyle)(
        self, sel, mappedStyle);
}

static id l8spring_option_passcode(id options) {
    if (options == nil) return nil;
    SEL selector = sel_registerName("passcode");
    if (![options respondsToSelector:selector]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(options, selector);
}

static int l8spring_verify(id passcode, id *error) {
    NSError *verificationError = nil;
    L8PasscodeVerifyResult result = l8_passcode_verify_object(passcode,
                                                              &verificationError);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: verification handled=%d result=%d pid=%d",
                 result != L8PasscodeVerifyUnavailable ? 1 : 0, result, getpid());
    if (result == L8PasscodeVerifyAccepted) {
        atomic_store(&gUnlocked, true);
        if (error != NULL) *error = nil;
        return 1;
    }
    if (result == L8PasscodeVerifyRejected) {
        atomic_store(&gUnlocked, false);
        if (error != NULL) *error = verificationError;
        return 0;
    }
    return -1; /* unavailable: caller forwards to the original */
}

static BOOL l8_sbf_unlockWithOptions(id self, SEL sel, id options, id *error) {
    if (!l8spring_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))gOriginalUnlockWithOptions)(self, sel,
                                                                           options, error);
    }
    int verified = l8spring_verify(l8spring_option_passcode(options), error);
    if (verified >= 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: unlockWithOptions route=software result=%d pid=%d",
                     verified, getpid());
        return verified != 0;
    }
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: unlockWithOptions route=native-fallback pid=%d", getpid());
    return ((BOOL (*)(id, SEL, id, id *))gOriginalUnlockWithOptions)(self, sel,
                                                                       options, error);
}

static BOOL l8_sbf_unlockWithPasscode(id self, SEL sel, id passcode, id *error) {
    if (!l8spring_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))gOriginalUnlockWithPasscode)(self, sel,
                                                                           passcode, error);
    }
    int verified = l8spring_verify(passcode, error);
    if (verified >= 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: unlockWithPasscode route=software result=%d pid=%d",
                     verified, getpid());
        return verified != 0;
    }
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: unlockWithPasscode route=native-fallback pid=%d", getpid());
    return ((BOOL (*)(id, SEL, id, id *))gOriginalUnlockWithPasscode)(self, sel,
                                                                       passcode, error);
}

static BOOL l8_sbf_verifyWithOptions(id self, SEL sel, id options, id *error) {
    if (!l8spring_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))gOriginalVerifyWithOptions)(self, sel,
                                                                          options, error);
    }
    int verified = l8spring_verify(l8spring_option_passcode(options), error);
    if (verified >= 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: verifyWithOptions route=software result=%d pid=%d",
                     verified, getpid());
        return verified != 0;
    }
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: verifyWithOptions route=native-fallback pid=%d", getpid());
    return ((BOOL (*)(id, SEL, id, id *))gOriginalVerifyWithOptions)(self, sel,
                                                                      options, error);
}

static long long l8_sbf_lockState(id self, SEL sel) {
    long long real = ((long long (*)(id, SEL))gOriginalLockState)(self, sel);
    if (!l8spring_enabled()) return real;
    long long software = atomic_load(&gUnlocked) ? 0 : 2;
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: lockState real=%lld software=%lld unlocked=%d pid=%d",
                 real, software, atomic_load(&gUnlocked) ? 1 : 0, getpid());
    return software;
}

static BOOL l8_sbf_hasPasscodeSet(id self, SEL sel) {
    BOOL real = ((BOOL (*)(id, SEL))gOriginalHasPasscodeSet)(self, sel);
    if (!l8spring_enabled()) return real;
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: hasPasscodeSet real=%d software=1 pid=%d",
                 real ? 1 : 0, getpid());
    return YES;
}

static BOOL l8_sbf_isAuthenticated(id self, SEL sel) {
    BOOL real = ((BOOL (*)(id, SEL))gOriginalIsAuthenticated)(self, sel);
    if (!l8spring_enabled()) return real;
    BOOL software = atomic_load(&gUnlocked);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: isAuthenticated real=%d software=%d pid=%d",
                 real ? 1 : 0, software ? 1 : 0, getpid());
    return software;
}

static BOOL l8_sbf_isAuthenticatedCached(id self, SEL sel) {
    BOOL real = ((BOOL (*)(id, SEL))gOriginalIsAuthenticatedCached)(self, sel);
    if (!l8spring_enabled()) return real;
    BOOL software = atomic_load(&gUnlocked);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: isAuthenticatedCached real=%d software=%d pid=%d",
                 real ? 1 : 0, software ? 1 : 0, getpid());
    return software;
}

static void l8_sb_lockUI(id self, SEL sel, int source, id options) {
    if (l8spring_enabled()) {
        atomic_store(&gUnlocked, false);
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: lockUI source=%d softwareUnlocked=0 pid=%d",
                     source, getpid());
    }
    ((void (*)(id, SEL, int, id))gOriginalLockUI)(self, sel, source, options);
}

static BOOL l8_sb_unlockUI(id self, SEL sel, int source, id options) {
    BOOL result = ((BOOL (*)(id, SEL, int, id))gOriginalUnlockUI)(self, sel, source,
                                                                   options);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: unlockUI source=%d originalResult=%d softwareUnlocked=%d pid=%d",
                 source, result ? 1 : 0, atomic_load(&gUnlocked) ? 1 : 0, getpid());
    return result;
}

static void l8_sb_notify_unlock_succeeded(id self) {
    SEL selector = sel_registerName("coverSheetViewControllerHandleUnlockAttemptSucceeded:");
    if (![self respondsToSelector:selector]) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: success consumer missing pid=%d", getpid());
        return;
    }
    /* This is SpringBoard's own post-authentication consumer.  Calling the
     * consumer, rather than only completing the passcode block, updates the
     * lock-screen/cover-sheet state without asking MKB for an assertion. */
    ((void (*)(id, SEL, id))objc_msgSend)(self, selector, nil);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: success consumer invoked pid=%d", getpid());
}

/*
 * The passcode UI does not use SBFMobileKeyBag's public unlock methods on
 * this XR build.  It enters SBLockScreenManager's private passcode path
 * instead.  Letting that path continue into native MKB after the software
 * verifier has accepted the passcode makes _finishUIUnlockFromSource: try to
 * create an absent MKB assertion; 18.7.12 then throws and SpringBoard
 * resprings.  Keep the hook marker-gated and preserve the native path when
 * the software verifier cannot handle the input.
 */
static BOOL l8_sb_attemptUnlockWithPasscode(id self, SEL sel, id passcode,
                                             BOOL finishUIUnlock) {
    if (!l8spring_enabled()) {
        return ((BOOL (*)(id, SEL, id, BOOL))gOriginalAttemptUnlockWithPasscode)(
            self, sel, passcode, finishUIUnlock);
    }

    NSError *verificationError = nil;
    L8PasscodeVerifyResult result = l8_passcode_verify_object(passcode,
                                                              &verificationError);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: attemptUnlock(simple) result=%d finish=%d pid=%d",
                 result, finishUIUnlock ? 1 : 0, getpid());
    if (result == L8PasscodeVerifyAccepted) {
        atomic_store(&gUnlocked, true);
        l8_sb_notify_unlock_succeeded(self);
        return YES;
    }
    if (result == L8PasscodeVerifyRejected) {
        atomic_store(&gUnlocked, false);
        return NO;
    }
    return ((BOOL (*)(id, SEL, id, BOOL))gOriginalAttemptUnlockWithPasscode)(
        self, sel, passcode, finishUIUnlock);
}

typedef void (^L8UnlockCompletion)(BOOL success, id error);

static BOOL l8_sb_attemptUnlockWithPasscodeMesa(id self, SEL sel, id passcode,
                                                 BOOL mesa, BOOL finishUIUnlock,
                                                 L8UnlockCompletion completion) {
    if (!l8spring_enabled()) {
        return ((BOOL (*)(id, SEL, id, BOOL, BOOL, L8UnlockCompletion))
                gOriginalAttemptUnlockWithPasscodeMesa)(self, sel, passcode, mesa,
                                                        finishUIUnlock, completion);
    }

    NSError *verificationError = nil;
    L8PasscodeVerifyResult result = l8_passcode_verify_object(passcode,
                                                              &verificationError);
    os_log_error(OS_LOG_DEFAULT,
                 "l8springboard: attemptUnlock(mesa) result=%d mesa=%d finish=%d "
                 "completion=%d pid=%d",
                 result, mesa ? 1 : 0, finishUIUnlock ? 1 : 0,
                 completion != nil ? 1 : 0, getpid());
    if (result == L8PasscodeVerifyAccepted) {
        atomic_store(&gUnlocked, true);
        l8_sb_notify_unlock_succeeded(self);
        if (completion != nil) completion(YES, nil);
        return YES;
    }
    if (result == L8PasscodeVerifyRejected) {
        atomic_store(&gUnlocked, false);
        if (completion != nil) completion(NO, verificationError);
        return NO;
    }
    return ((BOOL (*)(id, SEL, id, BOOL, BOOL, L8UnlockCompletion))
            gOriginalAttemptUnlockWithPasscodeMesa)(self, sel, passcode, mesa,
                                                    finishUIUnlock, completion);
}

static void l8spring_install(void) {
    if (atomic_load(&gInstalled)) return;
    if (getprogname() == NULL || strcmp(getprogname(), "SpringBoard") != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: refusing non-SpringBoard host=%{public}s pid=%d",
                     getprogname() != NULL ? getprogname() : "<nil>", getpid());
        return;
    }

    Class keybag = objc_lookUpClass("SBFMobileKeyBag");
    Class keybagState = objc_lookUpClass("SBFMobileKeyBagState");
    Class auth = objc_lookUpClass("SBFUserAuthenticationController");
    Class lockScreen = objc_lookUpClass("SBLockScreenManager");
    if (keybag == Nil || keybagState == Nil || auth == Nil || lockScreen == Nil) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: class inventory incomplete keybag=%d state=%d auth=%d lockScreen=%d pid=%d",
                     keybag != Nil, keybagState != Nil, auth != Nil, lockScreen != Nil, getpid());
        return;
    }

    static const char *const boolObjectError[] = {"B@:@@^@", "c@:@@^@"};
    static const char *const boolNoArgs[] = {"B@:", "c@:"};
    static const char *const integerNoArgs[] = {"q@:"};
    static const char *const lockUIArgs[] = {"v@:i@"};
    static const char *const unlockUIArgs[] = {"B@:i@", "c@:i@"};
    static const char *const attemptSimpleArgs[] = {"B@:@B", "c@:@B"};
    static const char *const attemptMesaArgs[] = {"B@:@BB@?", "c@:@BB@?"};
    static const char *const passcodeViewFactoryArgs[] = {"@@:ii", "@@:iB"};
    static const char *const passcodeViewStyleArgs[] = {"@@:i"};
    int hooked = 0;

    Method m = class_getInstanceMethod(keybag, sel_registerName("unlockWithOptions:error:"));
    if (l8_swap_any(m, "SBFMobileKeyBag unlockWithOptions:error:", 4,
                    boolObjectError, 2, (IMP)l8_sbf_unlockWithOptions,
                    &gOriginalUnlockWithOptions)) hooked++;

    m = class_getInstanceMethod(keybag, sel_registerName("unlockWithPasscode:error:"));
    if (m != NULL && l8_swap_any(m, "SBFMobileKeyBag unlockWithPasscode:error:", 4,
                                 boolObjectError, 2, (IMP)l8_sbf_unlockWithPasscode,
                                 &gOriginalUnlockWithPasscode)) hooked++;

    m = class_getInstanceMethod(keybag, sel_registerName("verifyWithOptions:error:"));
    if (m != NULL && l8_swap_any(m, "SBFMobileKeyBag verifyWithOptions:error:", 4,
                                 boolObjectError, 2, (IMP)l8_sbf_verifyWithOptions,
                                 &gOriginalVerifyWithOptions)) hooked++;

    m = class_getInstanceMethod(keybagState, sel_registerName("lockState"));
    if (l8_swap_any(m, "SBFMobileKeyBagState lockState", 2, integerNoArgs, 1,
                    (IMP)l8_sbf_lockState, &gOriginalLockState)) hooked++;

    m = class_getInstanceMethod(keybag, sel_registerName("hasPasscodeSet"));
    if (l8_swap_any(m, "SBFMobileKeyBag hasPasscodeSet", 2, boolNoArgs, 2,
                    (IMP)l8_sbf_hasPasscodeSet, &gOriginalHasPasscodeSet)) hooked++;

    m = class_getInstanceMethod(auth, sel_registerName("isAuthenticated"));
    if (l8_swap_any(m, "SBFUserAuthenticationController isAuthenticated", 2,
                    boolNoArgs, 2, (IMP)l8_sbf_isAuthenticated,
                    &gOriginalIsAuthenticated)) hooked++;

    m = class_getInstanceMethod(auth, sel_registerName("isAuthenticatedCached"));
    if (l8_swap_any(m, "SBFUserAuthenticationController isAuthenticatedCached", 2,
                    boolNoArgs, 2, (IMP)l8_sbf_isAuthenticatedCached,
                    &gOriginalIsAuthenticatedCached)) hooked++;

    m = class_getInstanceMethod(lockScreen, sel_registerName("lockUIFromSource:withOptions:"));
    if (l8_swap_any(m, "SBLockScreenManager lockUIFromSource:withOptions:", 4,
                    lockUIArgs, 1, (IMP)l8_sb_lockUI, &gOriginalLockUI)) hooked++;

    m = class_getInstanceMethod(lockScreen, sel_registerName("unlockUIFromSource:withOptions:"));
    if (l8_swap_any(m, "SBLockScreenManager unlockUIFromSource:withOptions:", 4,
                    unlockUIArgs, 2, (IMP)l8_sb_unlockUI, &gOriginalUnlockUI)) hooked++;

    m = class_getInstanceMethod(lockScreen,
                                sel_registerName("_attemptUnlockWithPasscode:finishUIUnlock:"));
    if (l8_swap_any(m, "SBLockScreenManager _attemptUnlockWithPasscode:finishUIUnlock:",
                    4, attemptSimpleArgs, 2,
                    (IMP)l8_sb_attemptUnlockWithPasscode,
                    &gOriginalAttemptUnlockWithPasscode)) hooked++;

    m = class_getInstanceMethod(
        lockScreen,
        sel_registerName("_attemptUnlockWithPasscode:mesa:finishUIUnlock:completion:"));
    if (l8_swap_any(
            m,
            "SBLockScreenManager _attemptUnlockWithPasscode:mesa:finishUIUnlock:completion:",
            6, attemptMesaArgs, 2, (IMP)l8_sb_attemptUnlockWithPasscodeMesa,
            &gOriginalAttemptUnlockWithPasscodeMesa)) hooked++;

    /* This is a class method on the factory's metaclass.  The factory's
     * native style mapping is verified in SpringBoardUIServices; we only
     * substitute the style selected from the persisted software type and
     * retain the native object construction and light-style argument. */
    Class passcodeViewFactory = objc_lookUpClass("SBUIPasscodeLockViewFactory");
    SEL passcodeViewSelector =
        sel_registerName("_passcodeLockViewForStyle:withLightStyle:");
    m = passcodeViewFactory != Nil
            ? class_getClassMethod(passcodeViewFactory, passcodeViewSelector)
            : NULL;
    if (m != NULL &&
        l8_swap_any(m, "SBUIPasscodeLockViewFactory "
                       "_passcodeLockViewForStyle:withLightStyle:",
                    4, passcodeViewFactoryArgs, 2,
                    (IMP)l8_sb_passcodeLockViewForStyle,
                    &gOriginalPasscodeLockViewForStyle)) hooked++;

    m = passcodeViewFactory != Nil
            ? class_getClassMethod(passcodeViewFactory,
                                   sel_registerName("passcodeLockViewForStyle:"))
            : NULL;
    if (m != NULL &&
        l8_swap_any(m, "SBUIPasscodeLockViewFactory passcodeLockViewForStyle:",
                    3, passcodeViewStyleArgs, 1,
                    (IMP)l8_sb_passcodeLockViewForStylePublic,
                    &gOriginalPasscodeLockViewForStylePublic)) hooked++;

    m = passcodeViewFactory != Nil
            ? class_getClassMethod(
                  passcodeViewFactory,
                  sel_registerName("lightPasscodeLockViewForStyle:"))
            : NULL;
    if (m != NULL &&
        l8_swap_any(m,
                    "SBUIPasscodeLockViewFactory lightPasscodeLockViewForStyle:",
                    3, passcodeViewStyleArgs, 1,
                    (IMP)l8_sb_lightPasscodeLockViewForStyle,
                    &gOriginalLightPasscodeLockViewForStyle)) hooked++;

    atomic_store(&gInstalled, true);
    if (!atomic_exchange(&gInstallLogged, true)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8springboard: installed hooks=%d marker=%d state=%d pid=%d",
                     hooked, l8_marker_enabled() ? 1 : 0,
                     l8_passcode_state_on() ? 1 : 0, getpid());
    }
}

__attribute__((constructor))
static void l8spring_constructor(void) {
    @autoreleasepool {
        os_log_error(OS_LOG_DEFAULT,
                     "l8diag-load: l8springboard constructor pid=%d marker=%d state=%d",
                     getpid(), l8_marker_enabled() ? 1 : 0,
                     l8_passcode_state_on() ? 1 : 0);
        l8spring_install();
    }
}
