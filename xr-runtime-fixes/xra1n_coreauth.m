/*
 * xra1n-coreauth.dylib - tolerate the empty SEP ratchet state on XR boots.
 *
 * coreauthd receives a zero-length NSData from ACM on the SEP-less boot path.
 * LocalAuthenticationCore then copies the 75-byte status structure at offset
 * 0x100 without checking NSData.length, crashing at NULL + 0x120.  Keep the
 * framework's normal parser and object construction intact: only malformed
 * short inputs are copied into the 331-byte zeroed layout that the parser
 * expects.  Valid SEP state passes through byte-for-byte.  XR's composite
 * parser invokes watchdogPackFromState: before ratchetStateFromState:, and
 * gracePeriodStateFromState: consumes the same layout, so all three public
 * parser entry points must receive the guarded input.
 *
 * The dylib is weak-loaded only by coreauthd.  The process-name check is a
 * second guard against accidental reuse from another executable.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

enum { kRatchetStateBytes = 0x14b };

typedef id (*RatchetStateParserIMP)(id, SEL, NSData *);

static RatchetStateParserIMP gOriginalWatchdogPackFromState;
static RatchetStateParserIMP gOriginalRatchetStateFromState;
static RatchetStateParserIMP gOriginalGracePeriodStateFromState;

static id call_with_guarded_state(id self, SEL command, NSData *state,
                                  RatchetStateParserIMP original,
                                  const char *entry_point)
{
    if (state != nil && ![state isKindOfClass:[NSData class]]) {
        return original(self, command, state);
    }
    NSUInteger length = state.length;
    if (length >= kRatchetStateBytes) {
        return original(self, command, state);
    }

    NSMutableData *padded = [NSMutableData dataWithLength:kRatchetStateBytes];
    if (padded == nil) {
        return original(self, command, state);
    }
    if (length != 0) {
        memcpy(padded.mutableBytes, state.bytes, length);
    }
    syslog(LOG_NOTICE,
           "xra1n-coreauth: padded short SEP ratchet state for %s "
           "(%lu -> %u bytes)", entry_point, (unsigned long)length,
           kRatchetStateBytes);
    return original(self, command, padded);
}

static id l8_watchdogPackFromState(id self, SEL command, NSData *state)
{
    return call_with_guarded_state(self, command, state,
                                  gOriginalWatchdogPackFromState,
                                  "watchdogPackFromState:");
}

static id l8_ratchetStateFromState(id self, SEL command, NSData *state)
{
    return call_with_guarded_state(self, command, state,
                                  gOriginalRatchetStateFromState,
                                  "ratchetStateFromState:");
}

static id l8_gracePeriodStateFromState(id self, SEL command, NSData *state)
{
    return call_with_guarded_state(self, command, state,
                                  gOriginalGracePeriodStateFromState,
                                  "gracePeriodStateFromState:");
}

__attribute__((constructor))
static void install_ratchet_state_guard(void)
{
    const char *program = getprogname();
    if (program == NULL || strcmp(program, "coreauthd") != 0) {
        return;
    }

    Class parser = objc_lookUpClass("LACDTORatchetSEPStateParser");
    SEL watchdogSelector = sel_registerName("watchdogPackFromState:");
    SEL ratchetSelector = sel_registerName("ratchetStateFromState:");
    SEL graceSelector = sel_registerName("gracePeriodStateFromState:");
    Method watchdogMethod = parser != Nil
        ? class_getInstanceMethod(parser, watchdogSelector) : NULL;
    Method ratchetMethod = parser != Nil
        ? class_getInstanceMethod(parser, ratchetSelector) : NULL;
    Method graceMethod = parser != Nil
        ? class_getInstanceMethod(parser, graceSelector) : NULL;
    if (watchdogMethod == NULL || ratchetMethod == NULL || graceMethod == NULL) {
        syslog(LOG_ERR,
               "xra1n-coreauth: one or more ratchet parser methods are unavailable");
        return;
    }

    gOriginalWatchdogPackFromState =
        (RatchetStateParserIMP)method_getImplementation(watchdogMethod);
    gOriginalRatchetStateFromState =
        (RatchetStateParserIMP)method_getImplementation(ratchetMethod);
    gOriginalGracePeriodStateFromState =
        (RatchetStateParserIMP)method_getImplementation(graceMethod);
    if (gOriginalWatchdogPackFromState == NULL ||
        gOriginalRatchetStateFromState == NULL ||
        gOriginalGracePeriodStateFromState == NULL) {
        syslog(LOG_ERR,
               "xra1n-coreauth: could not resolve original ratchet parsers");
        return;
    }

    method_setImplementation(watchdogMethod, (IMP)l8_watchdogPackFromState);
    method_setImplementation(ratchetMethod, (IMP)l8_ratchetStateFromState);
    method_setImplementation(graceMethod, (IMP)l8_gracePeriodStateFromState);
    syslog(LOG_NOTICE,
           "xra1n-coreauth: installed three SEP ratchet-state length guards");
}
