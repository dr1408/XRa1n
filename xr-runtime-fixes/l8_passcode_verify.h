/*
 * Pure software-passcode verification shared by client-side payloads.
 *
 * The three-state result lets a SpringBoard bridge distinguish a wrong
 * passcode from an unavailable software envelope and safely fall back to the
 * stock implementation in the latter case.
 */
#ifndef L8_PASSCODE_VERIFY_H
#define L8_PASSCODE_VERIFY_H

#import <Foundation/Foundation.h>

typedef enum {
    L8PasscodeVerifyUnavailable = 0,
    L8PasscodeVerifyAccepted = 1,
    L8PasscodeVerifyRejected = 2,
} L8PasscodeVerifyResult;

L8PasscodeVerifyResult l8_passcode_verify_object(id passcode, NSError **error);

#endif
