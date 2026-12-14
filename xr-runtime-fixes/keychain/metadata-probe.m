/* Disposable keychain add/read/delete test.  Never prints item data. */
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <sys/syslog.h>
#include <unistd.h>

int main(int argc, const char **argv)
{
    @autoreleasepool {
        if (argc != 4) { fprintf(stderr, "usage: xrmeta-test add|clean UUID 8|9|10|11\n"); return 2; }
        NSString *op = @(argv[1]), *cls = @(argv[3]);
        NSUUID *run = [[NSUUID alloc] initWithUUIDString:@(argv[2])];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        NSDictionary *types = @{@"8": (__bridge id)kSecAttrAccessibleAlways,
            @"9": (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            @"10": (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            @"11": (__bridge id)kSecAttrAccessibleAlwaysThisDeviceOnly};
#pragma clang diagnostic pop
        if (!run || !types[cls] || (! [op isEqual:@"add"] && ![op isEqual:@"clean"])) return 2;
        uint8_t secret[32];
        if (SecRandomCopyBytes(kSecRandomDefault, sizeof(secret), secret) != errSecSuccess)
            return 2;

        NSString *service = [NSString stringWithFormat:
            @"com.xra1n.metadata-probe.%@.%@", run.UUIDString, cls];
        NSDictionary *match = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: @"disposable"
        };
        if ([op isEqual:@"clean"]) {
            OSStatus rc = SecItemDelete((__bridge CFDictionaryRef)match);
            printf("cleanup=%d\n", (int)rc);
            return rc != errSecSuccess && rc != errSecItemNotFound;
        }
        NSMutableDictionary *add = [match mutableCopy];
        add[(__bridge id)kSecAttrAccessible] =
            types[cls];
        add[(__bridge id)kSecValueData] = [NSData dataWithBytes:secret length:sizeof(secret)];

        syslog(LOG_NOTICE, "xrmeta-test begin pid=%d requested=%s run=%s", getpid(), argv[3], argv[2]);
        OSStatus addStatus = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
        printf("add=%ld\n", (long)addStatus);

        OSStatus readStatus = errSecItemNotFound;
        BOOL equal = NO;
        if (addStatus == errSecSuccess) {
            NSMutableDictionary *read = [match mutableCopy];
            read[(__bridge id)kSecReturnData] = @YES;
            read[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
            CFTypeRef result = NULL;
            readStatus = SecItemCopyMatching((__bridge CFDictionaryRef)read, &result);
            if (readStatus == errSecSuccess && result != NULL) {
                NSData *value = CFBridgingRelease(result);
                equal = [value isEqualToData:[NSData dataWithBytes:secret
                                                            length:sizeof(secret)]];
            } else if (result != NULL) {
                CFRelease(result);
            }
        }
        printf("read=%ld equal=%d\n", (long)readStatus, equal ? 1 : 0);

        syslog(LOG_NOTICE, "xrmeta-test end pid=%d requested=%s add=%d read=%d equal=%d",
               getpid(), argv[3], (int)addStatus, (int)readStatus, (int)equal);
        return !(addStatus == errSecSuccess && readStatus == errSecSuccess && equal);
    }
}
