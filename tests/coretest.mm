#import <Foundation/Foundation.h>
#import "MCBEPatcher.h"
#include <pthread.h>

static int failures = 0;
static NSString *smallStackInput = nil;
static NSString *smallStackProfiles = nil;
static NSDictionary *smallStackReport = nil;

static void *runInspectOnSmallStack(void *unused) {
    (void)unused;
    @autoreleasepool {
        smallStackReport = [MCBEPatcher inspectPath:smallStackInput
                                       profilesPath:smallStackProfiles
                                           progress:nil];
    }
    return nullptr;
}

static void expect(BOOL condition, NSString *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message.UTF8String);
        failures++;
    } else {
        fprintf(stdout, "PASS: %s\n", message.UTF8String);
    }
}

static NSDictionary *dict(id value) {
    return [value isKindOfClass:[NSDictionary class]] ? value : nil;
}

static NSArray *array(id value) {
    return [value isKindOfClass:[NSArray class]] ? value : @[];
}

static NSDictionary *tweak(NSDictionary *report, NSString *key) {
    return dict(dict(report[@"tweaks"])[key]);
}

static NSString *join(NSString *dir, NSString *name) {
    return [dir stringByAppendingPathComponent:name];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 2) {
            fprintf(stderr, "usage: coretest <fixtures-dir>\n");
            return 2;
        }
        NSString *dir = [NSString stringWithUTF8String:argv[1]];
        NSString *emptyProfiles = join(dir, @"empty_profiles.json");
        NSFileManager *fm = NSFileManager.defaultManager;
        NSMutableArray<NSString *> *cleanup = [NSMutableArray array];

        NSDictionary *ready = [MCBEPatcher inspectPath:join(dir, @"ready.macho")
                                          profilesPath:emptyProfiles
                                              progress:nil];
        expect([ready[@"ok"] boolValue], @"ready.macho inspect ok");
        expect([dict(ready[@"profile"])[@"matched"] boolValue] == NO, @"empty profile does not match");
        NSDictionary *rc = tweak(ready, @"cam");
        NSDictionary *rd = tweak(ready, @"delay");
        if (![rc[@"state"] isEqualToString:@"ready"]) {
            NSData *dump = [NSJSONSerialization dataWithJSONObject:rc options:NSJSONWritingPrettyPrinted error:nil];
            fprintf(stderr, "CAM_READY_DUMP:\n%s\n", [[[NSString alloc] initWithData:dump encoding:NSUTF8StringEncoding] UTF8String]);
        }
        expect([rc[@"state"] isEqualToString:@"ready"], @"ready cam state");
        expect([rc[@"source"] isEqualToString:@"scan"], @"ready cam uses scan");
        expect(array(rc[@"sites"]).count == 6, @"ready cam has 6 sites");
        expect([rc[@"groups"][@"A"] intValue] == 4 && [rc[@"groups"][@"B"] intValue] == 2,
               @"ready cam groups A=4 B=2");
        expect([rd[@"state"] isEqualToString:@"ready"], @"ready delay state");
        expect(array(rd[@"sites"]).count == 3, @"ready delay has 3 reference sites");
        expect(array(rd[@"candidates"]).count == 4, @"ready delay sees 4 candidates");
        expect(array(rd[@"reference_candidates"]).count == 3, @"ready delay sees 3 reference candidates");

        NSDictionary *applied = [MCBEPatcher inspectPath:join(dir, @"applied.macho")
                                            profilesPath:emptyProfiles
                                                progress:nil];
        expect([applied[@"ok"] boolValue], @"applied.macho inspect ok");
        expect([tweak(applied, @"cam")[@"state"] isEqualToString:@"applied"], @"applied cam state");
        expect([tweak(applied, @"delay")[@"state"] isEqualToString:@"applied"], @"applied delay state");

        NSDictionary *ipaInspect = [MCBEPatcher inspectPath:join(dir, @"ready.ipa")
                                               profilesPath:emptyProfiles
                                                   progress:nil];
        expect([ipaInspect[@"ok"] boolValue], @"ready.ipa inspect ok");
        expect([dict(ipaInspect[@"version"])[@"version"] isEqualToString:@"1.21.80"], @"IPA version");
        expect([dict(ipaInspect[@"version"])[@"build"] isEqualToString:@"1.21.80.03"], @"IPA build");
        expect([tweak(ipaInspect, @"delay")[@"state"] isEqualToString:@"ready"], @"IPA delay ready");

        NSString *out1 = join(NSTemporaryDirectory(), @"mcbe_test_patch_ref.ipa");
        NSString *out2 = join(NSTemporaryDirectory(), @"mcbe_test_patch_all.ipa");
        NSString *out3 = join(NSTemporaryDirectory(), @"mcbe_test_patch_twice.ipa");
        [cleanup addObjectsFromArray:@[out1, out2, out3]];
        for (NSString *p in cleanup) [fm removeItemAtPath:p error:nil];

        NSDictionary *patched = [MCBEPatcher patchPath:join(dir, @"ready.ipa")
                                            outputPath:out1
                                                tweaks:3
                                              delayAll:NO
                                           profilesPath:emptyProfiles
                                               progress:nil];
        expect([patched[@"ok"] boolValue], @"reference patch ok");
        expect(array(patched[@"errors"]).count == 0, @"reference patch has no errors");
        expect([dict(patched[@"output"])[@"changed_bytes"] intValue] == 36, @"reference changed 36 bytes");
        expect([dict(patched[@"output"])[@"changed_ranges"] intValue] == 9, @"reference changed 9 ranges");
        expect([fm fileExistsAtPath:out1], @"reference output exists");
        NSDictionary *after1 = [MCBEPatcher inspectPath:out1 profilesPath:emptyProfiles progress:nil];
        expect([tweak(after1, @"cam")[@"state"] isEqualToString:@"applied"], @"patched output cam applied");
        expect([tweak(after1, @"delay")[@"state"] isEqualToString:@"applied"], @"patched output delay applied");

        NSDictionary *patchedAll = [MCBEPatcher patchPath:join(dir, @"ready.ipa")
                                               outputPath:out2
                                                   tweaks:3
                                                 delayAll:YES
                                              profilesPath:emptyProfiles
                                                  progress:nil];
        expect([patchedAll[@"ok"] boolValue], @"all patch ok");
        expect([dict(patchedAll[@"output"])[@"changed_bytes"] intValue] == 40, @"all changed 40 bytes");
        expect([dict(patchedAll[@"output"])[@"changed_ranges"] intValue] == 10, @"all changed 10 ranges");
        NSDictionary *after2 = [MCBEPatcher inspectPath:out2 profilesPath:emptyProfiles progress:nil];
        NSDictionary *delayAfterAll = tweak(after2, @"delay");
        NSArray *candsAfterAll = array(delayAfterAll[@"candidates"]);
        BOOL allCandidatesApplied = candsAfterAll.count == 4;
        for (NSDictionary *c in candsAfterAll) {
            if (![c[@"state"] isEqualToString:@"applied"]) allCandidatesApplied = NO;
        }
        expect([delayAfterAll[@"state"] isEqualToString:@"applied"], @"all output delay applied");
        expect(allCandidatesApplied, @"all output sees 4 applied delay candidates");

        NSDictionary *twice = [MCBEPatcher patchPath:out1
                                           outputPath:out3
                                               tweaks:3
                                             delayAll:NO
                                          profilesPath:emptyProfiles
                                              progress:nil];
        expect([twice[@"ok"] boolValue], @"applied input patch ok");
        expect([dict(twice[@"output"])[@"changed_bytes"] intValue] == 0, @"idempotent patch changed 0 bytes");
        expect([fm fileExistsAtPath:out3], @"idempotent output exists");

        smallStackInput = join(dir, @"ready.ipa");
        smallStackProfiles = emptyProfiles;
        smallStackReport = nil;
        pthread_attr_t attr;
        pthread_t worker;
        expect(pthread_attr_init(&attr) == 0, @"small stack attr init");
        expect(pthread_attr_setstacksize(&attr, 512 * 1024) == 0, @"small stack size set to 512 KiB");
        int created = pthread_create(&worker, &attr, runInspectOnSmallStack, nullptr);
        expect(created == 0, @"small stack worker start");
        pthread_attr_destroy(&attr);
        if (created == 0) pthread_join(worker, nullptr);
        expect([smallStackReport[@"ok"] boolValue], @"inspect IPA from 512 KiB worker stack");
        smallStackInput = nil;
        smallStackProfiles = nil;
        smallStackReport = nil;

        for (NSString *p in cleanup) [fm removeItemAtPath:p error:nil];
        fprintf(stdout, "RESULT failures=%d\n", failures);
        return failures ? 1 : 0;
    }
}
