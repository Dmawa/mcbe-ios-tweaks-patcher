#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface MCBEPatcher : NSObject

// mask: bit 0 = No Cam Reset, bit 1 = Item Use Delay Fix
+ (NSDictionary<NSString *, id> *)inspectPath:(NSString *)inputPath
                                  profilesPath:(nullable NSString *)profilesPath
                                      progress:(nullable void (^)(NSString *message))progress;

+ (NSDictionary<NSString *, id> *)patchPath:(NSString *)inputPath
                                  outputPath:(NSString *)outputPath
                                      tweaks:(NSUInteger)mask
                                   delayAll:(BOOL)delayAll
                                profilesPath:(nullable NSString *)profilesPath
                                    progress:(nullable void (^)(NSString *message))progress;

@end

NS_ASSUME_NONNULL_END
