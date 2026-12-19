#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

#import "MCBEPatcher.h"

static NSString *S(id value) {
    return [value isKindOfClass:[NSString class]] ? value : @"";
}

static NSDictionary *D(id value) {
    return [value isKindOfClass:[NSDictionary class]] ? value : nil;
}

static NSArray *A(id value) {
    return [value isKindOfClass:[NSArray class]] ? value : @[];
}

static NSString *StateName(NSString *state) {
    if ([state isEqualToString:@"ready"]) return @"可打补丁";
    if ([state isEqualToString:@"applied"]) return @"已是补丁状态";
    if ([state isEqualToString:@"partial"]) return @"部分已打补丁";
    if ([state isEqualToString:@"conflict"]) return @"结构冲突";
    if ([state isEqualToString:@"ambiguous"]) return @"候选不唯一";
    if ([state isEqualToString:@"not_found"]) return @"未识别到";
    if ([state isEqualToString:@"unknown"]) return @"未知";
    if ([state isEqualToString:@"skipped"]) return @"未选择";
    return state.length ? state : @"未知";
}

static NSString *SourceName(NSString *source) {
    if ([source isEqualToString:@"profile"]) return @"精确 Profile";
    if ([source isEqualToString:@"scan"]) return @"ARM64 语义扫描";
    if ([source isEqualToString:@"skipped"]) return @"跳过";
    return source.length ? source : @"-";
}

static NSString *ByteSizeText(id value) {
    if (![value isKindOfClass:[NSNumber class]]) return @"-";
    return [NSByteCountFormatter stringFromByteCount:[(NSNumber *)value longLongValue]
                                        countStyle:NSByteCountFormatterCountStyleFile];
}

static NSString *ReportSummary(NSDictionary *report) {
    if (![report isKindOfClass:[NSDictionary class]]) return @"没有报告";
    NSMutableString *out = [NSMutableString string];
    BOOL ok = [report[@"ok"] boolValue];
    [out appendFormat:@"%@\n", ok ? @"处理成功" : @"处理失败"];

    NSDictionary *input = D(report[@"input"]);
    NSDictionary *binary = D(report[@"binary"]);
    NSDictionary *version = D(report[@"version"]);
    NSDictionary *profile = D(report[@"profile"]);

    [out appendString:@"\n【文件】\n"];
    if (input) {
        NSString *name = [S(input[@"path"]) lastPathComponent];
        [out appendFormat:@"%@\n", name.length ? name : @"-"];
        [out appendFormat:@"大小：%@\n", ByteSizeText(input[@"size"])];
    }
    if (version) {
        NSString *ver = S(version[@"version"]);
        NSString *build = S(version[@"build"]);
        [out appendFormat:@"版本：%@（%@）\n", ver.length ? ver : @"未知", build.length ? build : @"未知"];
        NSString *bundle = S(version[@"bundle_id"]);
        if (bundle.length) [out appendFormat:@"Bundle：%@\n", bundle];
    }
    if (binary) {
        [out appendFormat:@"架构：%@  UUID：%@\n", S(binary[@"arch"]), S(binary[@"uuid"])];
        [out appendFormat:@"主程序：%@\n", ByteSizeText(binary[@"slice_size"])];
        [out appendFormat:@"函数表：%@  MinOS：%@\n", binary[@"function_starts"], S(binary[@"minos"])];
        if ([binary[@"encrypted"] boolValue]) {
            [out appendString:@"警告：主程序为 FairPlay 加密状态，不能静态修补。\n"];
        }
    }

    [out appendString:@"\n【版本识别】\n"];
    if (profile) {
        if ([profile[@"matched"] boolValue]) {
            [out appendFormat:@"精确 Profile：%@\n", S(profile[@"id"])];
            [out appendFormat:@"命中依据：%@\n", [A(profile[@"reasons"]) componentsJoinedByString:@", "]];
        } else {
            [out appendString:@"未命中精确 Profile，使用 ARM64 语义扫描。\n"];
        }
        NSDictionary *pages = D(profile[@"page_hashes"]);
        for (NSString *key in [[pages allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
            NSDictionary *page = D(pages[key]);
            if (!page) continue;
            [out appendFormat:@"页 %@：%@\n", key, StateName(S(page[@"state"]))];
        }
    }
    [out appendFormat:@"识别来源：%@  延迟策略：%@\n",
        [report[@"scan_used"] boolValue] ? @"含语义扫描" : @"Profile",
        S(report[@"item_policy"])];

    NSDictionary *tweaks = D(report[@"tweaks"]);
    [out appendString:@"\n【补丁点】\n"];
    for (NSString *key in @[@"cam", @"delay"]) {
        NSDictionary *tw = D(tweaks[key]);
        if (!tw) continue;
        NSString *label = [key isEqualToString:@"cam"] ? @"No Cam Reset" : @"Item Use Delay Fix";
        [out appendFormat:@"%@：%@（%@）\n", label, StateName(S(tw[@"state"])), SourceName(S(tw[@"source"]))];
        if (S(tw[@"function"]).length) [out appendFormat:@"  函数：%@\n", S(tw[@"function"])];
        NSArray *sites = A(tw[@"sites"]);
        if (sites.count) [out appendFormat:@"  选中站点：%lu\n", (unsigned long)sites.count];
        NSDictionary *scan = D(tw[@"scan"]);
        if (scan) {
            NSArray *candidates = A(scan[@"candidates"]);
            NSArray *references = A(scan[@"reference_candidates"]);
            if (candidates.count) [out appendFormat:@"  扫描候选：%lu（参考候选 %lu）\n",
                (unsigned long)candidates.count, (unsigned long)references.count];
        }
        NSArray *notes = A(tw[@"notes"]);
        for (NSString *note in notes) if ([note isKindOfClass:[NSString class]]) [out appendFormat:@"  说明：%@\n", note];
    }

    NSArray *planned = A(report[@"planned_changes"]);
    if (planned.count) {
        [out appendFormat:@"\n【计划修改】\n共 %lu 处\n", (unsigned long)planned.count];
        NSUInteger shown = 0;
        for (NSDictionary *change in planned) {
            if (![change isKindOfClass:[NSDictionary class]]) continue;
            if (shown >= 12) { [out appendString:@"...\n"]; break; }
            [out appendFormat:@"%@ %@ %@ → %@\n", S(change[@"tweak"]), S(change[@"va"]),
                S(change[@"before_hex"]), S(change[@"after_hex"])];
            shown++;
        }
    }

    NSDictionary *output = D(report[@"output"]);
    if (output && [output[@"written"] boolValue]) {
        [out appendString:@"\n【输出】\n"];
        [out appendFormat:@"%@\n", S(output[@"path"])];
        [out appendFormat:@"大小：%@\n", ByteSizeText(output[@"size"])];
        [out appendFormat:@"修改字节：%@  修改范围：%@\n", output[@"changed_bytes"], output[@"changed_ranges"]];
        [out appendFormat:@"SHA-256：%@\n", S(output[@"sha256"])];
    }

    NSArray *warnings = A(report[@"warnings"]);
    if (warnings.count) {
        [out appendString:@"\n【警告】\n"];
        for (id w in warnings) if ([w isKindOfClass:[NSString class]]) [out appendFormat:@"- %@\n", w];
    }
    NSArray *errors = A(report[@"errors"]);
    if (errors.count) {
        [out appendString:@"\n【错误】\n"];
        for (id e in errors) if ([e isKindOfClass:[NSString class]]) [out appendFormat:@"- %@\n", e];
    }
    return out;
}

static UIButton *MakeButton(NSString *title, UIColor *color) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *config = [UIButtonConfiguration filledButtonConfiguration];
    config.title = title;
    config.cornerStyle = UIButtonConfigurationCornerStyleMedium;
    config.baseBackgroundColor = color;
    config.baseForegroundColor = UIColor.whiteColor;
    config.titleTextAttributesTransformer = ^NSDictionary<NSAttributedStringKey, id> *(NSDictionary<NSAttributedStringKey, id> *attributes) {
        NSMutableDictionary *d = [attributes mutableCopy];
        d[NSFontAttributeName] = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
        return d;
    };
    button.configuration = config;
    button.translatesAutoresizingMaskIntoConstraints = NO;
    return button;
}

static UIStackView *SwitchRow(NSString *title, UISwitch *toggle) {
    UILabel *label = [[UILabel alloc] init];
    label.text = title;
    label.font = [UIFont systemFontOfSize:16 weight:UIFontWeightMedium];
    label.numberOfLines = 0;
    toggle.translatesAutoresizingMaskIntoConstraints = NO;
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[label, toggle]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 12;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [label setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    return row;
}

@interface PatchViewController : UIViewController <UIDocumentPickerDelegate>
@property (nonatomic, strong) UIButton *pickButton;
@property (nonatomic, strong) UIButton *detectButton;
@property (nonatomic, strong) UIButton *patchButton;
@property (nonatomic, strong) UIButton *shareButton;
@property (nonatomic, strong) UILabel *fileLabel;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UISwitch *camSwitch;
@property (nonatomic, strong) UISwitch *delaySwitch;
@property (nonatomic, strong) UISegmentedControl *policyControl;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UITextView *reportView;
@property (nonatomic, strong) NSURL *selectedURL;
@property (nonatomic, strong) NSURL *outputURL;
@property (nonatomic, strong) dispatch_queue_t workQueue;
@property (nonatomic, strong) NSDictionary *lastReport;
@property (nonatomic, assign) BOOL busy;
@end

@implementation PatchViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.06 green:0.07 blue:0.10 alpha:1.0];
    self.workQueue = dispatch_queue_create("mcbe.patcher.work", DISPATCH_QUEUE_SERIAL);

    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    [self.view addSubview:scroll];

    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:18],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.leadingAnchor constant:18],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.trailingAnchor constant:-18],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
    ]];

    UILabel *title = [[UILabel alloc] init];
    title.text = @"MCBE Tweaks Patcher";
    title.font = [UIFont systemFontOfSize:28 weight:UIFontWeightHeavy];
    title.textColor = UIColor.whiteColor;
    title.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:title];

    UILabel *subtitle = [[UILabel alloc] init];
    subtitle.text = @"Minecraft Bedrock iOS · No Cam Reset · Item Delay Fix";
    subtitle.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    subtitle.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    subtitle.textAlignment = NSTextAlignmentCenter;
    subtitle.numberOfLines = 0;
    [stack addArrangedSubview:subtitle];

    self.pickButton = MakeButton(@"选择 IPA", [UIColor colorWithRed:0.15 green:0.42 blue:0.90 alpha:1.0]);
    [self.pickButton addTarget:self action:@selector(pickTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:self.pickButton];

    self.fileLabel = [[UILabel alloc] init];
    self.fileLabel.text = @"尚未选择文件";
    self.fileLabel.font = [UIFont systemFontOfSize:13];
    self.fileLabel.textColor = [UIColor colorWithWhite:0.75 alpha:1.0];
    self.fileLabel.numberOfLines = 2;
    self.fileLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:self.fileLabel];

    UIView *card = [[UIView alloc] init];
    card.backgroundColor = [UIColor colorWithWhite:0.11 alpha:1.0];
    card.layer.cornerRadius = 12;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    UIStackView *cardStack = [[UIStackView alloc] init];
    cardStack.axis = UILayoutConstraintAxisVertical;
    cardStack.spacing = 12;
    cardStack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:cardStack];
    [NSLayoutConstraint activateConstraints:@[
        [cardStack.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
        [cardStack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [cardStack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
        [cardStack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
    ]];

    self.camSwitch = [[UISwitch alloc] init];
    self.camSwitch.on = YES;
    [cardStack addArrangedSubview:SwitchRow(@"No Cam Reset", self.camSwitch)];

    self.delaySwitch = [[UISwitch alloc] init];
    self.delaySwitch.on = YES;
    [cardStack addArrangedSubview:SwitchRow(@"Item Use Delay Fix", self.delaySwitch)];

    UILabel *policyLabel = [[UILabel alloc] init];
    policyLabel.text = @"ItemDelay 策略";
    policyLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    policyLabel.textColor = [UIColor colorWithWhite:0.8 alpha:1.0];
    [cardStack addArrangedSubview:policyLabel];

    self.policyControl = [[UISegmentedControl alloc] initWithItems:@[@"参考 3 点", @"全部延迟点"]];
    self.policyControl.selectedSegmentIndex = 0;
    [cardStack addArrangedSubview:self.policyControl];
    [stack addArrangedSubview:card];

    self.detectButton = MakeButton(@"检测版本与补丁点", [UIColor colorWithRed:0.16 green:0.50 blue:0.33 alpha:1.0]);
    [self.detectButton addTarget:self action:@selector(detectTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:self.detectButton];

    self.patchButton = MakeButton(@"打补丁并导出未签名 IPA", [UIColor colorWithRed:0.75 green:0.32 blue:0.16 alpha:1.0]);
    [self.patchButton addTarget:self action:@selector(patchTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:self.patchButton];

    UIStackView *statusRow = [[UIStackView alloc] init];
    statusRow.axis = UILayoutConstraintAxisHorizontal;
    statusRow.alignment = UIStackViewAlignmentCenter;
    statusRow.spacing = 8;
    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.hidesWhenStopped = YES;
    [statusRow addArrangedSubview:self.spinner];
    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.text = @"等待选择 IPA";
    self.statusLabel.font = [UIFont systemFontOfSize:13];
    self.statusLabel.textColor = [UIColor colorWithWhite:0.75 alpha:1.0];
    self.statusLabel.numberOfLines = 0;
    [statusRow addArrangedSubview:self.statusLabel];
    [stack addArrangedSubview:statusRow];

    self.shareButton = MakeButton(@"分享/保存输出 IPA", [UIColor colorWithRed:0.32 green:0.32 blue:0.38 alpha:1.0]);
    self.shareButton.enabled = NO;
    [self.shareButton addTarget:self action:@selector(shareTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:self.shareButton];

    self.reportView = [[UITextView alloc] init];
    self.reportView.editable = NO;
    self.reportView.selectable = YES;
    self.reportView.backgroundColor = [UIColor colorWithWhite:0.09 alpha:1.0];
    self.reportView.textColor = [UIColor colorWithWhite:0.9 alpha:1.0];
    self.reportView.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.reportView.layer.cornerRadius = 10;
    self.reportView.textContainerInset = UIEdgeInsetsMake(10, 10, 10, 10);
    self.reportView.text = @"输出为未签名 IPA，需要自行重签后安装。\n工具离线运行，不修改原始文件，不联网。";
    self.reportView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.reportView.heightAnchor constraintEqualToConstant:420].active = YES;
    [stack addArrangedSubview:self.reportView];

    [self refreshButtons];
}

- (void)refreshButtons {
    BOOL hasFile = (self.selectedURL != nil);
    self.detectButton.enabled = hasFile && !self.busy;
    self.patchButton.enabled = hasFile && !self.busy;
    self.pickButton.enabled = !self.busy;
    self.shareButton.enabled = (self.outputURL != nil) && !self.busy;
    self.camSwitch.enabled = !self.busy;
    self.delaySwitch.enabled = !self.busy;
    self.policyControl.enabled = !self.busy;
}

- (void)setBusy:(BOOL)busy status:(NSString *)status {
    self.busy = busy;
    self.statusLabel.text = status;
    if (busy) [self.spinner startAnimating]; else [self.spinner stopAnimating];
    [self refreshButtons];
}

- (void)setStatusOnMain:(NSString *)text {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.statusLabel.text = text;
    });
}

- (void)pickTapped {
    UTType *ipa = [UTType typeWithFilenameExtension:@"ipa"];
    UTType *zip = [UTType typeWithFilenameExtension:@"zip"];
    NSMutableArray<UTType *> *types = [NSMutableArray array];
    if (ipa) [types addObject:ipa];
    if (zip) [types addObject:zip];
    if (!types.count) [types addObject:UTTypeData];
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if (!urls.count) return;
    self.selectedURL = urls.firstObject;
    self.outputURL = nil;
    self.lastReport = nil;
    self.fileLabel.text = self.selectedURL.lastPathComponent;
    self.reportView.text = @"文件已选择，开始检测...";
    [self refreshButtons];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self detectTapped];
    });
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    [self refreshButtons];
}

- (void)detectTapped {
    if (!self.selectedURL || self.busy) return;
    self.outputURL = nil;
    self.lastReport = nil;
    [self refreshButtons];
    [self setBusy:YES status:@"读取 IPA 与解析 Mach-O..."];
    NSString *path = self.selectedURL.path;
    dispatch_async(self.workQueue, ^{
        NSDictionary *report = [MCBEPatcher inspectPath:path profilesPath:nil progress:^(NSString *message) {
            [self setStatusOnMain:message];
        }];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.lastReport = report;
            self.reportView.text = ReportSummary(report);
            BOOL ok = [report[@"ok"] boolValue];
            [self setBusy:NO status:ok ? @"检测完成" : @"检测失败"];
        });
    });
}

- (NSString *)nextOutputPathForInput:(NSURL *)input
                               mask:(NSUInteger)mask
                            delayAll:(BOOL)delayAll {
    NSString *base = [input.lastPathComponent stringByDeletingPathExtension];
    NSString *suffix = [NSString stringWithFormat:@"%@%@%@_unsigned.ipa",
        (mask & 1) ? @"_NoCamReset" : @"",
        (mask & 2) ? @"_ItemDelay" : @"",
        (delayAll && (mask & 2)) ? @"_all" : @""];
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"Patches"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *name = [base stringByAppendingString:suffix];
    NSString *path = [dir stringByAppendingPathComponent:name];
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        NSString *stamp = [NSString stringWithFormat:@"_%lld", (long long)[[NSDate date] timeIntervalSince1970]];
        path = [dir stringByAppendingPathComponent:[[base stringByAppendingString:suffix] stringByReplacingOccurrencesOfString:@".ipa" withString:[stamp stringByAppendingString:@".ipa"]]];
    }
    return path;
}

- (void)patchTapped {
    if (!self.selectedURL || self.busy) return;
    NSUInteger mask = (self.camSwitch.isOn ? 1 : 0) | (self.delaySwitch.isOn ? 2 : 0);
    if (!mask) {
        [self setBusy:NO status:@"至少选择一项补丁"];
        return;
    }
    BOOL delayAll = (self.policyControl.selectedSegmentIndex == 1);
    NSString *outPath = [self nextOutputPathForInput:self.selectedURL mask:mask delayAll:delayAll];
    self.outputURL = nil;
    [self refreshButtons];
    [self setBusy:YES status:@"准备输入文件..."];
    NSString *inPath = self.selectedURL.path;
    dispatch_async(self.workQueue, ^{
        NSDictionary *report = [MCBEPatcher patchPath:inPath
                                           outputPath:outPath
                                               tweaks:mask
                                             delayAll:delayAll
                                          profilesPath:nil
                                              progress:^(NSString *message) {
            [self setStatusOnMain:message];
        }];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.lastReport = report;
            self.reportView.text = ReportSummary(report);
            BOOL ok = [report[@"ok"] boolValue];
            NSDictionary *output = D(report[@"output"]);
            if (ok && [output[@"written"] boolValue]) {
                NSString *written = S(output[@"path"]);
                self.outputURL = written.length ? [NSURL fileURLWithPath:written] : nil;
                [self setBusy:NO status:@"补丁完成，可以分享或保存输出 IPA"];
            } else {
                [self setBusy:NO status:@"补丁失败，详情见报告"];
            }
        });
    });
}

- (void)shareTapped {
    if (!self.outputURL) return;
    if (![[NSFileManager defaultManager] fileExistsAtPath:self.outputURL.path]) {
        [self setBusy:NO status:@"输出文件不存在"];
        return;
    }
    UIActivityViewController *sheet = [[UIActivityViewController alloc] initWithActivityItems:@[self.outputURL] applicationActivities:nil];
    UIPopoverPresentationController *popover = sheet.popoverPresentationController;
    if (popover) {
        popover.sourceView = self.shareButton;
        popover.sourceRect = self.shareButton.bounds;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [[PatchViewController alloc] init];
    self.window.backgroundColor = [UIColor blackColor];
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, @"AppDelegate");
    }
}
