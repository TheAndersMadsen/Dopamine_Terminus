//
//  DOTerminusKRWViewController.m
//  Dopamine (iPhone Duo / Terminus KRW Edition)
//

#import "DOTerminusKRWViewController.h"
#import "../Jailbreak/DOEnvironmentManager.h"
#import "../Exploits/terminus/rc/demo_target.h"
#import "../Exploits/terminus/rc/remotecall/duo_milestone.h"
#import "../Exploits/terminus/rc/remotecall/duo_worker_io.h"
#import "../Exploits/terminus/rc/cred_race/duo_cred_race.h"
#import "../Exploits/terminus/rc/cred_race/duo_ppid_shim.h"

#import <dlfcn.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>

typedef void (^DOTerminusLogBlock)(NSString *line);

typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
} DOTerminusKRWInfo;

typedef int (*DOTerminusInitFn)(DOTerminusLogBlock logger);
typedef int (*DOTerminusDeinitFn)(void);
typedef BOOL (*DOTerminusIsReadyFn)(void);
typedef DOTerminusKRWInfo (*DOTerminusInfoFn)(void);
typedef int (*DOTerminusKreadbufFn)(uint64_t kaddr, void *output, size_t size);
typedef NSString *(*DOTerminusLastErrorFn)(void);

@interface DOTerminusKRWViewController ()

@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *kernelBaseLabel;
@property (nonatomic, strong) UILabel *kernelSlideLabel;
@property (nonatomic, strong) UILabel *verifyLabel;
@property (nonatomic, strong) UIButton *startButton;
@property (nonatomic, strong) UIButton *stopButton;
@property (nonatomic, strong) UIButton *rcPIDButton;
@property (nonatomic, strong) UIButton *rcOverlayButton;
@property (nonatomic, strong) UIButton *fiveIconButton;
@property (nonatomic, strong) UIButton *snowButton;
@property (nonatomic, strong) UIButton *rootDryButton;
@property (nonatomic, strong) UIButton *rootLiveButton;
@property (nonatomic, strong) UITextField *shimPathField;
@property (nonatomic, strong) UIButton *shimDryButton;
@property (nonatomic, strong) UIButton *shimControlButton;
@property (nonatomic, strong) UIButton *shimLiveButton;
@property (nonatomic, strong) UITextView *logView;

@property (nonatomic) dispatch_queue_t workerQueue;
@property (nonatomic, assign) void *krwHandle;

@property (nonatomic, assign) DOTerminusInitFn krwInitFn;
@property (nonatomic, assign) DOTerminusDeinitFn krwDeinitFn;
@property (nonatomic, assign) DOTerminusIsReadyFn krwIsReadyFn;
@property (nonatomic, assign) DOTerminusInfoFn krwInfoFn;
@property (nonatomic, assign) DOTerminusKreadbufFn krwKreadbufFn;
@property (nonatomic, assign) DOTerminusLastErrorFn krwLastErrorFn;

@property (nonatomic) BOOL operationInFlight;
@property (nonatomic) BOOL autorunMode;
@property (nonatomic) BOOL autorunRC;
@property (nonatomic) BOOL autorunRootDry;
@property (nonatomic) BOOL autorunStarted;
@property (nonatomic) BOOL rootDryrunPassed;
@property (nonatomic) int lastDeinitStatus;

@end

@implementation DOTerminusKRWViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.autorunRC = [[[NSProcessInfo processInfo] arguments] containsObject:@"-rc-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-rc-overlay-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-five-icon-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-snow-autorun"];
    self.autorunRootDry = [[[NSProcessInfo processInfo] arguments] containsObject:@"-root-dryrun-autorun"];
    self.autorunMode = self.autorunRC || self.autorunRootDry || [[[NSProcessInfo processInfo] arguments] containsObject:@"-terminus-autorun"];
    if (self.autorunMode) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs.length) {
            [[NSFileManager defaultManager] removeItemAtPath:
                [docs stringByAppendingPathComponent:@"terminus_autorun.log"] error:nil];
        }
    }
    self.title = @"Terminus KRW Lab";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.workerQueue = dispatch_queue_create("com.opa334.dopamine.terminus-krw-lab", DISPATCH_QUEUE_SERIAL);

    [self loadTerminusFramework];
    [self buildUI];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self selector:@selector(onDidEnterBackground) name:UIApplicationDidEnterBackgroundNotification object:nil];
    [nc addObserver:self selector:@selector(onWillTerminate) name:UIApplicationWillTerminateNotification object:nil];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [UIApplication sharedApplication].idleTimerDisabled = NO;
}

- (void)viewDidDisappear:(BOOL)animated
{
    [super viewDidDisappear:animated];
    BOOL leaving = self.isMovingFromParentViewController || (self.navigationController && self.navigationController.topViewController != self);
    if (leaving) {
        [UIApplication sharedApplication].idleTimerDisabled = NO;
        [self stopKRWSilent];
    }
}

#pragma mark - Dynamic loading of bundled terminus.framework

- (void)loadTerminusFramework
{
    NSString *fwBinary = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"Frameworks/terminus.framework/terminus"];
    _krwHandle = dlopen(fwBinary.fileSystemRepresentation, RTLD_NOW);
    if (!_krwHandle) {
        const char *err = dlerror();
        NSLog(@"[TerminusKRW] dlopen(%@) failed: %s", fwBinary, err ?: "unknown");
        return;
    }

    _krwInitFn      = (DOTerminusInitFn)dlsym(_krwHandle, "krw_init");
    _krwDeinitFn    = (DOTerminusDeinitFn)dlsym(_krwHandle, "krw_deinit");
    _krwIsReadyFn   = (DOTerminusIsReadyFn)dlsym(_krwHandle, "krw_is_ready");
    _krwInfoFn      = (DOTerminusInfoFn)dlsym(_krwHandle, "krw_info");
    _krwKreadbufFn  = (DOTerminusKreadbufFn)dlsym(_krwHandle, "krw_kreadbuf");
    _krwLastErrorFn = (DOTerminusLastErrorFn)dlsym(_krwHandle, "krw_last_error");
}

- (BOOL)functionsAvailable
{
    return _krwHandle && _krwInitFn && _krwDeinitFn && _krwIsReadyFn && _krwInfoFn && _krwKreadbufFn && _krwLastErrorFn;
}

#pragma mark - UI

- (UILabel *)makeValueLabelWithFont:(UIFont *)font color:(UIColor *)color
{
    UILabel *l = [[UILabel alloc] init];
    l.font = font;
    l.textColor = color;
    l.numberOfLines = 0;
    return l;
}

- (void)buildUI
{
    UIScrollView *scrollView = [[UIScrollView alloc] init];
    scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    scrollView.alwaysBounceVertical = YES;
    [self.view addSubview:scrollView];

    UILayoutGuide *guide = scrollView.contentLayoutGuide;
    UILayoutGuide *frame = scrollView.frameLayoutGuide;

    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scrollView addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [scrollView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:12],
        [scrollView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scrollView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scrollView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],

        [stack.topAnchor constraintEqualToAnchor:guide.topAnchor constant:4],
        [stack.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:18],
        [stack.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-18],
        [stack.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:frame.widthAnchor constant:-36],
    ]];

    struct utsname uts;
    uname(&uts);
    NSString *machine = [NSString stringWithUTF8String:uts.machine] ?: @"Unknown";
    NSString *osVer = [[DOEnvironmentManager sharedManager] systemVersion];
    char buildBuf[128] = {0};
    size_t buildLen = sizeof(buildBuf);
    sysctlbyname("kern.osversion", buildBuf, &buildLen, NULL, 0);
    NSString *build = [NSString stringWithUTF8String:buildBuf] ?: @"?";

    UILabel *headline = [self makeValueLabelWithFont:[UIFont systemFontOfSize:22 weight:UIFontWeightBold] color:[UIColor labelColor]];
    headline.text = @"Terminus Kernel R/W";
    [stack addArrangedSubview:headline];

    UILabel *sub = [self makeValueLabelWithFont:[UIFont systemFontOfSize:13 weight:UIFontWeightMedium] color:[UIColor secondaryLabelColor]];
    sub.text = [NSString stringWithFormat:@"%@ · iOS %@ (%@) · Latest Terminus main (b13ceb9)", machine, osVer, build];
    [stack addArrangedSubview:sub];

    self.statusLabel = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightSemibold] color:[UIColor secondaryLabelColor]];
    self.statusLabel.text = @"Status: INACTIVE";
    [stack addArrangedSubview:self.statusLabel];

    UIView *statsCard = [[UIView alloc] init];
    statsCard.backgroundColor = [UIColor secondarySystemBackgroundColor];
    statsCard.layer.cornerRadius = 12;
    statsCard.translatesAutoresizingMaskIntoConstraints = NO;

    UIStackView *statsStack = [[UIStackView alloc] init];
    statsStack.axis = UILayoutConstraintAxisVertical;
    statsStack.spacing = 6;
    statsStack.translatesAutoresizingMaskIntoConstraints = NO;
    [statsCard addSubview:statsStack];

    self.kernelBaseLabel = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular] color:[UIColor labelColor]];
    self.kernelBaseLabel.text = @"Kernel base:   —";
    self.kernelSlideLabel = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular] color:[UIColor labelColor]];
    self.kernelSlideLabel.text = @"Kernel slide:  —";
    self.verifyLabel = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular] color:[UIColor labelColor]];
    self.verifyLabel.text = @"Kread check:   —";

    [statsStack addArrangedSubview:self.kernelBaseLabel];
    [statsStack addArrangedSubview:self.kernelSlideLabel];
    [statsStack addArrangedSubview:self.verifyLabel];

    [NSLayoutConstraint activateConstraints:@[
        [statsStack.topAnchor constraintEqualToAnchor:statsCard.topAnchor constant:12],
        [statsStack.leadingAnchor constraintEqualToAnchor:statsCard.leadingAnchor constant:14],
        [statsStack.trailingAnchor constraintEqualToAnchor:statsCard.trailingAnchor constant:-14],
        [statsStack.bottomAnchor constraintEqualToAnchor:statsCard.bottomAnchor constant:-12],
    ]];
    [stack addArrangedSubview:statsCard];

    UILabel *note = [self makeValueLabelWithFont:[UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    note.text = @"Full rootless jailbreak (bootstrap/Sileo) needs an SPTM bypass; public momentarius is A12/A13-only and does not support A20 Pro. "
                 "This lab tests Terminus ANE Kernel R/W + KASLR only (non-persistent).\n\n"
                 "• First run downloads the exact kernelcache for your build from Apple (via AppleDB). Keep Wi-Fi/cellular on.\n"
                 "• Kernel exploits can cause a kernel panic (device reboot). A reboot returns to normal iOS.\n"
                 "• Leaving this screen or backgrounding Dopamine automatically runs krw_deinit to restore kernel state.";
    [stack addArrangedSubview:note];

    UIStackView *btnStack = [[UIStackView alloc] init];
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 12;
    btnStack.distribution = UIStackViewDistributionFillEqually;

    self.startButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.startButton setTitle:@"Start KRW" forState:UIControlStateNormal];
    [self.startButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.startButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    self.startButton.backgroundColor = [UIColor systemBlueColor];
    self.startButton.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    self.startButton.layer.cornerRadius = 10;
    [self.startButton.heightAnchor constraintEqualToConstant:48].active = YES;
    [self.startButton addTarget:self action:@selector(startTapped) forControlEvents:UIControlEventTouchUpInside];

    self.stopButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.stopButton setTitle:@"Stop & Restore" forState:UIControlStateNormal];
    [self.stopButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.stopButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    self.stopButton.backgroundColor = [UIColor systemRedColor];
    self.stopButton.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    self.stopButton.layer.cornerRadius = 10;
    [self.stopButton addTarget:self action:@selector(stopTapped) forControlEvents:UIControlEventTouchUpInside];

    [btnStack addArrangedSubview:self.startButton];
    [btnStack addArrangedSubview:self.stopButton];
    [stack addArrangedSubview:btnStack];

    UIStackView *rcStack = [[UIStackView alloc] init];
    rcStack.axis = UILayoutConstraintAxisHorizontal;
    rcStack.spacing = 12;
    rcStack.distribution = UIStackViewDistributionFillEqually;

    self.rcPIDButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.rcPIDButton setTitle:@"RC: SpringBoard getpid" forState:UIControlStateNormal];
    [self.rcPIDButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.rcPIDButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    self.rcPIDButton.backgroundColor = [UIColor systemIndigoColor];
    self.rcPIDButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    self.rcPIDButton.layer.cornerRadius = 10;
    [self.rcPIDButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [self.rcPIDButton addTarget:self action:@selector(rcGetPIDTapped) forControlEvents:UIControlEventTouchUpInside];

    self.rcOverlayButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.rcOverlayButton setTitle:@"RC: Overlay demo" forState:UIControlStateNormal];
    [self.rcOverlayButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.rcOverlayButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    self.rcOverlayButton.backgroundColor = [UIColor systemIndigoColor];
    self.rcOverlayButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    self.rcOverlayButton.layer.cornerRadius = 10;
    [self.rcOverlayButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [self.rcOverlayButton addTarget:self action:@selector(rcOverlayTapped) forControlEvents:UIControlEventTouchUpInside];

    [rcStack addArrangedSubview:self.rcPIDButton];
    [rcStack addArrangedSubview:self.rcOverlayButton];
    [stack addArrangedSubview:rcStack];

    UIButton *fiveIconButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [fiveIconButton setTitle:@"Five icons (Home Screen)" forState:UIControlStateNormal];
    [fiveIconButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [fiveIconButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    fiveIconButton.backgroundColor = [UIColor systemTealColor];
    fiveIconButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    fiveIconButton.layer.cornerRadius = 10;
    [fiveIconButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [fiveIconButton addTarget:self action:@selector(fiveIconTapped) forControlEvents:UIControlEventTouchUpInside];
    self.fiveIconButton = fiveIconButton;
    [stack addArrangedSubview:fiveIconButton];

    UIButton *snowButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [snowButton setTitle:@"Snow (SpringBoard)" forState:UIControlStateNormal];
    [snowButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [snowButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    snowButton.backgroundColor = [UIColor systemCyanColor];
    snowButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    snowButton.layer.cornerRadius = 10;
    [snowButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [snowButton addTarget:self action:@selector(snowTapped) forControlEvents:UIControlEventTouchUpInside];
    self.snowButton = snowButton;
    [stack addArrangedSubview:snowButton];

    UILabel *rootHeadline = [self makeValueLabelWithFont:[UIFont systemFontOfSize:15 weight:UIFontWeightSemibold] color:[UIColor labelColor]];
    rootHeadline.text = @"Root with kernel R/W only (no code execution in the kernel)";
    [stack addArrangedSubview:rootHeadline];

    UILabel *rootNote = [self makeValueLabelWithFont:[UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    rootNote.text = @"• Cred race: a worker thread loops setgroups(); a writer zeroes cr_uid/cr_ruid of the credential model the kernel builds on the worker's "
                     "kernel stack, so the kernel installs a uid 0 credential itself. Dry-run only reads.\n"
                     "• Exec shim: fork, hold the child, set its p_ppid (proc+0x20) to 1, exec. Lets a non-platform parent exec a non-platform binary (depth one).";
    [stack addArrangedSubview:rootNote];

    UIStackView *rootStack = [[UIStackView alloc] init];
    rootStack.axis = UILayoutConstraintAxisHorizontal;
    rootStack.spacing = 12;
    rootStack.distribution = UIStackViewDistributionFillEqually;
    self.rootDryButton = [self makeActionButton:@"Cred race: dry-run" color:[UIColor systemOrangeColor] action:@selector(rootDryTapped)];
    self.rootLiveButton = [self makeActionButton:@"Cred race: LIVE (kernel writes)" color:[UIColor systemRedColor] action:@selector(rootLiveTapped)];
    [rootStack addArrangedSubview:self.rootDryButton];
    [rootStack addArrangedSubview:self.rootLiveButton];
    [stack addArrangedSubview:rootStack];

    self.shimPathField = [[UITextField alloc] init];
    self.shimPathField.text = @"/var/jb/usr/bin/true";
    self.shimPathField.placeholder = @"path of the binary the shim child execs";
    self.shimPathField.borderStyle = UITextBorderStyleRoundedRect;
    self.shimPathField.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.shimPathField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.shimPathField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.shimPathField.keyboardType = UIKeyboardTypeURL;
    self.shimPathField.returnKeyType = UIReturnKeyDone;
    [self.shimPathField addTarget:self action:@selector(shimPathFieldDone) forControlEvents:UIControlEventEditingDidEndOnExit];
    [self.shimPathField.heightAnchor constraintEqualToConstant:36].active = YES;
    [stack addArrangedSubview:self.shimPathField];

    UIStackView *shimStack = [[UIStackView alloc] init];
    shimStack.axis = UILayoutConstraintAxisHorizontal;
    shimStack.spacing = 12;
    shimStack.distribution = UIStackViewDistributionFillEqually;
    self.shimDryButton = [self makeActionButton:@"Shim: dry-run" color:[UIColor systemOrangeColor] action:@selector(shimDryTapped)];
    self.shimControlButton = [self makeActionButton:@"Shim: control" color:[UIColor systemGrayColor] action:@selector(shimControlTapped)];
    self.shimLiveButton = [self makeActionButton:@"Shim: LIVE (1 kwrite)" color:[UIColor systemRedColor] action:@selector(shimLiveTapped)];
    [shimStack addArrangedSubview:self.shimDryButton];
    [shimStack addArrangedSubview:self.shimControlButton];
    [shimStack addArrangedSubview:self.shimLiveButton];
    [stack addArrangedSubview:shimStack];

    self.logView = [[UITextView alloc] init];
    self.logView.editable = NO;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    self.logView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.logView.textColor = [UIColor labelColor];
    self.logView.layer.cornerRadius = 10;
    self.logView.textContainerInset = UIEdgeInsetsMake(10, 8, 10, 8);
    self.logView.text = @"";
    [self.logView.heightAnchor constraintGreaterThanOrEqualToConstant:320].active = YES;
    [stack addArrangedSubview:self.logView];

    [self updateButtonsForBusy:NO ready:NO];

    if (![self functionsAvailable]) {
        [self appendLog:[NSString stringWithFormat:@"ERROR: terminus.framework failed to load or missing symbols (handle=%p). %s", _krwHandle, _krwHandle ? "" : dlerror()]];
        self.statusLabel.text = @"Status: FRAMEWORK LOAD ERROR";
        self.statusLabel.textColor = [UIColor systemRedColor];
    } else {
        [self appendLog:@"terminus.framework loaded. Ready to initialize Terminus kernel R/W."];
    }
}

- (UIButton *)makeActionButton:(NSString *)title color:(UIColor *)color action:(SEL)action
{
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [button setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    button.backgroundColor = color;
    button.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    button.titleLabel.adjustsFontSizeToFitWidth = YES;
    button.titleLabel.minimumFontSize = 10;
    button.layer.cornerRadius = 10;
    [button.heightAnchor constraintEqualToConstant:44].active = YES;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)updateButtonsForBusy:(BOOL)busy ready:(BOOL)ready
{
    self.startButton.enabled = !busy && !ready && [self functionsAvailable];
    self.stopButton.enabled = !busy && ready;
    self.rcPIDButton.enabled = !busy && ready && [self functionsAvailable];
    self.rcOverlayButton.enabled = self.rcPIDButton.enabled;
    self.fiveIconButton.enabled = self.rcPIDButton.enabled;
    self.snowButton.enabled = self.rcPIDButton.enabled;
    self.rootDryButton.enabled = self.rcPIDButton.enabled;
    self.rootLiveButton.enabled = self.rcPIDButton.enabled;
    self.shimDryButton.enabled = self.rcPIDButton.enabled;
    self.shimControlButton.enabled = self.rcPIDButton.enabled;
    self.shimLiveButton.enabled = self.rcPIDButton.enabled;
}

- (void)shimPathFieldDone
{
    [self.shimPathField resignFirstResponder];
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[TerminusKRW] %@", line);
        NSDateFormatter *df = [NSDateFormatter new];
        df.dateFormat = @"HH:mm:ss.SSS";
        NSString *stamp = [df stringFromDate:[NSDate date]];
        NSString *entry = [NSString stringWithFormat:@"[%@] %@\n", stamp, line];
        if (self.autorunMode) {
            NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
            if (docs.length) {
                NSString *path = [docs stringByAppendingPathComponent:@"terminus_autorun.log"];
                NSFileManager *fm = [NSFileManager defaultManager];
                if (![fm fileExistsAtPath:path]) {
                    [fm createFileAtPath:path contents:nil attributes:nil];
                }
                NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
                if (fh) {
                    @try {
                        [fh seekToEndOfFile];
                        [fh writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]];
                    } @catch (__unused NSException *e) {}
                    [fh closeFile];
                }
            }
        }
        self.logView.text = [self.logView.text stringByAppendingString:entry];
        if (self.logView.text.length) {
            [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length - 1, 0)];
        }
    });
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (!self.autorunMode || self.autorunStarted) return;
    self.autorunStarted = YES;
    [self appendLog:@"[autorun] -terminus-autorun detected; starting krw_init"];
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self startTapped];
    });
}

#pragma mark - Actions

- (void)startTapped
{
    if (self.operationInFlight || ![self functionsAvailable]) return;
    self.operationInFlight = YES;
    [UIApplication sharedApplication].idleTimerDisabled = YES;
    self.statusLabel.text = @"Status: INITIALIZING…";
    self.statusLabel.textColor = [UIColor systemOrangeColor];
    [self updateButtonsForBusy:YES ready:NO];

    [self appendLog:@"=== Starting Terminus krw_init (ANE exploit + KASLR) ==="];
    [self appendLog:@"If prompted by iOS for local network / cellular permission, allow it so kernelcache can download."];
    if (self.autorunMode) {
        DOEnvironmentManager *environment = [DOEnvironmentManager sharedManager];
        [self appendLog:[NSString stringWithFormat:
            @"[autorun] environment: isSupported=%d canRunTerminusKRW=%d arm64e=%d SPTM=%d",
            environment.isSupported, environment.canRunTerminusKRW,
            environment.isArm64e, environment.isSPTM]];
    }

    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;

        int status = self.krwInitFn(^(NSString *line) {
            [self appendLog:line];
        });

        if (status != 0) {
            NSString *err = self.krwLastErrorFn ? self.krwLastErrorFn() : nil;
            [self appendLog:[NSString stringWithFormat:@"krw_init FAILED (status=%d): %@", status, err.length ? err : @"(no error string)"]];
            // Make sure partial state is cleaned up
            if (self.krwDeinitFn) {
                int dr = self.krwDeinitFn();
                [self appendLog:[NSString stringWithFormat:@"krw_deinit cleanup after failure: %d", dr]];
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.text = @"Status: FAILED (see log)";
                self.statusLabel.textColor = [UIColor systemRedColor];
                self.verifyLabel.text = @"Kread check:   FAILED";
                self.verifyLabel.textColor = [UIColor systemRedColor];
                self.operationInFlight = NO;
                [self updateButtonsForBusy:NO ready:NO];
                if (self.autorunMode) {
                    [self appendLog:@"[autorun] krw_init failed; exiting 1"];
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        exit(1);
                    });
                }
            });
            return;
        }

        DOTerminusKRWInfo info = self.krwInfoFn();
        [self appendLog:[NSString stringWithFormat:@"krw_init succeeded! kernelBase=0x%016llx kernelSlide=0x%016llx", info.kernelBase, info.kernelSlide]];

        // Non-destructive verification: read Mach-O header at runtime kernel base
        uint32_t magic = 0;
        int rr = self.krwKreadbufFn(info.kernelBase, &magic, sizeof(magic));
        BOOL magicOK = (rr == 0 && magic == MH_MAGIC_64);
        [self appendLog:[NSString stringWithFormat:@"krw_kreadbuf(base, 4) -> ret=%d magic=0x%08x (expected 0x%08x) %@", rr, magic, (uint32_t)MH_MAGIC_64, magicOK ? @"OK" : @"MISMATCH"]];

        dispatch_async(dispatch_get_main_queue(), ^{
            self.kernelBaseLabel.text = [NSString stringWithFormat:@"Kernel base:   0x%016llx", info.kernelBase];
            self.kernelSlideLabel.text = [NSString stringWithFormat:@"Kernel slide:  0x%016llx", info.kernelSlide];
            if (magicOK) {
                self.statusLabel.text = @"Status: KRW ACTIVE ✓";
                self.statusLabel.textColor = [UIColor systemGreenColor];
                self.verifyLabel.text = @"Kread check:   MH_MAGIC_64 verified ✓";
                self.verifyLabel.textColor = [UIColor systemGreenColor];
            } else {
                self.statusLabel.text = @"Status: ACTIVE (verify mismatch)";
                self.statusLabel.textColor = [UIColor systemOrangeColor];
                self.verifyLabel.text = [NSString stringWithFormat:@"Kread check:   ret=%d magic=0x%08x", rr, magic];
                self.verifyLabel.textColor = [UIColor systemOrangeColor];
            }
            self.operationInFlight = NO;
            [self updateButtonsForBusy:NO ready:YES];
            if (self.autorunMode) {
                if (self.autorunRC) {
                    NSInteger mode = 0;
                    if ([[[NSProcessInfo processInfo] arguments] containsObject:@"-rc-overlay-autorun"]) mode = 1;
                    else if ([[[NSProcessInfo processInfo] arguments] containsObject:@"-five-icon-autorun"]) mode = 2;
                    else if ([[[NSProcessInfo processInfo] arguments] containsObject:@"-snow-autorun"]) mode = 3;
                    [self appendLog:[NSString stringWithFormat:@"[autorun] KRW ready; running RemoteCall %@",
                                     mode == 3 ? @"snow demo" : (mode == 2 ? @"five-icon demo" : (mode == 1 ? @"overlay demo" : @"getpid self-test"))]];
                    [self runRCOperation:mode completion:^(BOOL rcOK) {
                        [self stopKRWWithCompletion:^{
                            int code = (magicOK && rcOK && self.lastDeinitStatus == 0) ? 0 : 5;
                            [self appendLog:[NSString stringWithFormat:@"[autorun] rcOK=%d deinit=%d exit=%d", rcOK ? 1 : 0, self.lastDeinitStatus, code]];
                            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                                exit(code);
                            });
                        }];
                    }];
                } else if (self.autorunRootDry) {
                    // Headless check of both root primitives without any kernel write:
                    // cred-race dry-run, then the exec shim dry-run (child never execs).
                    [self appendLog:@"[autorun] KRW ready; running root dry-runs"];
                    KRWDuoCredRacePlan plan;
                    memset(&plan, 0, sizeof(plan));
                    NSError *raceError = nil;
                    BOOL raceOK = krw_duo_cred_race_dryrun(^(NSString *line) {
                        [self appendLog:line];
                    }, &plan, &raceError);
                    [self appendLog:[NSString stringWithFormat:@"[autorun] cred race dry-run=%d %@", raceOK ? 1 : 0,
                                     raceError ? raceError.localizedDescription : @""]];
                    KRWDuoPpidShimReport shim;
                    memset(&shim, 0, sizeof(shim));
                    NSError *shimError = nil;
                    BOOL shimOK = krw_duo_ppid_shim(KRWDuoPpidShimDryRun, "/var/jb/usr/bin/true", NULL, NULL, 5000,
                                                    ^(NSString *line) { [self appendLog:line]; }, &shim, &shimError);
                    [self appendLog:[NSString stringWithFormat:@"[autorun] exec shim dry-run=%d %@", shimOK ? 1 : 0,
                                     shimError ? shimError.localizedDescription : @""]];
                    int dryCode = (magicOK && raceOK && shimOK) ? 0 : 6;
                    [self stopKRWWithCompletion:^{
                        int code = (self.lastDeinitStatus == 0) ? dryCode : 7;
                        [self appendLog:[NSString stringWithFormat:@"[autorun] race=%d shim=%d deinit=%d exit=%d",
                                         raceOK ? 1 : 0, shimOK ? 1 : 0, self.lastDeinitStatus, code]];
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            exit(code);
                        });
                    }];
                } else {
                    [self appendLog:[NSString stringWithFormat:@"[autorun] init done magicOK=%d; running krw_deinit", magicOK ? 1 : 0]];
                    [self stopKRWWithCompletion:^{
                        int code = (magicOK && self.lastDeinitStatus == 0) ? 0 : (magicOK ? 3 : 4);
                        [self appendLog:[NSString stringWithFormat:@"[autorun] deinit status=%d exit=%d", self.lastDeinitStatus, code]];
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            exit(code);
                        });
                    }];
                }
            }
        });
    });
}

- (void)stopTapped
{
    krw_duo_cred_race_request_stop();
    [self stopKRWWithCompletion:nil];
}

#pragma mark - RemoteCall (Terminus demo engine, Duo layout)

- (void)rcGetPIDTapped
{
    [self runRCOperation:0 completion:nil];
}

- (void)rcOverlayTapped
{
    [self runRCOperation:1 completion:nil];
}

- (void)fiveIconTapped
{
    [self runRCOperation:2 completion:nil];
}

- (void)snowTapped
{
    [self runRCOperation:3 completion:nil];
}

- (void)runRCOperation:(NSInteger)mode completion:(void (^)(BOOL passed))completion
{
    if (!self.krwIsReadyFn || !self.krwIsReadyFn()) {
        [self appendLog:@"RemoteCall: start KRW first"];
        if (completion) completion(NO);
        return;
    }
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    [self appendLog:[NSString stringWithFormat:@"=== RemoteCall %@: resolving live layout ===",
                     mode == 3 ? @"snow" : (mode == 2 ? @"five-icon" : (mode == 1 ? @"overlay" : @"getpid"))]];

    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        __block BOOL passed = NO;
        __block pid_t remotePID = -1;
        __block NSError *error = nil;

        void (^finish)(void) = ^{
            dispatch_async(dispatch_get_main_queue(), ^{
                self.operationInFlight = NO;
                [self updateButtonsForBusy:NO ready:YES];
                if (completion) completion(passed);
            });
        };

        NSString *layoutError = nil;
        if (!RCDemoResolveTarget(&layoutError)) {
            [self appendLog:[NSString stringWithFormat:@"RC layout resolve FAILED: %@", layoutError ?: @"unknown"]];
            finish();
            return;
        }
        const RCDemoLayout *layout = RCDemoCurrentLayout();
        [self appendLog:[NSString stringWithFormat:@"RC target=%@ va_bits=%u self_proc=0x%llx self_task=0x%llx",
                         RCDemoCurrentTarget() == RCDemoTargetDuo ? @"Duo" : @"legacy/unsupported",
                         layout ? layout->kernel_va_bits : 0,
                         layout ? layout->self_proc : 0,
                         layout ? layout->self_task : 0]];
        if (RCDemoCurrentTarget() != RCDemoTargetDuo) {
            [self appendLog:@"RemoteCall: this build supports the Duo layout only"];
            finish();
            return;
        }

        RCDuoWorkerIOPrepareLocalToken();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            RCDuoWorkerIOServer();
        });

        RCDuoWorkerIO io = {.fd = -1};
        BOOL connected = RCDuoWorkerIOConnect(&io, NULL, &error);
        [self appendLog:[NSString stringWithFormat:@"RC worker connect=%d %@", connected ? 1 : 0,
                         error ? error.localizedDescription : @""]];
        BOOL attached = connected && krw_duo_attach_worker_io(&io, &error);
        [self appendLog:[NSString stringWithFormat:@"RC attach=%d %@", attached ? 1 : 0,
                         error ? error.localizedDescription : @""]];
        if (attached) {
            if (mode == 3) {
                passed = krw_duo_snow_demo(^(NSString *line) {
                    [self appendLog:line];
                }, &error);
            } else if (mode == 2) {
                passed = krw_duo_five_icon_demo(^(NSString *line) {
                    [self appendLog:line];
                }, &error);
            } else if (mode == 1) {
                passed = krw_duo_remote_call(^(NSInteger stage) {
                    [self appendLog:[NSString stringWithFormat:@"RC overlay stage=%ld", (long)stage]];
                }, ^(NSString *line) {
                    [self appendLog:line];
                }, &error);
            } else {
                passed = krw_duo_getpid(&remotePID, ^(NSString *line) {
                    [self appendLog:line];
                }, &error);
            }
            krw_duo_detach_worker_io();
        }
        if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        [self appendLog:[NSString stringWithFormat:@"RemoteCall %@: %@ remotePID=%d %@",
                         mode == 3 ? @"snow" : (mode == 2 ? @"five-icon" : (mode == 1 ? @"overlay" : @"getpid")),
                         passed ? @"PASS" : @"FAIL", remotePID,
                         error ? error.localizedDescription : @""]];
        finish();
    });
}

#pragma mark - Root primitives (kR/W only; sptm-research B7)

- (BOOL)rootPrimitivePreconditions:(NSString **)error
{
    if (![self functionsAvailable]) {
        if (error) *error = @"terminus.framework is not loaded";
        return NO;
    }
    if (!self.krwIsReadyFn || !self.krwIsReadyFn()) {
        if (error) *error = @"start KRW first";
        return NO;
    }
    if (self.operationInFlight) {
        if (error) *error = @"another operation is running";
        return NO;
    }
    return YES;
}

- (void)finishRootOperation
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.operationInFlight = NO;
        [self updateButtonsForBusy:NO ready:(self.krwIsReadyFn && self.krwIsReadyFn())];
    });
}

- (void)rootDryTapped
{
    NSString *problem = nil;
    if (![self rootPrimitivePreconditions:&problem]) {
        if (problem) [self appendLog:[NSString stringWithFormat:@"cred race dry-run: %@", problem]];
        return;
    }
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    [self appendLog:@"=== Root: cred model race DRY-RUN (kernel reads only) ==="];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        KRWDuoCredRacePlan plan;
        memset(&plan, 0, sizeof(plan));
        NSError *error = nil;
        BOOL ok = krw_duo_cred_race_dryrun(^(NSString *line) {
            [self appendLog:line];
        }, &plan, &error);
        [self appendLog:[NSString stringWithFormat:@"cred race dry-run %@%@ %@", ok ? @"PASSED" : @"FAILED",
                          ok ? [NSString stringWithFormat:@" (anchors %u, closure live %u/%u, write target 0x%016llx)",
                                plan.anchorsChecked, plan.present, plan.samples, plan.writeAddress] : @"",
                          error ? error.localizedDescription : @""]];
        self.rootDryrunPassed = ok;
        [self finishRootOperation];
    });
}

- (void)rootLiveTapped
{
    NSString *problem = nil;
    if (![self rootPrimitivePreconditions:&problem]) {
        if (problem) [self appendLog:[NSString stringWithFormat:@"cred race LIVE: %@", problem]];
        return;
    }
    if (!krw_duo_cred_race_has_valid_plan()) {
        [self appendLog:@"cred race LIVE: run the dry-run first"];
        return;
    }
    NSString *message = @"Until getuid() returns 0, a writer thread stores 8 zero bytes about every 5 µs at the "
                         "credential model on the worker thread's kernel stack. The address was validated by the dry-run; "
                         "a wrong address would corrupt kernel memory and can panic the device (it reboots). Stop & Restore ends the race.";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"LIVE: write to a kernel stack"
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Run LIVE race" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        [weakSelf runCredRaceLive];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)runCredRaceLive
{
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    self.stopButton.enabled = YES;
    [self appendLog:@"=== Root: cred model race LIVE (press Stop & Restore to abort) ==="];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        KRWDuoCredRaceResult result;
        memset(&result, 0, sizeof(result));
        NSError *error = nil;
        BOOL ok = krw_duo_cred_race_live(15, 5000000, ^(NSString *line) {
            [self appendLog:line];
        }, &result, &error);
        [self appendLog:[NSString stringWithFormat:@"cred race LIVE %@: %llu writes in %.3f s, getuid()=%u geteuid()=%u, kernel cr_uid=%u%@",
                          ok ? @"WON" : @"not won", (unsigned long long)result.writes, result.seconds,
                          result.uidAfter, result.euidAfter, result.kernelCrUid,
                          (!ok && error) ? [NSString stringWithFormat:@" (%@)", error.localizedDescription] : @""]];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                self.statusLabel.text = @"Status: KRW ACTIVE · uid 0 ✓";
            }
            [self finishRootOperation];
        });
    });
}

- (void)runShimMode:(KRWDuoPpidShimMode)mode
{
    if (self.operationInFlight) return;
    [self.shimPathField resignFirstResponder];
    NSString *path = [self.shimPathField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (path.length == 0) {
        [self appendLog:@"shim: enter a binary path first"];
        return;
    }
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    static NSString *const names[] = { @"DRY-RUN (no write, no exec)", @"CONTROL (exec without the write)", @"LIVE (1 kwrite + exec)" };
    [self appendLog:[NSString stringWithFormat:@"=== Exec shim %@: %@ ===", names[mode], path]];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        KRWDuoPpidShimReport report;
        memset(&report, 0, sizeof(report));
        NSError *error = nil;
        BOOL ok = krw_duo_ppid_shim(mode, path.fileSystemRepresentation, NULL, NULL, 5000, ^(NSString *line) {
            [self appendLog:line];
        }, &report, &error);
        [self appendLog:[NSString stringWithFormat:@"shim %@: child %d, proc 0x%016llx, p_pid=%u p_ppid %u -> %u, %@, %@%@",
                          ok ? @"done" : @"FAILED", report.childPid, report.childProc, report.pidSeen, report.ppidSeen,
                          report.ppidAfter,
                          report.execSucceeded ? @"exec OK" : (mode == KRWDuoPpidShimDryRun ? @"no exec (dry-run)" :
                              [NSString stringWithFormat:@"exec errno %d", report.execErrno]),
                          report.reaped ? [NSString stringWithFormat:@"exit %d", report.exitCode] : @"still running",
                          (!ok && error) ? [NSString stringWithFormat:@" (%@)", error.localizedDescription] : @""]];
        [self finishRootOperation];
    });
}

- (void)shimDryTapped
{
    NSString *problem = nil;
    if (![self rootPrimitivePreconditions:&problem]) {
        if (problem) [self appendLog:[NSString stringWithFormat:@"shim dry-run: %@", problem]];
        return;
    }
    [self runShimMode:KRWDuoPpidShimDryRun];
}

- (void)confirmShimMode:(KRWDuoPpidShimMode)mode
{
    NSString *problem = nil;
    if (![self rootPrimitivePreconditions:&problem]) {
        if (problem) [self appendLog:[NSString stringWithFormat:@"shim: %@", problem]];
        return;
    }
    NSString *path = self.shimPathField.text ?: @"";
    BOOL live = mode == KRWDuoPpidShimLive;
    NSString *message = live ?
        [NSString stringWithFormat:@"Forks a child, holds it, writes 1 into its p_ppid (proc+0x20) with one 4-byte kwrite, then execs:\n%@\nThe exec'd program reports getppid() == 1. The write is to the regular proc zone and is verified by read-back.", path] :
        [NSString stringWithFormat:@"Forks a child and execs it WITHOUT the p_ppid write, to capture the baseline result for:\n%@", path];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:live ? @"Shim LIVE: one kernel write, then exec" : @"Shim control: exec without the write"
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:live ? @"Write and exec" : @"Exec" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        [weakSelf runShimMode:mode];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)shimControlTapped
{
    [self confirmShimMode:KRWDuoPpidShimControl];
}

- (void)shimLiveTapped
{
    [self confirmShimMode:KRWDuoPpidShimLive];
}

- (void)stopKRWWithCompletion:(dispatch_block_t _Nullable)completion
{
    if (!self.krwDeinitFn) {
        if (completion) completion();
        return;
    }
    self.statusLabel.text = @"Status: STOPPING…";
    self.statusLabel.textColor = [UIColor systemOrangeColor];
    self.startButton.enabled = NO;
    self.stopButton.enabled = NO;

    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        int status = 0;
        if (self) krw_duo_cred_race_stop();
        if (self && self.krwIsReadyFn && self.krwIsReadyFn()) {
            [self appendLog:@"=== Running krw_deinit (restoring kernel socket queue) ==="];
            status = self.krwDeinitFn();
            [self appendLog:[NSString stringWithFormat:@"krw_deinit returned %d", status]];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self) {
                self.lastDeinitStatus = status;
                self.statusLabel.text = (status == 0) ? @"Status: INACTIVE (restored)" : @"Status: DEINIT WARNING";
                self.statusLabel.textColor = [UIColor secondaryLabelColor];
                self.verifyLabel.text = @"Kread check:   —";
                self.verifyLabel.textColor = [UIColor labelColor];
                [UIApplication sharedApplication].idleTimerDisabled = NO;
                self.operationInFlight = NO;
                [self updateButtonsForBusy:NO ready:NO];
            }
            if (completion) completion();
        });
    });
}

- (void)stopKRWSilent
{
    if (!self.krwIsReadyFn || !self.krwDeinitFn) return;
    // A running race ends within milliseconds of the flag; the join happens on the serial queue.
    krw_duo_cred_race_request_stop();
    dispatch_async(self.workerQueue, ^{
        krw_duo_cred_race_stop();
        if (self.krwIsReadyFn() && self.krwDeinitFn()) {
            int r = self.krwDeinitFn();
            NSLog(@"[TerminusKRW] background/exit krw_deinit -> %d", r);
        }
    });
}

#pragma mark - Lifecycle safety

- (void)onDidEnterBackground
{
    if (!self.krwIsReadyFn || !self.krwDeinitFn) return;
    krw_duo_cred_race_request_stop();
    UIApplication *app = [UIApplication sharedApplication];
    __block UIBackgroundTaskIdentifier task = [app beginBackgroundTaskWithExpirationHandler:^{
        // Expiration handler runs on main queue; nothing else to do, serial queue already deiniting
    }];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (self) krw_duo_cred_race_stop();
        if (self && self.krwIsReadyFn && self.krwDeinitFn && self.krwIsReadyFn()) {
            int r = self.krwDeinitFn();
            [self appendLog:[NSString stringWithFormat:@"App backgrounded -> automatic krw_deinit (%d)", r]];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication sharedApplication].idleTimerDisabled = NO;
            if (self) {
                self.statusLabel.text = @"Status: INACTIVE (backgrounded)";
                self.statusLabel.textColor = [UIColor secondaryLabelColor];
                self.operationInFlight = NO;
                [self updateButtonsForBusy:NO ready:NO];
            }
            if (task != UIBackgroundTaskInvalid) {
                [app endBackgroundTask:task];
                task = UIBackgroundTaskInvalid;
            }
        });
    });
}

- (void)onWillTerminate
{
    krw_duo_cred_race_request_stop();
    krw_duo_cred_race_stop();
    if (self.krwIsReadyFn && self.krwDeinitFn && self.krwIsReadyFn()) {
        // Best-effort synchronous restore before exit
        self.krwDeinitFn();
    }
}

@end
