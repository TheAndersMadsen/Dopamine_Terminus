//
//  DOTerminusKRWViewController.m
//  Dopamine (iPhone Duo / Terminus KRW Edition)
//

#import "DOTerminusKRWViewController.h"
#import "../Jailbreak/DOEnvironmentManager.h"
#import "../Exploits/terminus/rc/demo_target.h"
#import "../Exploits/terminus/rc/remotecall/duo_milestone.h"
#import "../Exploits/terminus/rc/remotecall/duo_worker_io.h"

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
@property (nonatomic) BOOL autorunStarted;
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
    self.autorunMode = self.autorunRC || [[[NSProcessInfo processInfo] arguments] containsObject:@"-terminus-autorun"];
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

- (void)updateButtonsForBusy:(BOOL)busy ready:(BOOL)ready
{
    self.startButton.enabled = !busy && !ready && [self functionsAvailable];
    self.stopButton.enabled = !busy && ready;
    self.rcPIDButton.enabled = !busy && ready && [self functionsAvailable];
    self.rcOverlayButton.enabled = self.rcPIDButton.enabled;
    self.fiveIconButton.enabled = self.rcPIDButton.enabled;
    self.snowButton.enabled = self.rcPIDButton.enabled;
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
    dispatch_async(self.workerQueue, ^{
        if (self.krwIsReadyFn() && self.krwDeinitFn) {
            int r = self.krwDeinitFn();
            NSLog(@"[TerminusKRW] background/exit krw_deinit -> %d", r);
        }
    });
}

#pragma mark - Lifecycle safety

- (void)onDidEnterBackground
{
    if (!self.krwIsReadyFn || !self.krwDeinitFn) return;
    UIApplication *app = [UIApplication sharedApplication];
    __block UIBackgroundTaskIdentifier task = [app beginBackgroundTaskWithExpirationHandler:^{
        // Expiration handler runs on main queue; nothing else to do, serial queue already deiniting
    }];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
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
    if (self.krwIsReadyFn && self.krwDeinitFn && self.krwIsReadyFn()) {
        // Best-effort synchronous restore before exit
        self.krwDeinitFn();
    }
}

@end
