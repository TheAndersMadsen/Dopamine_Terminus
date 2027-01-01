//
//  DOTerminusKRWViewController.m
//  Dopamine (iPhone Duo / Terminus KRW Edition)
//

#import "DOTerminusKRWViewController.h"
#import "../Jailbreak/DOEnvironmentManager.h"
#import "../Exploits/terminus/rc/demo_target.h"
#import "../Exploits/terminus/rc/remotecall/duo_milestone.h"
#import "../Exploits/terminus/rc/remotecall/duo_worker_io.h"
#import "../Exploits/terminus/rc/kcall/duo_kcall.h"

#import <dlfcn.h>
#import <mach-o/loader.h>
#import <stdint.h>
#import <string.h>
#import <sys/sysctl.h>
#import <IOKit/IOKitLib.h>
#import <sys/utsname.h>
#import <unistd.h>
#import <errno.h>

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

// KRW Lab actions that target launchd instead of SpringBoard.
enum {
    DOTerminusLaunchdDryRun = 0,
    DOTerminusLaunchdGetPID = 1,
    DOTerminusLaunchdRootProof = 2,
    DOTerminusLaunchdSandboxToken = 3,
    DOTerminusLaunchdAGXRingProbe = 9,
    // KRW Lab actions of the kcall / blessing layer (kernel reads only on this build).
    DOTerminusKcallDryRun = 10,
    DOTerminusKcallCall = 11,
    DOTerminusBlessDryRun = 12,
};

static NSString *const DOTerminusLaunchdScriptName = @"duo_root_script.sh";
static NSString *const DOTerminusLaunchdLocalProofName = @"duo_root_proof";
static NSString *const DOTerminusLaunchdTokenName = @"duo_root_token";
static NSString *const DOTerminusLaunchdDocumentsPlaceholder = @"@@APP_DOCUMENTS@@";

static NSError *DOTerminusLaunchdError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"com.opa334.dopamine.terminus-krw-lab" code:code
                            userInfo:@{NSLocalizedDescriptionKey: message}];
}

// One launchd action, run on the caller's queue. Returns YES only when the
// action and its own verification passed.
static NSString *const DOTerminusLaunchdPolicyPrefix = @"-launchd-thread-policy=";

// Read-only: is XNU's firmware ring the one the GPU firmware publishes to?
static BOOL DOTerminusRunAGXRingProbe(krw_log_block_t logger, NSError **error) {
    // IOServiceMatching's dictionary is consumed by IOServiceGetMatchingService.
    CFMutableDictionaryRef matching = IOServiceMatching("AGXAcceleratorG19P");
    mach_port_t service = IOServiceGetMatchingService(kIOMainPortDefault, matching);
    if (service == MACH_PORT_NULL) {
        if (error) *error = DOTerminusLaunchdError(6, @"IOServiceGetMatchingService found no AGXAcceleratorG19P");
        return NO;
    }
    // IOObjectCopyClass asks the kernel for the object's class. The registry
    // property IOObjectClass came back empty on the Duo (run 19:16).
    NSString *objectClass = CFBridgingRelease(IOObjectCopyClass(service));
    logger([NSString stringWithFormat:@"AGX ring probe: service port 0x%x class %@", service, objectClass ?: @"(none)"]);
    // The class is checked in the registry before anything is read from the
    // kernel object: +0x558 is a field of AGXAcceleratorG19P only.
    if (![objectClass isEqualToString:@"AGXAcceleratorG19P"]) {
        IOObjectRelease(service);
        if (error) *error = DOTerminusLaunchdError(6, [NSString stringWithFormat:
            @"the service is of class %@, not AGXAcceleratorG19P", objectClass ?: @"(none)"]);
        return NO;
    }
    BOOL same = NO;
    NSError *probeError = nil;
    BOOL passed = krw_duo_agx_ring_probe(service, logger, &same, &probeError);
    IOObjectRelease(service);
    if (error && probeError) *error = probeError;
    return passed;
}

static NSString *DOTerminusKcallModeName(NSInteger mode)
{
    switch (mode) {
    case DOTerminusKcallDryRun: return @"kcall dry-run (read-only)";
    case DOTerminusKcallCall: return @"kcall: one side-effect-free call";
    case DOTerminusBlessDryRun: return @"bless dry-run (read-only)";
    default: return @"unknown";
    }
}

static BOOL DOTerminusRunKcallAction(NSInteger mode, pid_t blessPid, krw_log_block_t logger, NSError **error)
{
    if (mode == DOTerminusKcallDryRun) return krw_duo_kcall_dryrun(logger, NULL, error);
    if (mode == DOTerminusBlessDryRun) {
        return krw_duo_bless_dryrun(blessPid > 0 ? blessPid : getpid(), logger, NULL, error);
    }
    // One side-effect-free call: proc_pid(our proc) must answer with our own pid. The
    // dry-run gates it; krw_duo_kcall refuses (no EL1 mechanism) without touching the kernel.
    KRWDuoKCallPlan plan;
    if (!krw_duo_kcall_dryrun(logger, &plan, error)) return NO;
    uint64_t argument = plan.proc;
    uint64_t result = 0;
    if (!krw_duo_kcall(0xfffffe000b17ae50ull + plan.slide, &argument, 1, &result, logger, error)) return NO;
    if (logger) logger([NSString stringWithFormat:@"kcall proc_pid(0x%016llx) = %llu (this process is pid %d)",
                        (unsigned long long)plan.proc, (unsigned long long)result, plan.pid]);
    return result == (uint64_t)plan.pid;
}

static BOOL DOTerminusRunLaunchdAction(NSInteger mode, krw_log_block_t logger, NSError **error) {
    if (mode == DOTerminusLaunchdAGXRingProbe) return DOTerminusRunAGXRingProbe(logger, error);
    RCDuoLaunchdOptions options;
    memset(&options, 0, sizeof(options));
    // -launchd-thread-policy=stable|main|active-worker (default stable).
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:DOTerminusLaunchdPolicyPrefix]) continue;
        NSString *name = [argument substringFromIndex:DOTerminusLaunchdPolicyPrefix.length];
        RCDuoLaunchdThreadPolicy policy;
        if (krw_duo_launchd_thread_policy_named(name, &policy)) {
            options.threadPolicy = policy;
        } else {
            logger([NSString stringWithFormat:
                @"launchd: unknown thread policy '%@' (stable, main, active-worker); using stable", name]);
        }
    }
    if (mode == DOTerminusLaunchdDryRun) {
        options.dryRun = YES;
        return krw_duo_launchd_session(NULL, 0, &options, logger, error);
    }
    if (mode == DOTerminusLaunchdGetPID) {
        return krw_duo_launchd_session(NULL, 0, &options, logger, error);
    }
    NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (documents.length == 0) {
        if (error) *error = DOTerminusLaunchdError(1, @"the app's Documents directory is unavailable");
        return NO;
    }
    NSFileManager *manager = NSFileManager.defaultManager;
    NSString *proofPath = krw_duo_launchd_proof_path();
    NSString *markerPath = krw_duo_launchd_marker_path();

    if (mode == DOTerminusLaunchdSandboxToken) {
        // launchd is entitled to issue sandbox extensions. It writes one for
        // "/" of the class the app-container profile references, and this
        // process consumes it, which is how the sandboxed app gets to read
        // the proof files afterwards.
        NSString *tokenPath = [documents stringByAppendingPathComponent:DOTerminusLaunchdTokenName];
        [manager removeItemAtPath:tokenPath error:nil];
        RCDuoLaunchdRequest issue;
        memset(&issue, 0, sizeof(issue));
        issue.kind = RCDuoLaunchdRequestIssueToken;
        issue.path = "/";
        issue.tokenClass = "com.apple.app-sandbox.read-write";
        issue.tokenOutputPath = tokenPath.fileSystemRepresentation;
        if (!krw_duo_launchd_session(&issue, 1, &options, logger, error)) return NO;
        NSString *token = [NSString stringWithContentsOfFile:tokenPath encoding:NSUTF8StringEncoding error:nil];
        if (token.length == 0) {
            if (error) *error = DOTerminusLaunchdError(2, @"launchd issued no token text");
            return NO;
        }
        int64_t (*consume)(const char *) = NULL;
        void *symbol = dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
        if (symbol) memcpy(&consume, &symbol, sizeof(symbol));
        if (!consume) {
            if (error) *error = DOTerminusLaunchdError(2, @"sandbox_extension_consume is unavailable");
            return NO;
        }
        int64_t handle = consume(token.UTF8String);
        logger([NSString stringWithFormat:@"launchd token: consumed in this app, handle=%lld", (long long)handle]);
        if (handle < 0) {
            if (error) *error = DOTerminusLaunchdError(3, @"this app did not accept the launchd-issued token");
            return NO;
        }
        return YES;
    }

    // Root proof: stale files go first, then launchd runs the script.
    NSString *scriptPath = [documents stringByAppendingPathComponent:DOTerminusLaunchdScriptName];
    if (![manager fileExistsAtPath:scriptPath]) {
        NSData *script = [krw_duo_launchd_default_script(documents) dataUsingEncoding:NSUTF8StringEncoding];
        [manager createFileAtPath:scriptPath contents:script attributes:nil];
        logger(@"launchd root proof: wrote the default script to Documents/duo_root_script.sh");
    }
    NSString *script = [[NSString stringWithContentsOfFile:scriptPath encoding:NSUTF8StringEncoding error:nil]
        stringByReplacingOccurrencesOfString:DOTerminusLaunchdDocumentsPlaceholder withString:documents];
    if (script.length == 0 || script.length > 3000) {
        if (error) *error = DOTerminusLaunchdError(4, @"duo_root_script.sh is empty or longer than 3000 bytes");
        return NO;
    }
    NSString *localProof = [documents stringByAppendingPathComponent:DOTerminusLaunchdLocalProofName];
    [manager removeItemAtPath:localProof error:nil];
    const char *argv[4] = {"sh", "-c", script.UTF8String, NULL};
    RCDuoLaunchdRequest requests[3];
    memset(requests, 0, sizeof(requests));
    requests[0].kind = RCDuoLaunchdRequestUnlink;
    requests[0].path = proofPath.UTF8String;
    requests[1].kind = RCDuoLaunchdRequestUnlink;
    requests[1].path = markerPath.UTF8String;
    requests[2].kind = RCDuoLaunchdRequestSpawn;
    requests[2].path = "/bin/sh";
    requests[2].argv = argv;
    requests[2].flags = RCDuoLaunchdSpawnPersonaRoot;
    logger([NSString stringWithFormat:
        @"launchd root proof: from this app access(/bin/sh)=%d errno=%d access(/bin)=%d errno=%d",
        access("/bin/sh", F_OK), errno, access("/bin", F_OK), errno]);
    // One launchd session per process (the worker I/O token is single-use),
    // so the spawn target is chosen before the session, never retried after.
    // /bin/sh does not exist on iOS 27.2.1: this app and launchd both get
    // ENOENT for it while /bin itself is there (device run 19:16). Without a
    // shell the proof child is this app's own binary, started by launchd as a
    // root, unsandboxed child; it writes the proof before UIKit starts.
    BOOL haveShell = access("/bin/sh", F_OK) == 0;
    const char *envp[64];
    const char *selfArgv[3];
    if (!haveShell) {
        NSString *executable = NSBundle.mainBundle.executablePath;
        NSArray<NSString *> *environment = [[krw_duo_launchd_default_environment()
            arrayByAddingObject:[NSString stringWithFormat:@"DUO_ROOT_PROOF_DIR=%@", documents]]
            arrayByAddingObject:@"DUO_ROOT_PROOF_SOURCE=app-binary"];
        if (environment.count >= 64) {
            if (error) *error = DOTerminusLaunchdError(7, @"the spawn environment is too long");
            return NO;
        }
        for (NSUInteger index = 0; index < environment.count; ++index) {
            envp[index] = environment[index].UTF8String;
        }
        envp[environment.count] = NULL;
        selfArgv[0] = executable.UTF8String;
        selfArgv[1] = "-root-child-autorun";
        selfArgv[2] = NULL;
        requests[2].path = executable.UTF8String;
        requests[2].argv = selfArgv;
        requests[2].envp = envp;
        logger([NSString stringWithFormat:
            @"launchd root proof: no /bin/sh on this system; launchd will exec %@ -root-child-autorun (the user's script is not run)", executable]);
    } else {
        logger(@"launchd root proof: clearing stale proof files, then posix_spawn /bin/sh -c <script> from launchd");
    }
    BOOL spawned = krw_duo_launchd_session(requests, 3, &options, logger, error);
    logger([NSString stringWithFormat:
        @"launchd root proof: posix_spawn=%d (the pid cell stays in launchd's buffer and is not read back)",
        requests[2].status]);
    if (!spawned || requests[2].status != 0) return NO;
    logger(@"launchd root proof: waiting for the proof");

    // The child runs on its own. Its copy in this app's container is the
    // only proof this sandboxed process can read without a token.
    NSString *localText = nil;
    for (unsigned tick = 0; tick < 100 && localText.length == 0; ++tick) {
        localText = [NSString stringWithContentsOfFile:localProof encoding:NSUTF8StringEncoding error:nil];
        if (localText.length == 0) usleep(50000);
    }
    if (localText.length) {
        logger([NSString stringWithFormat:@"launchd root proof (app copy):\n%@", localText]);
    }
    RCDuoLaunchdRequest checks[3];
    memset(checks, 0, sizeof(checks));
    checks[0].kind = RCDuoLaunchdRequestAccess;
    checks[0].path = proofPath.UTF8String;
    checks[1].kind = RCDuoLaunchdRequestFileSize;
    checks[1].path = proofPath.UTF8String;
    checks[2].kind = RCDuoLaunchdRequestAccess;
    checks[2].path = markerPath.UTF8String;
    logger(@"launchd root proof: verifying through launchd (access / size / marker)");
    NSError *verifyError = nil;
    BOOL verified = NO;
    if (localText.length == 0) {
        verified = krw_duo_launchd_session(checks, 3, &options, logger, &verifyError);
    }
    BOOL localPassed = localText.length > 0 && [localText containsString:@"uid=0"];
    logger([NSString stringWithFormat:@"launchd root proof: %@ local_copy=%d uid0_in_copy=%d access=%d size=%d marker_access=%d %@",
            (localPassed || verified) ? @"PASS" : @"FAIL", localText.length > 0, localPassed,
            checks[0].status, checks[1].status, checks[2].status,
            verified ? @"" : (verifyError ? verifyError.localizedDescription : @"")]);
    if (!(localPassed || verified)) {
        if (error && !*error) *error = DOTerminusLaunchdError(5, @"the root proof was not produced");
        return NO;
    }
    if (error) *error = nil;
    return YES;
}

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
@property (nonatomic, strong) UIButton *launchdDryButton;
@property (nonatomic, strong) UIButton *launchdPIDButton;
@property (nonatomic, strong) UIButton *launchdRootButton;
@property (nonatomic, strong) UIButton *launchdTokenButton;
@property (nonatomic, strong) UIButton *kcallDryButton;
@property (nonatomic, strong) UIButton *kcallCallButton;
@property (nonatomic, strong) UIButton *blessDryButton;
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
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-snow-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-launchd-dryrun-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-launchd-getpid-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-launchd-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-launchd-token-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-agx-ring-probe-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-kcall-dryrun-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-kcall-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-bless-dryrun-autorun"];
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

    UILabel *launchdNote = [self makeValueLabelWithFont:[UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    launchdNote.text = @"launchd (pid 1) is uid 0 and unsandboxed. The actions below park one of its threads with the same RemoteCall engine and run calls inside it. "
                       "Reboot the device before each of them. Run them in order: dry-run (no writes), getpid, then the root proof. "
                       "The proof script is Documents/duo_root_script.sh and may be edited.";
    [stack addArrangedSubview:launchdNote];

    UIButton *launchdDryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [launchdDryButton setTitle:@"launchd dry-run (resolve only)" forState:UIControlStateNormal];
    [launchdDryButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [launchdDryButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    launchdDryButton.backgroundColor = [UIColor systemGrayColor];
    launchdDryButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    launchdDryButton.layer.cornerRadius = 10;
    [launchdDryButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [launchdDryButton addTarget:self action:@selector(launchdDryTapped) forControlEvents:UIControlEventTouchUpInside];
    self.launchdDryButton = launchdDryButton;
    [stack addArrangedSubview:launchdDryButton];

    UIButton *launchdPIDButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [launchdPIDButton setTitle:@"RC: launchd getpid" forState:UIControlStateNormal];
    [launchdPIDButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [launchdPIDButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    launchdPIDButton.backgroundColor = [UIColor systemIndigoColor];
    launchdPIDButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    launchdPIDButton.layer.cornerRadius = 10;
    [launchdPIDButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [launchdPIDButton addTarget:self action:@selector(launchdPIDTapped) forControlEvents:UIControlEventTouchUpInside];
    self.launchdPIDButton = launchdPIDButton;
    [stack addArrangedSubview:launchdPIDButton];

    UIButton *launchdRootButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [launchdRootButton setTitle:@"Root via launchd (posix_spawn)" forState:UIControlStateNormal];
    [launchdRootButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [launchdRootButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    launchdRootButton.backgroundColor = [UIColor systemRedColor];
    launchdRootButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    launchdRootButton.layer.cornerRadius = 10;
    [launchdRootButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [launchdRootButton addTarget:self action:@selector(launchdRootTapped) forControlEvents:UIControlEventTouchUpInside];
    self.launchdRootButton = launchdRootButton;
    [stack addArrangedSubview:launchdRootButton];

    UIButton *launchdTokenButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [launchdTokenButton setTitle:@"Sandbox token (launchd-issued, consumed here)" forState:UIControlStateNormal];
    [launchdTokenButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [launchdTokenButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    launchdTokenButton.backgroundColor = [UIColor systemBrownColor];
    launchdTokenButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    launchdTokenButton.layer.cornerRadius = 10;
    [launchdTokenButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [launchdTokenButton addTarget:self action:@selector(launchdTokenTapped) forControlEvents:UIControlEventTouchUpInside];
    self.launchdTokenButton = launchdTokenButton;
    [stack addArrangedSubview:launchdTokenButton];

    UIButton *kcallDryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [kcallDryButton setTitle:@"kcall dry-run (anchors, zone tables, our AMFI identity)" forState:UIControlStateNormal];
    [kcallDryButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [kcallDryButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    kcallDryButton.backgroundColor = [UIColor systemIndigoColor];
    kcallDryButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    kcallDryButton.layer.cornerRadius = 10;
    [kcallDryButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [kcallDryButton addTarget:self action:@selector(kcallDryTapped) forControlEvents:UIControlEventTouchUpInside];
    self.kcallDryButton = kcallDryButton;
    [stack addArrangedSubview:kcallDryButton];

    UIButton *blessDryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [blessDryButton setTitle:@"uid-0 plan + bless dry-run for this app's binary (read-only)" forState:UIControlStateNormal];
    [blessDryButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [blessDryButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    blessDryButton.backgroundColor = [UIColor systemIndigoColor];
    blessDryButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    blessDryButton.layer.cornerRadius = 10;
    [blessDryButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [blessDryButton addTarget:self action:@selector(blessDryTapped) forControlEvents:UIControlEventTouchUpInside];
    self.blessDryButton = blessDryButton;
    [stack addArrangedSubview:blessDryButton];

    UIButton *kcallCallButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [kcallCallButton setTitle:@"kcall: one side-effect-free call (refused until an EL1 mechanism exists)" forState:UIControlStateNormal];
    [kcallCallButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [kcallCallButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    kcallCallButton.backgroundColor = [UIColor systemGrayColor];
    kcallCallButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    kcallCallButton.layer.cornerRadius = 10;
    [kcallCallButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [kcallCallButton addTarget:self action:@selector(kcallCallTapped) forControlEvents:UIControlEventTouchUpInside];
    self.kcallCallButton = kcallCallButton;
    [stack addArrangedSubview:kcallCallButton];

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
    self.launchdDryButton.enabled = self.rcPIDButton.enabled;
    self.launchdPIDButton.enabled = self.rcPIDButton.enabled;
    self.launchdRootButton.enabled = self.rcPIDButton.enabled;
    self.launchdTokenButton.enabled = self.rcPIDButton.enabled;
    self.kcallDryButton.enabled = self.rcPIDButton.enabled;
    self.blessDryButton.enabled = self.rcPIDButton.enabled;
    self.kcallCallButton.enabled = self.rcPIDButton.enabled;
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
                    NSArray<NSString *> *arguments = [NSProcessInfo processInfo].arguments;
                    NSInteger mode = 0;
                    BOOL launchd = NO;
                    BOOL kcall = NO;
                    NSString *name = @"getpid self-test";
                    if ([arguments containsObject:@"-rc-overlay-autorun"]) { mode = 1; name = @"overlay demo"; }
                    else if ([arguments containsObject:@"-five-icon-autorun"]) { mode = 2; name = @"five-icon demo"; }
                    else if ([arguments containsObject:@"-snow-autorun"]) { mode = 3; name = @"snow demo"; }
                    else if ([arguments containsObject:@"-launchd-dryrun-autorun"]) { launchd = YES; mode = DOTerminusLaunchdDryRun; }
                    else if ([arguments containsObject:@"-launchd-getpid-autorun"]) { launchd = YES; mode = DOTerminusLaunchdGetPID; }
                     else if ([arguments containsObject:@"-agx-ring-probe-autorun"]) { launchd = YES; mode = DOTerminusLaunchdAGXRingProbe; }
                    else if ([arguments containsObject:@"-launchd-token-autorun"]) { launchd = YES; mode = DOTerminusLaunchdSandboxToken; }
                    else if ([arguments containsObject:@"-launchd-autorun"]) { launchd = YES; mode = DOTerminusLaunchdRootProof; }
                    else if ([arguments containsObject:@"-duo-kcall-dryrun-autorun"]) { kcall = YES; mode = DOTerminusKcallDryRun; }
                    else if ([arguments containsObject:@"-duo-kcall-autorun"]) { kcall = YES; mode = DOTerminusKcallCall; }
                    else if ([arguments containsObject:@"-duo-bless-dryrun-autorun"]) { kcall = YES; mode = DOTerminusBlessDryRun; }
                    if (launchd) name = [@"launchd " stringByAppendingString:[self launchdModeName:mode]];
                    if (kcall) name = [DOTerminusKcallModeName(mode) stringByAppendingString:@" (K2)"];
                    int blessPid = (int)getpid();
                    for (NSString *argument in arguments) {
                        if ([argument hasPrefix:@"-duo-bless-pid="]) blessPid = (pid_t)[[argument substringFromIndex:15] integerValue];
                    }
                    [self appendLog:[NSString stringWithFormat:@"[autorun] KRW ready; running RemoteCall %@", name]];
                    void (^finish)(BOOL) = ^(BOOL rcOK) {
                        [self stopKRWWithCompletion:^{
                            int code = (magicOK && rcOK && self.lastDeinitStatus == 0) ? 0 : 5;
                            [self appendLog:[NSString stringWithFormat:@"[autorun] rcOK=%d deinit=%d exit=%d", rcOK ? 1 : 0, self.lastDeinitStatus, code]];
                            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                                exit(code);
                            });
                        }];
                    };
                    if (kcall) {
                        [self runKcallOperation:mode blessPid:blessPid completion:finish];
                    } else if (launchd) {
                        [self runLaunchdOperation:mode completion:finish];
                    } else {
                        [self runRCOperation:mode completion:finish];
                    }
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

#pragma mark - kcall / bless (K2; reads only on this build)

- (void)kcallDryTapped
{
    [self runKcallOperation:DOTerminusKcallDryRun blessPid:0 completion:nil];
}

- (void)blessDryTapped
{
    [self runKcallOperation:DOTerminusBlessDryRun blessPid:(int)getpid() completion:nil];
}

- (void)kcallCallTapped
{
    [self runKcallOperation:DOTerminusKcallCall blessPid:0 completion:nil];
}

- (void)runKcallOperation:(NSInteger)mode blessPid:(int)blessPid completion:(void (^)(BOOL passed))completion
{
    if (!self.krwIsReadyFn || !self.krwIsReadyFn()) {
        [self appendLog:@"kcall: start KRW first"];
        if (completion) completion(NO);
        return;
    }
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    [self appendLog:[NSString stringWithFormat:@"=== %@ ===", DOTerminusKcallModeName(mode)]];

    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        __block NSError *error = nil;
        BOOL passed = NO;
        if (mode == DOTerminusBlessDryRun) {
            passed = krw_duo_uid0_dryrun(^(NSString *line) { [self appendLog:line]; }, NULL, &error);
            if (!passed) {
                [self appendLog:[NSString stringWithFormat:@"uid-0 plan FAIL: %@", error ? error.localizedDescription : @""]];
            }
            error = nil;
        }
        passed = DOTerminusRunKcallAction(mode, (pid_t)blessPid, ^(NSString *line) {
            [self appendLog:line];
        }, &error) && passed;
        [self appendLog:[NSString stringWithFormat:@"%@: %@ %@", DOTerminusKcallModeName(mode), passed ? @"PASS" : @"FAIL",
                          error ? error.localizedDescription : @""]];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.operationInFlight = NO;
            [self updateButtonsForBusy:NO ready:YES];
            if (completion) completion(passed);
        });
    });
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

#pragma mark - launchd (pid 1) RemoteCall

- (NSString *)launchdModeName:(NSInteger)mode
{
    switch (mode) {
    case DOTerminusLaunchdDryRun: return @"dry-run";
    case DOTerminusLaunchdGetPID: return @"getpid";
    case DOTerminusLaunchdRootProof: return @"root proof";
    case DOTerminusLaunchdSandboxToken: return @"sandbox token";
    case DOTerminusLaunchdAGXRingProbe: return @"AGX ring probe (read-only)";
    default: return @"unknown";
    }
}

- (void)launchdDryTapped
{
    [self runLaunchdOperation:DOTerminusLaunchdDryRun completion:nil];
}

- (void)launchdPIDTapped
{
    [self runLaunchdOperation:DOTerminusLaunchdGetPID completion:nil];
}

- (void)launchdRootTapped
{
    [self runLaunchdOperation:DOTerminusLaunchdRootProof completion:nil];
}

- (void)launchdTokenTapped
{
    [self runLaunchdOperation:DOTerminusLaunchdSandboxToken completion:nil];
}

- (void)runLaunchdOperation:(NSInteger)mode completion:(void (^)(BOOL passed))completion
{
    if (!self.krwIsReadyFn || !self.krwIsReadyFn()) {
        [self appendLog:@"launchd RemoteCall: start KRW first"];
        if (completion) completion(NO);
        return;
    }
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:YES];
    [self appendLog:[NSString stringWithFormat:@"=== launchd %@: resolving live layout ===",
                      [self launchdModeName:mode]]];

    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        __block BOOL passed = NO;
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
            [self appendLog:[NSString stringWithFormat:@"launchd layout resolve FAILED: %@", layoutError ?: @"unknown"]];
            finish();
            return;
        }
        if (RCDemoCurrentTarget() != RCDemoTargetDuo) {
            [self appendLog:@"launchd RemoteCall: this build supports the Duo layout only"];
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
        error = nil;
        BOOL attached = connected && krw_duo_attach_worker_io(&io, &error);
        [self appendLog:[NSString stringWithFormat:@"RC attach=%d %@", attached ? 1 : 0,
                         error ? error.localizedDescription : @""]];
        if (attached) {
            passed = DOTerminusRunLaunchdAction(mode, ^(NSString *line) {
                [self appendLog:line];
            }, &error);
            krw_duo_detach_worker_io();
        }
        if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        [self appendLog:[NSString stringWithFormat:@"launchd %@: %@ %@",
                          [self launchdModeName:mode], passed ? @"PASS" : @"FAIL",
                          error ? error.localizedDescription : @""]];
        finish();
    });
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
