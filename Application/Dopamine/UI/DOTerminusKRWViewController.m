//
//  DOTerminusKRWViewController.m
//  Dopamine (iPhone Duo / Terminus KRW Edition)
//

#import "DOTerminusKRWViewController.h"
#import "../Jailbreak/DOEnvironmentManager.h"
#import "../Exploits/terminus/rc/demo_target.h"
#import "../Exploits/terminus/rc/remotecall/duo_milestone.h"
#import "../Exploits/terminus/rc/remotecall/duo_worker_io.h"
#import "../Exploits/terminus/rc/supervisor/DODuoJailbreakFlow.h"
#import "../Exploits/terminus/rc/supervisor/DODuoSidestepFlow.h"

#import <dlfcn.h>
#import <mach-o/loader.h>
#import <mach-o/dyld.h>
#import <stdint.h>
#import <string.h>
#import <sys/sysctl.h>
#import <sys/wait.h>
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
    DOTerminusLaunchdDumpContainerInit = 10,
};

static NSString *const DOTerminusLaunchdScriptName = @"duo_root_script.sh";
static NSString *const DOTerminusLaunchdLocalProofName = @"duo_root_proof";
static NSString *const DOTerminusLaunchdTokenName = @"duo_root_token";
static NSString *const DOTerminusLaunchdDocumentsPlaceholder = @"@@APP_DOCUMENTS@@";

// "Jailbreak (Duo, SPTM-free)" section: the staged flow of DODuoJailbreakFlow.
enum {
    DODuoJailbreakDryRun = 0,
    DODuoJailbreakFullFlow = 1,
    DODuoJailbreakStatus = 2,
    DODuoJailbreakExecTest = 3,
};

// "Sidestep (Duo, no root child)" section: DODuoSidestepFlow. Headless:
// -duo-sidestep-autorun (full flow; -duo-sidestep-force re-unpacks) and
// -duo-sidestep-dryrun-autorun (validator only).
enum {
    DODuoSidestepDryRun = 0,
    DODuoSidestepFullFlow = 1,
    DODuoSidestepStatus = 2,
};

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

// Every raw launchd-spawned child on 27.2.1 aborts in libSystem's
// _container_init ("could not create xpc_pipe"), with or without a persona,
// for an app binary and for a bare C binary alike. Rather than guess at the
// condition, dump the exact code from this process (both libraries are already
// mapped here). No launchd session, no kernel access: this cannot hang the Duo.
static void DOTerminusDumpContainerInit(void (^logger)(NSString *)) {
    NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    int found = 0;
    for (uint32_t index = 0; index < _dyld_image_count(); ++index) {
        const char *name = _dyld_get_image_name(index);
        if (!name) continue;
        const char *leaf = strrchr(name, '/');
        leaf = leaf ? leaf + 1 : name;
        if (strcmp(leaf, "libsystem_containermanager.dylib") != 0 && strcmp(leaf, "libSystem.B.dylib") != 0 &&
            strcmp(leaf, "libxpc.dylib") != 0 && strcmp(leaf, "libsystem_sandbox.dylib") != 0 &&
            strcmp(leaf, "libsystem_secinit.dylib") != 0) continue;
        const void *base = _dyld_get_image_header(index);
        size_t length = 0x60000;   // covers the whole __TEXT of these small libraries
        NSString *out = [documents stringByAppendingPathComponent:[NSString stringWithFormat:@"dump-%s.bin", leaf]];
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm createFileAtPath:out contents:[NSData dataWithBytes:base length:length] attributes:nil];
        logger([NSString stringWithFormat:@"dumped %s base=%p %zu bytes -> %@", leaf, base, length, out.lastPathComponent]);
        found++;
        // The dyld cache carries private symbols but our dump has none. dladdr
        // resolves them on-device: record every symbol change at 16-byte
        // granularity, which is a function map for the disassembly.
        NSMutableString *map = [NSMutableString string];
        char previous[256] = {0};
        for (size_t off = 0; off < length; off += 16) {
            Dl_info info = {0};
            if (!dladdr((const void *)((uintptr_t)base + off), &info) || !info.dli_sname) continue;
            if (strcmp(previous, info.dli_sname) == 0) continue;
            snprintf(previous, sizeof(previous), "%s", info.dli_sname);
            [map appendFormat:@"0x%zx %s\n", off, info.dli_sname];
        }
        NSString *mapOut = [documents stringByAppendingPathComponent:[NSString stringWithFormat:@"symbols-%s.txt", leaf]];
        [fm createFileAtPath:mapOut contents:[map dataUsingEncoding:NSUTF8StringEncoding] attributes:nil];
        logger([NSString stringWithFormat:@"symbols %s: %lu function boundaries", leaf, (unsigned long)[map componentsSeparatedByString:@"\n"].count - 1]);
    }
    logger([NSString stringWithFormat:@"container-init dump: %d libraries", found]);
    // The userspace side of the spawn problem lives in launchd, containermanagerd,
    // amfid and sandboxd. Copy the real binaries next to the dumps for offline
    // analysis (they are world-readable system files).
    NSFileManager *fmCopy = NSFileManager.defaultManager;
    for (NSString *source in @[@"/sbin/launchd", @"/usr/libexec/containermanagerd", @"/usr/libexec/amfid",
                               @"/usr/libexec/sandboxd", @"/usr/libexec/trustd"]) {
        NSString *destination = [documents stringByAppendingPathComponent:
            [NSString stringWithFormat:@"sysbin-%@", source.lastPathComponent]];
        [fmCopy removeItemAtPath:destination error:nil];
        NSError *copyError = nil;
        if ([fmCopy copyItemAtPath:source toPath:destination error:&copyError]) {
            unsigned long long size = [[fmCopy attributesOfItemAtPath:destination error:nil][NSFileSize] unsignedLongLongValue];
            logger([NSString stringWithFormat:@"copied %@ (%llu bytes)", source, size]);
        } else {
            logger([NSString stringWithFormat:@"copy %@ failed: %@", source, copyError.localizedDescription ?: @"?"]);
        }
    }

    // The containerize/skip decision is computed by a call out of
    // libsystem_containermanager (its 0x20b74 bl). Resolve the callees by name
    // against THIS boot's cache base: the offsets are stable for a given build.
    NSMutableString *images = [NSMutableString string];
    const void *cmBase = NULL;
    for (uint32_t index = 0; index < _dyld_image_count(); ++index) {
        const char *name = _dyld_get_image_name(index);
        const void *hdr = _dyld_get_image_header(index);
        [images appendFormat:@"%p %s\n", hdr, name ? name : "?"];
        if (name && strstr(name, "libsystem_containermanager")) cmBase = hdr;
    }
    NSString *imagesOut = [documents stringByAppendingPathComponent:@"dump-images.txt"];
    [NSFileManager.defaultManager createFileAtPath:imagesOut contents:[images dataUsingEncoding:NSUTF8StringEncoding] attributes:nil];
    if (cmBase) {
        const uint32_t offsets[] = {0x12e6950, 0x12e6e20, 0x12e72d0, 0x12e72e0};
        for (unsigned i = 0; i < 4; ++i) {
            Dl_info info = {0};
            const void *address = (const void *)((uintptr_t)cmBase + offsets[i]);
            if (dladdr(address, &info)) {
                logger([NSString stringWithFormat:@"callee +0x%x = %s (%s + 0x%zx)", offsets[i],
                        info.dli_sname ?: "?", info.dli_fname ?: "?",
                        info.dli_fbase ? (size_t)address - (size_t)info.dli_fbase : 0]);
            }
        }
    }
}

static BOOL DOTerminusRunLaunchdAction(NSInteger mode, krw_log_block_t logger, NSError **error) {
    if (mode == DOTerminusLaunchdDumpContainerInit) { DOTerminusDumpContainerInit(logger); return YES; }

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
@property (nonatomic, strong) UIButton *duoJailbreakDryButton;
@property (nonatomic, strong) UIButton *duoJailbreakRunButton;
@property (nonatomic, strong) UIButton *duoJailbreakStatusButton;
@property (nonatomic, strong) UIButton *duoJailbreakExecButton;
@property (nonatomic, strong) UIButton *duoSidestepDryButton;
@property (nonatomic, strong) UIButton *duoSidestepRunButton;
@property (nonatomic, strong) UIButton *duoSidestepStatusButton;
@property (nonatomic, strong, nullable) DODuoSidestepFlow *sidestepFlow;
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
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-jb-dryrun-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-jb-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-sidestep-dryrun-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-sidestep-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-agx-ring-probe-autorun"] ||
                     [[[NSProcessInfo processInfo] arguments] containsObject:@"-duo-dump-container-init"];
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

    UILabel *duoJBNote = [self makeValueLabelWithFont:[UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    duoJBNote.numberOfLines = 0;
    duoJBNote.text = @"Jailbreak (Duo, SPTM-free). Order: Start KRW, sandbox token, launchd dry-run, spawn the supervisor "
                     "(inside launchd, uid 0, parent pid 1), bootstrap /private/var/jb from the re-signed payload, status. "
                     "Nothing is persistent. Reboot before retrying after a failed launchd session.";
    [stack addArrangedSubview:duoJBNote];

    UILabel *duoJBTable = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    duoJBTable.numberOfLines = 0;
    duoJBTable.text = [DODuoJailbreakFlow whatWorksNowText];
    [stack addArrangedSubview:duoJBTable];

    UIButton *duoJBDryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [duoJBDryButton setTitle:@"Duo JB: dry-run validator (no spawn)" forState:UIControlStateNormal];
    [duoJBDryButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [duoJBDryButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    duoJBDryButton.backgroundColor = [UIColor systemGrayColor];
    duoJBDryButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    duoJBDryButton.layer.cornerRadius = 10;
    [duoJBDryButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [duoJBDryButton addTarget:self action:@selector(duoJailbreakDryTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoJailbreakDryButton = duoJBDryButton;
    [stack addArrangedSubview:duoJBDryButton];

    UIButton *duoJBRunButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [duoJBRunButton setTitle:@"Duo JB: run full flow (token → dry-run → supervisor → bootstrap)" forState:UIControlStateNormal];
    [duoJBRunButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [duoJBRunButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    duoJBRunButton.backgroundColor = [UIColor systemRedColor];
    duoJBRunButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    duoJBRunButton.layer.cornerRadius = 10;
    [duoJBRunButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [duoJBRunButton addTarget:self action:@selector(duoJailbreakRunTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoJailbreakRunButton = duoJBRunButton;
    [stack addArrangedSubview:duoJBRunButton];

    UIButton *duoJBExecButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [duoJBExecButton setTitle:@"Duo JB: root exec test (depth 1, p_ppid shim)" forState:UIControlStateNormal];
    [duoJBExecButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [duoJBExecButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    duoJBExecButton.backgroundColor = [UIColor systemIndigoColor];
    duoJBExecButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    duoJBExecButton.layer.cornerRadius = 10;
    [duoJBExecButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [duoJBExecButton addTarget:self action:@selector(duoJailbreakExecTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoJailbreakExecButton = duoJBExecButton;
    [stack addArrangedSubview:duoJBExecButton];

    UIButton *duoJBStatusButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [duoJBStatusButton setTitle:@"Duo JB: status (about, bootstrap, proof)" forState:UIControlStateNormal];
    [duoJBStatusButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [duoJBStatusButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    duoJBStatusButton.backgroundColor = [UIColor systemBrownColor];
    duoJBStatusButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    duoJBStatusButton.layer.cornerRadius = 10;
    [duoJBStatusButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [duoJBStatusButton addTarget:self action:@selector(duoJailbreakStatusTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoJailbreakStatusButton = duoJBStatusButton;
    [stack addArrangedSubview:duoJBStatusButton];

    UILabel *sidestepNote = [self makeValueLabelWithFont:[UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    sidestepNote.numberOfLines = 0;
    sidestepNote.text = @"Sidestep (Duo). Order: Start KRW, one launchd session (mkdir /private/var/jb, chown to mobile, issue the "
                         "read-write token for /; nothing is exec'd), then either in this app as mobile (bootstrap in-process, rootless links, "
                         "apt sources) or through a running rooted supervisor (K3: pre-launched as its own app) — default: supervisor if its "
                         "socket answers, else in-app. Either way the Sileo token file lands in Sileo's container; Sileo is a dev-signed app "
                         "installed from the Mac and libsileosbx consumes the tokens there. Sileo -> dpkg/apt: EPERM in-app; PKG_* with the supervisor.";
    [stack addArrangedSubview:sidestepNote];

    UILabel *sidestepTable = [self makeValueLabelWithFont:[UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular] color:[UIColor secondaryLabelColor]];
    sidestepTable.numberOfLines = 0;
    sidestepTable.text = [DODuoSidestepFlow whatThisDoesText];
    [stack addArrangedSubview:sidestepTable];

    UIButton *sidestepDryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [sidestepDryButton setTitle:@"Sidestep: dry-run validator (no launchd)" forState:UIControlStateNormal];
    [sidestepDryButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [sidestepDryButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    sidestepDryButton.backgroundColor = [UIColor systemGrayColor];
    sidestepDryButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    sidestepDryButton.layer.cornerRadius = 10;
    [sidestepDryButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [sidestepDryButton addTarget:self action:@selector(duoSidestepDryTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoSidestepDryButton = sidestepDryButton;
    [stack addArrangedSubview:sidestepDryButton];

    UIButton *sidestepRunButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [sidestepRunButton setTitle:@"Sidestep: run (launchd mkdir+token → in-app bootstrap → Sileo tokens)" forState:UIControlStateNormal];
    [sidestepRunButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [sidestepRunButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    sidestepRunButton.backgroundColor = [UIColor systemRedColor];
    sidestepRunButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    sidestepRunButton.layer.cornerRadius = 10;
    [sidestepRunButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [sidestepRunButton addTarget:self action:@selector(duoSidestepRunTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoSidestepRunButton = sidestepRunButton;
    [stack addArrangedSubview:sidestepRunButton];

    UIButton *sidestepStatusButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [sidestepStatusButton setTitle:@"Sidestep: status (last report, live layout)" forState:UIControlStateNormal];
    [sidestepStatusButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [sidestepStatusButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateDisabled];
    sidestepStatusButton.backgroundColor = [UIColor systemBrownColor];
    sidestepStatusButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    sidestepStatusButton.layer.cornerRadius = 10;
    [sidestepStatusButton.heightAnchor constraintEqualToConstant:44].active = YES;
    [sidestepStatusButton addTarget:self action:@selector(duoSidestepStatusTapped) forControlEvents:UIControlEventTouchUpInside];
    self.duoSidestepStatusButton = sidestepStatusButton;
    [stack addArrangedSubview:sidestepStatusButton];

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
    // the validator and the status view work without KRW (they only read files / the socket)
    self.duoJailbreakDryButton.enabled = !busy;
    self.duoJailbreakStatusButton.enabled = !busy;
    self.duoJailbreakExecButton.enabled = self.rcPIDButton.enabled;
    self.duoJailbreakRunButton.enabled = self.rcPIDButton.enabled;
    self.duoSidestepDryButton.enabled = !busy;
    self.duoSidestepStatusButton.enabled = !busy;
    self.duoSidestepRunButton.enabled = self.rcPIDButton.enabled;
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
                    NSString *name = @"getpid self-test";
                    if ([arguments containsObject:@"-rc-overlay-autorun"]) { mode = 1; name = @"overlay demo"; }
                    else if ([arguments containsObject:@"-five-icon-autorun"]) { mode = 2; name = @"five-icon demo"; }
                    else if ([arguments containsObject:@"-snow-autorun"]) { mode = 3; name = @"snow demo"; }
                    else if ([arguments containsObject:@"-launchd-dryrun-autorun"]) { launchd = YES; mode = DOTerminusLaunchdDryRun; }
                    else if ([arguments containsObject:@"-launchd-getpid-autorun"]) { launchd = YES; mode = DOTerminusLaunchdGetPID; }
                     else if ([arguments containsObject:@"-duo-dump-container-init"]) { launchd = YES; mode = DOTerminusLaunchdDumpContainerInit; }
                     else if ([arguments containsObject:@"-agx-ring-probe-autorun"]) { launchd = YES; mode = DOTerminusLaunchdAGXRingProbe; }
                    else if ([arguments containsObject:@"-launchd-token-autorun"]) { launchd = YES; mode = DOTerminusLaunchdSandboxToken; }
                    else if ([arguments containsObject:@"-launchd-autorun"]) { launchd = YES; mode = DOTerminusLaunchdRootProof; }
                    BOOL duoJailbreak = NO;
                    if ([arguments containsObject:@"-duo-jb-dryrun-autorun"]) { duoJailbreak = YES; mode = DODuoJailbreakDryRun; }
                    else if ([arguments containsObject:@"-duo-jb-autorun"]) { duoJailbreak = YES; mode = DODuoJailbreakFullFlow; }
                    BOOL duoSidestep = NO;
                    NSInteger sidestepMode = DODuoSidestepFullFlow;
                    if ([arguments containsObject:@"-duo-sidestep-dryrun-autorun"]) { duoSidestep = YES; sidestepMode = DODuoSidestepDryRun; }
                    else if ([arguments containsObject:@"-duo-sidestep-autorun"]) { duoSidestep = YES; sidestepMode = DODuoSidestepFullFlow; }
                    if (launchd) name = [@"launchd " stringByAppendingString:[self launchdModeName:mode]];
                    if (duoJailbreak) name = [NSString stringWithFormat:@"Duo jailbreak %@", [self duoJailbreakModeName:mode]];
                    if (duoSidestep) name = [NSString stringWithFormat:@"Duo sidestep %@", [self duoSidestepModeName:sidestepMode]];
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
                    if (duoSidestep) {
                        [self runDuoSidestepFlow:sidestepMode completion:finish];
                    } else if (duoJailbreak) {
                        [self runDuoJailbreakFlow:mode completion:finish];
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

#pragma mark - Jailbreak (Duo, SPTM-free)

- (NSString *)duoJailbreakModeName:(NSInteger)mode
{
    switch (mode) {
    case DODuoJailbreakDryRun: return @"dry-run validator";
    case DODuoJailbreakFullFlow: return @"full flow";
    case DODuoJailbreakStatus: return @"status";
    case DODuoJailbreakExecTest: return @"root exec test";
    default: return @"unknown";
    }
}

- (void)duoJailbreakDryTapped
{
    [self runDuoJailbreakFlow:DODuoJailbreakDryRun completion:nil];
}

- (void)duoJailbreakRunTapped
{
    [self runDuoJailbreakFlow:DODuoJailbreakFullFlow completion:nil];
}

- (void)duoJailbreakExecTapped
{
    [self runDuoJailbreakFlow:DODuoJailbreakExecTest completion:nil];
}

- (void)duoJailbreakStatusTapped
{
    [self runDuoJailbreakFlow:DODuoJailbreakStatus completion:nil];
}

- (void)appendDuoRows:(NSArray<NSDictionary *> *)rows failing:(BOOL *)failing
{
    for (NSDictionary *row in rows) {
        NSString *status = row[@"status"];
        if ([status isEqualToString:@"fail"]) *failing = YES;
        [self appendLog:[NSString stringWithFormat:@"[check] %-4@ %@: %@", status.uppercaseString, row[@"title"], row[@"detail"]]];
    }
}

- (BOOL)duoJailbreakFullFlow:(DODuoJailbreakFlow *)flow krwReady:(BOOL)krwReady error:(NSError **)error
{
    NSArray<NSDictionary *> *rows = [flow dryRunValidatorWithKRWReady:krwReady];
    BOOL failing = NO;
    for (NSDictionary *row in rows) {
        if ([row[@"status"] isEqualToString:@"fail"]) failing = YES;
    }
    [self appendDuoRows:rows failing:&failing];
    if (failing) {
        if (error) *error = [NSError errorWithDomain:DODuoJailbreakErrorDomain code:30
                                            userInfo:@{NSLocalizedDescriptionKey: @"a prerequisite failed the dry-run (see the [check] lines)"}];
        return NO;
    }
    if (!krwReady) {
        if (error) *error = [NSError errorWithDomain:DODuoJailbreakErrorDomain code:31
                                            userInfo:@{NSLocalizedDescriptionKey: @"start KRW first"}];
        return NO;
    }

    [self appendLog:@"[flow 1/6] sandbox token: launchd issues a read-write token for / and this app consumes it"];
    if (![flow issueSandboxToken:error]) return NO;
    [self appendLog:@"[flow 2/6] launchd dry-run (resolve only, no writes)"];
    if (![flow launchdDryRun:error]) return NO;

    [self appendLog:@"[flow 3/6] supervisor"];
    if ([flow connectSupervisor:NULL]) {
        [self appendLog:@"[flow 3/6] a supervisor already answers; not spawning a second one"];
    } else {
        if (![flow spawnSupervisor:error]) return NO;
        // the supervisor listens as soon as it runs; give it a moment
        for (unsigned tick = 0; tick < 50; tick++) {
            if ([NSFileManager.defaultManager fileExistsAtPath:[DODuoJailbreakFlow socketPath]]) break;
            usleep(100000);
        }
        usleep(200000);
        if (![flow connectSupervisor:error]) return NO;
    }
    [self appendLog:[NSString stringWithFormat:@"[flow 3/6] connected: pid %@ uid %@ caps 0x%08x",
                      flow.hello[@"pid"], flow.hello[@"uid"], [flow.hello[@"caps"] unsignedIntValue]]];

    [self appendLog:@"[flow 4/6] bootstrap"];
    NSDictionary *status = [flow bootstrapStatus:NULL];
    uint32_t caps = [status[@"caps"] unsignedIntValue];
    if (caps & JBSUP_CAP_VERIFIED) {
        [self appendLog:@"[flow 4/6] /private/var/jb is already staged and verified; skipping (use the validator to inspect it)"];
    } else {
        NSDictionary *dry = [flow stageBootstrapDryRun:error];
        if (!dry) return NO;
        [self appendLog:[NSString stringWithFormat:@"[flow 4/6] dry-run ok: %lu members, %lu files, %lu symlinks, %lu mismatches",
                          (unsigned long)[dry[@"members"] unsignedIntValue], (unsigned long)[dry[@"files"] unsignedIntValue],
                          (unsigned long)[dry[@"symlinks"] unsignedIntValue], (unsigned long)[dry[@"mismatches"] unsignedIntValue]]];
        NSDictionary *real = [flow stageBootstrap:(caps & JBSUP_CAP_STAGED) != 0 error:error];
        if (!real) return NO;
        [self appendLog:[NSString stringWithFormat:@"[flow 4/6] staged: %lu files, %lu dirs, %lu symlinks, %lu mismatches, %@",
                          (unsigned long)[real[@"files"] unsignedIntValue], (unsigned long)[real[@"dirs"] unsignedIntValue],
                          (unsigned long)[real[@"symlinks"] unsignedIntValue], (unsigned long)[real[@"mismatches"] unsignedIntValue],
                          [real[@"error"] length] ? real[@"error"] : @"verified"]];
    }

    [self appendLog:@"[flow 5/6] proof"];
    NSData *proofData = [flow readFile:[DODuoJailbreakFlow proofPath] offset:0 length:4096 error:NULL];
    NSString *proof = proofData ? [[NSString alloc] initWithData:proofData encoding:NSUTF8StringEncoding] : nil;
    if (proof.length) {
        [self appendLog:[NSString stringWithFormat:@"[flow 5/6] %@:\n%@", [DODuoJailbreakFlow proofPath], proof]];
    } else {
        [self appendLog:[NSString stringWithFormat:@"[flow 5/6] %@ is not readable yet (the supervisor writes it at start)", [DODuoJailbreakFlow proofPath]]];
    }

    [self appendLog:@"[flow 6/6] status"];
    NSString *about = [flow about:error];
    if (!about) return NO;
    [self appendLog:[NSString stringWithFormat:@"about:\n%@", about]];
    return YES;
}

- (BOOL)duoJailbreakExecTest:(DODuoJailbreakFlow *)flow error:(NSError **)error
{
    if (![flow connectSupervisor:error]) {
        if (error && !*error) *error = [NSError errorWithDomain:DODuoJailbreakErrorDomain code:32
                                                     userInfo:@{NSLocalizedDescriptionKey: @"no supervisor; run the full flow first"}];
        return NO;
    }
    NSDictionary *status = [flow bootstrapStatus:NULL];
    if (!([status[@"caps"] unsignedIntValue] & JBSUP_CAP_STAGED)) {
        if (error) *error = [NSError errorWithDomain:DODuoJailbreakErrorDomain code:33
                                            userInfo:@{NSLocalizedDescriptionKey: @"nothing is staged at /private/var/jb; run the full flow first"}];
        return NO;
    }
    // Baseline: a plain spawn by the supervisor is denied on 24B91034 because the
    // supervisor itself is not a trusted spawner (B9 §2).
    int direct = [flow directExecDiagnostic:@[@"/var/jb/usr/bin/true"] error:NULL];
    [self appendLog:[NSString stringWithFormat:@"exec diagnostic: plain posix_spawn from the supervisor -> status %d (%@)", direct,
                      direct == JBSUP_E_NOT_LAUNCHD_PARENT ? @"denied, as expected: only launchd is allowed to spawn untrusted binaries"
                      : (direct == JBSUP_OK ? @"ALLOWED: unexpected on 24B91034" : @"see the supervisor log")]];

    NSData *output = nil;
    int waitStatus = -1;
    NSArray<NSString *> *env = @[@"PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin", @"HOME=/var/root"];
    BOOL ran = [flow execAsRoot:@[@"/var/jb/usr/bin/id"] environment:env timeout:15 output:&output waitStatus:&waitStatus error:error];
    NSString *text = output.length ? [[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding] : @"";
    if (text.length) [self appendLog:[NSString stringWithFormat:@"id output: %@", [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]]];
    if (!ran) return NO;
    if (waitStatus < 0 || !WIFEXITED(waitStatus) || WEXITSTATUS(waitStatus) != 0) {
        if (error) *error = [NSError errorWithDomain:DODuoJailbreakErrorDomain code:34
                                            userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"id did not exit cleanly (wait status %d)", waitStatus]}];
        return NO;
    }
    return YES;
}

- (void)runDuoJailbreakFlow:(NSInteger)mode completion:(void (^)(BOOL passed))completion
{
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:[self krwIsReadyFn] && [self krwIsReadyFn]()];
    NSString *name = [self duoJailbreakModeName:mode];
    [self appendLog:[NSString stringWithFormat:@"=== Duo jailbreak (%@) ===", name]];
    dispatch_async(self.workerQueue, ^{
        NSError *error = nil;
        DODuoJailbreakFlow *flow = [[DODuoJailbreakFlow alloc] init];
        flow.logger = ^(NSString *line) {
            [self appendLog:line];
        };
        BOOL krwReady = [self krwIsReadyFn] && [self krwIsReadyFn]();
        BOOL passed = NO;
        switch (mode) {
        case DODuoJailbreakDryRun: {
            __block BOOL failing = NO;
            [self appendDuoRows:[flow dryRunValidatorWithKRWReady:krwReady] failing:&failing];
            passed = !failing;
            break;
        }
        case DODuoJailbreakFullFlow:
            passed = [self duoJailbreakFullFlow:flow krwReady:krwReady error:&error];
            break;
        case DODuoJailbreakExecTest:
            passed = [self duoJailbreakExecTest:flow error:&error];
            break;
        case DODuoJailbreakStatus: {
            if ([flow connectSupervisor:&error]) {
                NSString *about = [flow about:&error];
                if (about) [self appendLog:[NSString stringWithFormat:@"about:\n%@", about]];
                NSDictionary *status = [flow bootstrapStatus:NULL];
                if (status) {
                    [self appendLog:[NSString stringWithFormat:@"bootstrap: caps 0x%08x marker=%lu root=%@ identity=%@",
                                      [status[@"caps"] unsignedIntValue], (unsigned long)[status[@"marker"] unsignedIntValue],
                                      status[@"root"], status[@"identity"]]];
                }
                passed = about != nil;
            }
            break;
        }
        default:
            break;
        }
        [flow disconnect];
        [self appendLog:[NSString stringWithFormat:@"Duo jailbreak (%@): %@ %@", name, passed ? @"PASS" : @"FAIL",
                          error.localizedDescription ?: @""]];
        if (!passed) {
            NSString *why = [DODuoJailbreakFlow explanationForError:error];
            if (why) [self appendLog:why];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.operationInFlight = NO;
            [self updateButtonsForBusy:NO ready:[self krwIsReadyFn] && [self krwIsReadyFn]()];
            if (completion) completion(passed);
        });
    });
}

#pragma mark - Sidestep (Duo, no root child)

- (NSString *)duoSidestepModeName:(NSInteger)mode
{
    switch (mode) {
    case DODuoSidestepDryRun: return @"dry-run validator";
    case DODuoSidestepFullFlow: return @"full flow";
    case DODuoSidestepStatus: return @"status";
    default: return @"unknown";
    }
}

- (void)duoSidestepDryTapped
{
    [self runDuoSidestepFlow:DODuoSidestepDryRun completion:nil];
}

- (void)duoSidestepRunTapped
{
    [self runDuoSidestepFlow:DODuoSidestepFullFlow completion:nil];
}

- (void)duoSidestepStatusTapped
{
    [self runDuoSidestepFlow:DODuoSidestepStatus completion:nil];
}

- (void)runDuoSidestepFlow:(NSInteger)mode completion:(void (^)(BOOL passed))completion
{
    if (self.operationInFlight) return;
    self.operationInFlight = YES;
    [self updateButtonsForBusy:YES ready:[self krwIsReadyFn] && [self krwIsReadyFn]()];
    NSString *name = [self duoSidestepModeName:mode];
    [self appendLog:[NSString stringWithFormat:@"=== Duo sidestep (%@) ===", name]];
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.workerQueue, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        NSError *error = nil;
        // one flow object for the whole process: after a run it still holds
        // the consumed token, so the status view can read the live layout
        DODuoSidestepFlow *flow = self.sidestepFlow;
        if (!flow) {
            flow = [[DODuoSidestepFlow alloc] init];
            flow.logger = ^(NSString *line) {
                [self appendLog:line];
            };
            self.sidestepFlow = flow;
        }
        BOOL krwReady = [self krwIsReadyFn] && [self krwIsReadyFn]();
        NSArray<NSString *> *arguments = [NSProcessInfo processInfo].arguments;
        BOOL passed = NO;
        switch (mode) {
        case DODuoSidestepDryRun: {
            __block BOOL failing = NO;
            [self appendDuoRows:[flow dryRunValidatorWithKRWReady:krwReady force:[arguments containsObject:@"-duo-sidestep-force"]]
                        failing:&failing];
            passed = !failing;
            break;
        }
        case DODuoSidestepFullFlow:
            passed = [flow runFullFlowWithForce:[arguments containsObject:@"-duo-sidestep-force"] error:&error];
            break;
        case DODuoSidestepStatus: {
            NSDictionary *report = [flow statusReport];
            [self appendLog:[NSString stringWithFormat:@"last report: %@\n%@", report[@"reportPath"] ?: @"", report[@"report"] ?: @""]];
            if ([report[@"tokenConsumed"] boolValue]) {
                [self appendLog:[NSString stringWithFormat:@"live: strapped=%@ tokens=%@ link=%@ container=%@ bundle=%@",
                                  report[@"strapped"], report[@"sileoTokensPresent"], report[@"sileoLink"],
                                  report[@"sileoContainer"], report[@"sileoBundle"]]];
            }
            passed = [report[@"report"] length] > 0;
            break;
        }
        default:
            break;
        }
        [self appendLog:[NSString stringWithFormat:@"Duo sidestep (%@): %@ %@", name, passed ? @"PASS" : @"FAIL",
                          error.localizedDescription ?: @""]];
        if (!passed) {
            NSString *why = [DODuoSidestepFlow explanationForError:error];
            if (why) [self appendLog:why];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.operationInFlight = NO;
            [self updateButtonsForBusy:NO ready:[self krwIsReadyFn] && [self krwIsReadyFn]()];
            if (completion) completion(passed);
        });
    });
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
    case DOTerminusLaunchdDumpContainerInit: return @"dump container-init code";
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
