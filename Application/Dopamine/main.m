//
//  main.m
//  Dopamine
//
//  Created by Lars Fröder on 23.09.23.
//

#import <UIKit/UIKit.h>
#import "DOAppDelegate.h"

#import "DOEnvironmentManager.h"
#import <libjailbreak/info.h>
#import <libjailbreak/jbclient_xpc.h>
#import <fcntl.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/utsname.h>
#import <time.h>
#import <unistd.h>

// Root-proof child: launchd exec'd this binary as a root, unsandboxed child
// (there is no /bin/sh on 27.2.1). Two files, so a failure says how far it got:
// duo_root_child  - written at main() entry: pid/ppid/uid, argc/argv, the
//                   proof directory (unset means the envp never arrived).
// duo_root_proof  - the proof itself (uid=0 ...), also mirrored where launchd
//                   can check it. Plain C, before UIKit starts.
static void DORootChildSave(const char *path, const char *text, int length) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return;
    ssize_t count = write(fd, text, (size_t)length);
    (void)count;
    fchmod(fd, 0666);
    fchown(fd, 501, 501);
    close(fd);
}

static int DOWriteRootChildProof(int argc, char **argv) {
    const char *directory = getenv("DUO_ROOT_PROOF_DIR");
    char marker[1200], appMarker[1100];
    int markerLength = snprintf(marker, sizeof(marker),
        "duo_root_child\npid=%d ppid=%d uid=%d euid=%d\nargc=%d arg1=%s\nproof_dir=%s\n",
        getpid(), getppid(), getuid(), geteuid(),
        argc, argc > 1 ? argv[1] : "(none)", directory ? directory : "(unset)");
    if (markerLength <= 0) return 4;
    DORootChildSave("/var/mobile/duo_root_marker", marker, markerLength);
    if (directory && *directory) {
        snprintf(appMarker, sizeof(appMarker), "%s/duo_root_child", directory);
        DORootChildSave(appMarker, marker, markerLength);
    } else {
        return 3;
    }
    time_t now = time(NULL);
    struct tm local;
    localtime_r(&now, &local);
    char date[64];
    strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S%z", &local);
    struct utsname uts;
    uname(&uts);
    char text[1024], appProof[1100];
    int length = snprintf(text, sizeof(text),
        "duo_root_proof\nuid=%d gid=%d euid=%d egid=%d\npid=%d ppid=%d\ndate=%s\nos=%s hw=%s\n",
        getuid(), getgid(), geteuid(), getegid(), getpid(), getppid(),
        date, uts.release, uts.machine);
    if (length <= 0 || length >= (int)sizeof(text)) return 4;
    snprintf(appProof, sizeof(appProof), "%s/duo_root_proof", directory);
    DORootChildSave(appProof, text, length);
    DORootChildSave("/private/var/mobile/Library/Logs/duo_root_proof", text, length);
    return 0;
}

int main(int argc, char * argv[]) {
    // The proof child is recognised by its environment, not only by argv, so
    // a marker survives even if the arguments were mangled on the way in.
    if (getenv("DUO_ROOT_PROOF_DIR")) {
        return DOWriteRootChildProof(argc, argv);
    }
    if (argc >= 3) {
        if (!strcmp(argv[1], "trollstore")) {
            if (!strcmp(argv[2], "delete-bootstrap")) {
                [[DOEnvironmentManager sharedManager] deleteBootstrap];
            }
            else if (!strcmp(argv[2], "hide-jailbreak")) {
                [[DOEnvironmentManager sharedManager] setJailbreakHidden:YES];
            }
            return 0;
        }
    }
    
    if (argc >= 2) {
        // Legacy, called by Dopamine 1.x before initiating a jbupdate
        // As updating from 1.x to 2.x is unsupported, just initiate a device reboot
        if (!strcmp(argv[1], "prepare_jbupdate")) {
            [[DOEnvironmentManager sharedManager] reboot];
            return 0;
        }
    }
    
    if ([DOEnvironmentManager sharedManager].isJailbroken) {
        setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
        setenv("TERM", "xterm-256color", 1);
    }
    
    NSString * appDelegateClassName;
    @autoreleasepool {
        // Setup code that might create autoreleased objects goes here.
        appDelegateClassName = NSStringFromClass([DOAppDelegate class]);
    }
    return UIApplicationMain(argc, argv, nil, appDelegateClassName);
}
