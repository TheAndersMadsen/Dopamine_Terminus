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
// (the Duo's launchd cannot look up /bin/sh). It writes the same lines as
// the default script and exits before UIKit starts. Returns 0 when at least
// one copy was written.
static int DOWriteRootChildProof(void) {
    const char *directory = getenv("DUO_ROOT_PROOF_DIR");
    if (!directory || !*directory) return 3;
    time_t now = time(NULL);
    struct tm local;
    localtime_r(&now, &local);
    char date[64];
    strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S%z", &local);
    struct utsname uts;
    uname(&uts);
    char text[1024];
    int length = snprintf(text, sizeof(text),
        "duo_root_proof\nuid=%d gid=%d euid=%d egid=%d\npid=%d ppid=%d\ndate=%s\nos=%s hw=%s\n",
        getuid(), getgid(), geteuid(), getegid(), getpid(), getppid(),
        date, uts.release, uts.machine);
    if (length <= 0 || length >= (int)sizeof(text)) return 4;
    char appCopy[1024];
    snprintf(appCopy, sizeof(appCopy), "%s/duo_root_proof", directory);
    const char *paths[3] = {appCopy,
        "/private/var/mobile/Library/Logs/duo_root_proof", "/var/mobile/duo_root_marker"};
    int written = 0;
    for (unsigned index = 0; index < 3; ++index) {
        int fd = open(paths[index], O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (fd < 0) continue;
        ssize_t count = write(fd, text, (size_t)length);
        (void)count;
        fchmod(fd, 0666);
        fchown(fd, 501, 501);
        close(fd);
        ++written;
    }
    return written ? 0 : 4;
}

int main(int argc, char * argv[]) {
    if (argc >= 2 && !strcmp(argv[1], "-root-child-autorun")) {
        return DOWriteRootChildProof();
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
