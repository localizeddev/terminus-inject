#import <Foundation/Foundation.h>

// ── UI phases reported to SwiftUI ──────────────────────────────────
typedef NS_ENUM(NSInteger, InjectPhase) {
    InjectPhaseIdle = 0,
    InjectPhaseKaslr = 1,
    InjectPhaseExploit = 2,
    InjectPhaseReady = 3,
    InjectPhaseInjecting = 4,
    InjectPhaseDone = 5,
    InjectPhaseFailed = 6,
};

// ── Exploit lifecycle ──────────────────────────────────────────────
/// Initialises the KRW engine (KASLR + ANE exploit).
/// Returns 0 on success. Calls `phase` on a background queue.
void ExploitInit(void (^phase)(InjectPhase phase));

/// Tears down the KRW engine.
void ExploitDeinit(void);

/// YES once KRW is ready.
BOOL ExploitIsReady(void);

// ── Kernel info accessors ─────────────────────────────────────────
uint64_t ExploitKernelBase(void);
uint64_t ExploitKernelSlide(void);

// ── Injection engine ──────────────────────────────────────────────
/// Inject a dylib at `path` into the process with the given `pid`.
/// `path` must be an absolute on-device path accessible to the target.
/// Returns 0 on success, negative on error.
/// `progress` is called on the background queue with a human-readable
/// status string.
int InjectDylib(int pid, const char *path,
                void (^_Nullable progress)(NSString *status));

/// List running processes. Returns an array of dictionaries with
/// keys "pid" (NSNumber) and "name" (NSString).
NSArray<NSDictionary *> *ListProcesses(void);

// ── Trustcache / AMFI ─────────────────────────────────────────────
/// Add a CDHash to the kernel trustcache so the dylib passes
/// code-signing checks.
int TrustcacheAddCDHash(const uint8_t *cdhash);

/// Patch AMFI flags for a process to allow loading unsigned code.
int AMFIPatchProcess(int pid);
