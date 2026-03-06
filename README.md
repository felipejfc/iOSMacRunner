# ios_mac_runner

A macOS arm64 utility that runs iOS binaries natively on Apple Silicon Macs by leveraging private platform APIs, cross-process patching, and a debugger-assisted resume path. The debugger attach is not just for convenience: the runner uses it to set `CS_DEBUGGED` so AMFI does not kill the child after the dyld patch in `instrument()`. With `--pause`, the runner also stops the child before app code proceeds so you can attach LLDB at a deterministic point.

## How It Works

Running an iOS binary on macOS is not as simple as executing it, even on Apple Silicon where the CPU architecture matches. macOS will refuse to treat the process as a real iOS app, causing UIKit initialization and system service integration to fail. This tool solves that with a four-stage approach:

### Stage 1: Spawn as an iOS Process

The runner uses the private `posix_spawnattr_set_platform_np` API to set the platform attribute to `PLATFORM_IOS` (2) on the spawn attributes. This tells the kernel and dyld to treat the child process as an iOS binary, causing iOS-specific frameworks (UIKit, etc.) to load instead of their macOS counterparts.

```c
posix_spawnattr_set_platform_np(&attr, PLATFORM_IOS, 0);
```

The process is also spawned with `POSIX_SPAWN_START_SUSPENDED`, so it remains frozen before any code executes.

### Stage 2: Patch dyld Policy in the Child

Before resuming the child, the runner patches `_amfi_check_dyld_policy_self` inside the child process's mapped `/usr/lib/dyld`. This is done while the process is still spawn-suspended, using Mach VM APIs to find dyld, make the page writable with copy-on-write semantics, write the replacement instructions, and restore execute permissions.

The goal of this patch is to allow dyld interposing behavior that would otherwise be blocked by AMFI policy checks once the process starts running.

### Stage 3: Patch UIKitSystem (RunningBoardServices)

Even with the correct platform attribute, the app will fail to fully initialize because **UIKitSystem** — the system daemon that manages iOS app lifecycle on macOS — doesn't recognize the spawned process as a legitimate application.

UIKitSystem uses `RunningBoardServices.framework` internally. Specifically, the method `-[RBSProcessIdentity isApplication]` returns `NO` for our process, which prevents proper app registration and lifecycle management.

The runner patches this method **in UIKitSystem's address space** to always return `YES`:

1. **Locate UIKitSystem** — finds its PID via `ps` and obtains a Mach task port with `task_for_pid`.
2. **Find RunningBoardServices in the remote process** — reads `dyld_all_image_infos` from UIKitSystem's memory via `task_info(TASK_DYLD_INFO)`, then walks the loaded image list to find the base address of `RunningBoardServices.framework`.
3. **Calculate the method offset** — loads `RunningBoardServices.framework` locally via `dlopen`, uses the Objective-C runtime (`objc_getClass`, `class_getInstanceMethod`, `method_getImplementation`) to get the IMP of `-[RBSProcessIdentity isApplication]`, strips PAC on arm64e via `ptrauth_strip`, and computes the offset from the local framework base.
4. **Patch the remote method** — applies the offset to the remote framework base address, changes memory protection to writable with `vm_protect` (using `VM_PROT_COPY` to trigger COW), writes two arm64 instructions with `vm_write`, then restores `RX` permissions:

```asm
mov w0, #1    ; return YES
ret
```

After this patch, UIKitSystem treats the spawned process as a real iOS application.

### Stage 4: Set `CS_DEBUGGED` and Optionally Pause

After the child and system patches are in place, the runner attaches with `ptrace(PT_ATTACHEXC)` to set `CS_DEBUGGED`, resumes the task enough to receive the tracer stop, and waits for the resulting `SIGSTOP`.

This step matters because `instrument()` modifies code pages inside the child's mapped dyld image. Without `CS_DEBUGGED`, AMFI's code-signature validation can kill the process once those modified pages are exercised. The `ptrace` attach is therefore part of the patch-survival mechanism, not only a debugging convenience.

If `--pause` is enabled, the runner then:

1. Sends `SIGSTOP` to the child
2. Detaches from `ptrace`
3. Verifies that the child stopped again after detach
4. Waits for Enter on `/dev/tty`
5. Sends `SIGCONT`

If `--pause` is not enabled, the runner simply detaches and lets the child continue immediately.

This paused window is the key feature for security research and debugging:

- **Attach a debugger** (lldb) to the process before any app code runs
- **Set breakpoints** on framework initialization, `+[AppDelegate load]`, or any early entry point
- **Inspect the process state** — loaded dylibs, memory layout, entitlements — before execution begins
- **Interpose or inject** dylibs while the process is frozen, using the dyld policy patch already applied by the runner

```
$ ./runner --pause /path/to/MyiOSApp
[*] Preparing to execute iOS binary /path/to/MyiOSApp
[+] Child process created with pid: 12345
[*] Patching child process to allow dyld interposing...
[*] _amfi_check_dyld_policy_self at offset 0x...
[*] /usr/lib/dyld mapped at 0x...
[+] Successfully patched _amfi_check_dyld_policy_self
[*] Found UIKitSystem with PID: 678
[+] Successfully got task port for UIKitSystem
[*] Found RunningBoardServices at 0x...
[*] Successfully patched -[RBSProcessIdentity isApplication]
[*] CS_DEBUGGED set via ptrace
[*] Child stopped on signal 17 (ptrace attach)
[*] Child stopped on signal 17 (pause handoff)
[*] Process paused (pid: 12345). Attach your debugger now.
[*] Press Enter to send SIGCONT...
```

At this point you can:
```bash
# In another terminal
lldb -p 12345
(lldb) breakpoint set -n "-[AppDelegate application:didFinishLaunchingWithOptions:]"
(lldb) continue
```

Then press Enter in the runner to resume the app.

Runner options such as `--pause` are stripped before spawning the iOS app. If the child binary itself needs an argument named `--pause`, use `--` to stop runner option parsing:

```bash
./runner /path/to/MyiOSApp -- --pause
```

## Mach VM Techniques Used

| API | Purpose |
|---|---|
| `vm_region_recurse_64` | Enumerate child memory mappings to locate `/usr/lib/dyld` |
| `task_for_pid` | Obtain Mach task port for cross-process memory access |
| `task_info(TASK_DYLD_INFO)` | Read `dyld_all_image_infos` address from target process |
| `vm_read_overwrite` | Read memory from remote process (image list, method bytes) |
| `vm_protect` | Change page permissions (RX -> RW for patching, then back to RX) |
| `vm_write` | Write patched instructions into remote process memory |
| `ptrace(PT_ATTACHEXC/PT_DETACH)` | Set `CS_DEBUGGED` so AMFI tolerates the dyld patch, observe the tracer stop, and release the child for debugger handoff |

## Requirements

- Apple Silicon Mac (arm64 / arm64e)
- macOS with Xcode command line tools
- A valid code-signing identity
- Debug entitlement for `task_for_pid`:
  - `com.apple.security.cs.debugger = true`
- **System Integrity Protection (SIP) must be disabled** — required because we patch UIKitSystem (a system process) in memory via `task_for_pid`
- **Must run as root (`sudo`)** — `task_for_pid` on system processes like UIKitSystem requires root privileges even with the debugger entitlement

### Disabling SIP

Boot into Recovery Mode and open a terminal:

```bash
# On Apple Silicon: hold Power button during startup, select Options
# Then open Terminal from the Utilities menu

csrutil disable
```

Reboot. You can verify SIP is disabled with:

```bash
csrutil status
# Expected: System Integrity Protection status: disabled.
```

> **Warning:** Disabling SIP removes important security protections. Only do this on machines dedicated to research/development. Re-enable with `csrutil enable` when done.

Without SIP disabled and root access, `task_for_pid` against UIKitSystem will fail.

## Build

```bash
clang -o runner runner-mac-iosapp.c -lobjc
```

## Sign With Debug Entitlement

Create `entitlements.xml`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.debugger</key>
  <true/>
</dict>
</plist>
```

Find identities:

```bash
security find-identity -v -p codesigning
```

Sign:

```bash
codesign -s "<IDENTITY>" --entitlements entitlements.xml runner
```

Verify:

```bash
codesign -d --entitlements :- runner
```

## Usage

```bash
sudo ./runner /path/to/ios_binary
```

Optional pause mode:

```bash
sudo ./runner --pause /path/to/ios_binary
sudo ./runner /path/to/ios_binary --pause
```

If the child binary needs an argument that matches a runner flag, stop runner option parsing with `--`:

```bash
sudo ./runner /path/to/ios_binary -- --pause
```

The runner will always:
1. Spawn the iOS binary suspended
2. Patch dyld policy in the child
3. Patch UIKitSystem so it recognizes the process as an app
4. Attach with `ptrace` to set `CS_DEBUGGED` so the dyld patch survives AMFI validation
5. Detach and let the child continue, or pause for debugger attach if `--pause` was provided
6. Wait for the child to exit

## Troubleshooting

- `task_for_pid failed`: SIP is still enabled, not running as root, or signing/entitlements are missing.
- `UIKitSystem process not found`: environment does not have UIKitSystem running.
- `Failed to find RunningBoardServices`: target process image list differs from expected layout.
- `Failed to find offset of _amfi_check_dyld_policy_self`: the local `/usr/lib/dyld` symbol layout differs from what the runner expects.
- `Expected child to stop after ...` or `Timed out waiting for child stop after pause handoff`: the debugger stop handoff did not behave as expected on this OS build; rerun with `--pause` and inspect the exact stop messages.
- `fopen /dev/tty` or `fgetc /dev/tty`: the runner was started without a usable controlling terminal, so pause mode cannot wait for Enter.
- `posix_spawnattr_set_platform_np` failures: API/OS behavior mismatch.

## Notes

- This code depends on private APIs and binary patching behavior that can break across macOS/iOS versions.
- Use only in controlled/research environments where you have authorization.
