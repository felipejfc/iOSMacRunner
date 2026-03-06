// clang -o runner runner-mac-iosapp.c -lobjc
// cat <<EOF > entitlements.xml
// <?xml version="1.0" encoding="UTF-8"?>
// <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"\>
// <plist version="1.0">
// <dict>
//     <key>com.apple.security.cs.debugger</key>
//     <true/>
// </dict>
// </plist>
// EOF

// # Find available code signing identities using `security find-identity`
// codesign -s "$IDENTITY" --entitlements entitlements.xml runner
//


#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <spawn.h>
#include <sys/wait.h>
#include <objc/runtime.h>
#include <mach/mach_init.h>
#include <mach/vm_map.h>
#include <mach/vm_page_size.h>
#include <mach/task_info.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <sys/ptrace.h>

#ifndef PT_ATTACHEXC
#define PT_ATTACHEXC 14
#endif

#if defined(__arm64e__)
#include <ptrauth.h>
#endif

#define page_align(addr) (vm_address_t)((uintptr_t)(addr) & (~(vm_page_size - 1)))

#define PLATFORM_IOS 2

extern char **environ;

extern int posix_spawnattr_set_platform_np(posix_spawnattr_t*, int, int);

static int wait_for_child_stop(pid_t pid, int *status, const char *context) {
    int rv = waitpid(pid, status, WUNTRACED);
    if (rv == -1) {
        perror("waitpid");
        return -1;
    }

    if (!WIFSTOPPED(*status)) {
        fprintf(stderr, "[-] Expected child to stop after %s, status=0x%x\n", context, *status);
        return -1;
    }

    printf("[*] Child stopped on signal %d (%s)\n", WSTOPSIG(*status), context);
    return 0;
}

static int wait_for_child_stop_nohang(pid_t pid, int *status, const char *context, useconds_t poll_delay_us, int max_attempts) {
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        int rv = waitpid(pid, status, WUNTRACED | WNOHANG);
        if (rv == -1) {
            perror("waitpid");
            return -1;
        }

        if (rv == 0) {
            usleep(poll_delay_us);
            continue;
        }

        if (!WIFSTOPPED(*status)) {
            fprintf(stderr, "[-] Expected child to stop after %s, status=0x%x\n", context, *status);
            return -1;
        }

        printf("[*] Child stopped on signal %d (%s)\n", WSTOPSIG(*status), context);
        return 0;
    }

    fprintf(stderr, "[-] Timed out waiting for child stop after %s\n", context);
    return -1;
}

static int wait_for_enter_on_tty(void) {
    FILE *tty = fopen("/dev/tty", "r");
    if (!tty) {
        perror("fopen /dev/tty");
        return -1;
    }

    int ch;
    do {
        ch = fgetc(tty);
    } while (ch != '\n' && ch != EOF);

    int saved_errno = errno;
    fclose(tty);

    if (ch == EOF) {
        errno = saved_errno;
        perror("fgetc /dev/tty");
        return -1;
    }

    return 0;
}

void instrument(pid_t pid) {
    kern_return_t kr;
    task_t task;

    puts("[*] Patching child process to allow dyld interposing...");

    // Find patch point
    FILE* output = popen("nm -arch arm64e /usr/lib/dyld  | grep _amfi_check_dyld_policy_self", "r");
    unsigned int patch_offset;
    int r = fscanf(output, "%x t _amfi_check_dyld_policy_self", &patch_offset);
    if (r != 1) {
        printf("Failed to find offset of _amfi_check_dyld_policy_self in /usr/lib/dyld\n");
        return;
    }

    printf("[*] _amfi_check_dyld_policy_self at offset 0x%x in /usr/lib/dyld\n", patch_offset);

    // Attach to the target process
    kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        printf("task_for_pid failed. Is this binary signed and possesses the com.apple.security.cs.debugger entitlement?\n");
        return;
    }

    vm_address_t dyld_addr = 0;
    int headers_found = 0;

    vm_address_t addr = 0;
    vm_size_t size;
    vm_region_submap_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
    unsigned int depth = 0;

    while (1) {
        // get next memory region
        kr = vm_region_recurse_64(task, &addr, &size, &depth, (vm_region_info_t)&info, &info_count);

        if (kr != KERN_SUCCESS)
            break;

        unsigned int header;

        vm_size_t bytes_read;
        kr = vm_read_overwrite(task, addr, 4, (vm_address_t)&header, &bytes_read);
        if (kr != KERN_SUCCESS) {
            // TODO handle this, some mappings are probably just not readable
            printf("vm_read_overwrite failed\n");
            return;
        }


        if (bytes_read != 4) {
            // TODO handle this properly
            printf("[-] vm_read read to few bytes\n");
            return;
        }


        if (header == 0xfeedfacf) {
            headers_found++;
        }


        if (headers_found == 2) {
            // This is dyld
            dyld_addr = addr;
            break;
        }


        addr += size;
    }


    if (dyld_addr == 0) {
        printf("[-] Failed to find /usr/lib/dyld\n");
        return;
    }


    printf("[*] /usr/lib/dyld mapped at 0x%lx\n", dyld_addr);

    vm_address_t patch_addr = dyld_addr + patch_offset;
    // VM_PROT_COPY forces COW, probably, see vm_map_protect in vm_map.c
    kr = vm_protect(task, page_align(patch_addr), vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);

    if (kr != KERN_SUCCESS) {
        printf("vm_protect failed\n");
        return;
    }

   

    // MOV X8, 0x5f

    // STR X8, [X1]

    // RET

    const char* code = "\xe8\x0b\x80\xd2\x28\x00\x00\xf9\xc0\x03\x5f\xd6";

    kr = vm_write(task, patch_addr, (vm_offset_t)code, 12);
    if (kr != KERN_SUCCESS) {
        printf("vm_write failed\n");
        return;
    }


    kr = vm_protect(task, page_align(patch_addr), vm_page_size, false, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS) {
        printf("vm_protect failed\n");
        return;
    }

    puts("[+] Successfully patched _amfi_check_dyld_policy_self");
}

task_t get_uikitsystem_task() {
    // Find UIKitSystem process
    FILE* output = popen("ps -ax | grep UIKitSystem | grep -v grep", "r");
    if (!output) {
        printf("[-] Failed to execute ps command\n");
        return TASK_NULL;
    }

    pid_t uikit_pid;
    char line[256];
    if (fgets(line, sizeof(line), output) == NULL) {
        printf("[-] UIKitSystem process not found\n");
        pclose(output);
        return TASK_NULL;
    }
    pclose(output);

    // Parse PID from ps output
    if (sscanf(line, "%d", &uikit_pid) != 1) {
        printf("[-] Failed to parse UIKitSystem PID\n");
        return TASK_NULL;
    }

    printf("[*] Found UIKitSystem with PID: %d\n", uikit_pid);

    // Get task port
    task_t task;
    kern_return_t kr = task_for_pid(mach_task_self(), uikit_pid, &task);
    if (kr != KERN_SUCCESS) {
        printf("[-] task_for_pid failed for UIKitSystem. Error: %d\n", kr);
        return TASK_NULL;
    }

    printf("[+] Successfully got task port for UIKitSystem\n");
    return task;
}

uintptr_t find_local_runningboard_base() {
    uint32_t image_count = _dyld_image_count();
    for (uint32_t i = 0; i < image_count; i++) {
        const char* image_name = _dyld_get_image_name(i);
        if (image_name && strstr(image_name, "RunningBoardServices.framework")) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }

    return 0;
}

uintptr_t find_is_application_offset() {
    const char* rbs_path = "/System/Library/PrivateFrameworks/RunningBoardServices.framework/Versions/A/RunningBoardServices";
    void* rbs_handle = dlopen(rbs_path, RTLD_NOW);
    if (!rbs_handle) {
        printf("[-] dlopen failed for RunningBoardServices: %s\n", dlerror());
        return 0;
    }

    Class cls = (Class)objc_getClass("RBSProcessIdentity");
    if (!cls) {
        printf("[-] Failed to find class RBSProcessIdentity\n");
        return 0;
    }

    SEL selector = sel_registerName("isApplication");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) {
        printf("[-] Failed to find method -[RBSProcessIdentity isApplication]\n");
        return 0;
    }

    IMP imp = method_getImplementation(method);
    uintptr_t imp_addr = (uintptr_t)imp;
#if defined(__arm64e__)
    imp_addr = (uintptr_t)ptrauth_strip((void*)imp_addr, ptrauth_key_function_pointer);
#endif

    uintptr_t local_rbs_base = find_local_runningboard_base();
    if (local_rbs_base == 0) {
        printf("[-] Failed to find local RunningBoardServices base\n");
        return 0;
    }

    if (imp_addr < local_rbs_base) {
        printf("[-] Invalid isApplication implementation address\n");
        return 0;
    }

    uintptr_t method_offset = imp_addr - local_rbs_base;
    printf("[*] Local -[RBSProcessIdentity isApplication] at 0x%lx (offset 0x%lx)\n",
           imp_addr, method_offset);
    return method_offset;
}

void patch_is_application(task_t task) {
    // Get dyld info
    struct task_dyld_info dyld_info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &count) != KERN_SUCCESS) {
        printf("[-] Failed to get task info\n");
        return;
    }

    // Read dyld_all_image_infos
    struct dyld_all_image_infos all_image_infos;
    vm_size_t bytes_read;
    kern_return_t kr = vm_read_overwrite(task, dyld_info.all_image_info_addr, 
                                        sizeof(struct dyld_all_image_infos),
                                        (vm_address_t)&all_image_infos, &bytes_read);
    if (kr != KERN_SUCCESS) {
        printf("[-] Failed to read all_image_infos\n");
        return;
    }

    // Read image info array
    struct dyld_image_info* image_infos = malloc(sizeof(struct dyld_image_info) * all_image_infos.infoArrayCount);
    kr = vm_read_overwrite(task, (vm_address_t)all_image_infos.infoArray,
                          sizeof(struct dyld_image_info) * all_image_infos.infoArrayCount,
                          (vm_address_t)image_infos, &bytes_read);
    if (kr != KERN_SUCCESS) {
        printf("[-] Failed to read image_infos\n");
        free(image_infos);
        return;
    }

    // Find RunningBoardServices in UIKitSystem task
    vm_address_t rbs_base = 0;
    for (uint32_t i = 0; i < all_image_infos.infoArrayCount; i++) {
        char path[1024] = {0};
        kr = vm_read_overwrite(task, (vm_address_t)image_infos[i].imageFilePath,
                              sizeof(path) - 1, (vm_address_t)path, &bytes_read);
        if (kr == KERN_SUCCESS && strstr(path, "RunningBoardServices")) {
            rbs_base = (vm_address_t)image_infos[i].imageLoadAddress;
            break;
        }
    }
    free(image_infos);

    if (rbs_base == 0) {
        printf("[-] Failed to find RunningBoardServices\n");
        return;
    }

    printf("[*] Found RunningBoardServices at 0x%lx\n", rbs_base);

    uintptr_t method_offset = find_is_application_offset();
    if (method_offset == 0) {
        return;
    }

    vm_address_t method_addr = rbs_base + method_offset;

    printf("[*] Target isApplication method in UIKitSystem at 0x%lx\n", method_addr);
    
    uint32_t original_code[2] = {0};
    kr = vm_read_overwrite(task, method_addr, sizeof(original_code), (vm_address_t)original_code, &bytes_read);
    if (kr != KERN_SUCCESS || bytes_read != sizeof(original_code)) {
        printf("[-] Failed to read target method bytes\n");
        return;
    }
    printf("[*] Original code: 0x%08x 0x%08x\n", original_code[0], original_code[1]);

    const uint32_t patch_code[2] = {0x52800020, 0xD65F03C0}; // mov w0, #1 ; ret
    if (original_code[0] == patch_code[0] && original_code[1] == patch_code[1]) {
        printf("[*] isApplication method already patched\n");
        return;
    }

    vm_address_t first_page = page_align(method_addr);
    vm_address_t last_page = page_align(method_addr + sizeof(patch_code) - 1);
    vm_size_t protect_size = (last_page == first_page) ? vm_page_size : (2 * vm_page_size);

    // Make memory writable
    kr = vm_protect(task, first_page, protect_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        printf("[-] vm_protect (RW) failed: %d\n", kr);
        return;
    }

    kr = vm_write(task, method_addr, (vm_offset_t)patch_code, sizeof(patch_code));
    if (kr != KERN_SUCCESS) {
        printf("[-] vm_write failed: %d\n", kr);
        return;
    }

    // Restore memory protection
    kr = vm_protect(task, first_page, protect_size, false, VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        printf("[-] vm_protect (RX) failed: %d\n", kr);
        return;
    }

    uint32_t patched_code[2] = {0};
    kr = vm_read_overwrite(task, method_addr, sizeof(patched_code), (vm_address_t)patched_code, &bytes_read);
    if (kr == KERN_SUCCESS && bytes_read == sizeof(patched_code)) {
        printf("[*] Patched code:  0x%08x 0x%08x\n", patched_code[0], patched_code[1]);
    }

    printf("[+] Successfully patched -[RBSProcessIdentity isApplication]\n");
}

int run(char *const *argv, int pause) {

    pid_t pid;
    int rv;

    posix_spawnattr_t attr;
    rv = posix_spawnattr_init(&attr);
    if (rv != 0) {
        perror("posix_spawnattr_init");
        return -1;
    }

    rv = posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED);
    if (rv != 0) {
        perror("posix_spawnattr_setflags");
        return -1;
    }

    rv = posix_spawnattr_set_platform_np(&attr, PLATFORM_IOS, 0);
    if (rv != 0) {
        perror("posix_spawnattr_set_platform_np");
        return -1;
    }

    rv = posix_spawn(&pid, argv[0], NULL, &attr, argv, environ);

    if (rv != 0) {
        perror("posix_spawn");
        return -1;
    }

    printf("[+] Child process created with pid: %i\n", pid);

    // Patch dyld while the process is guaranteed suspended
    // (POSIX_SPAWN_START_SUSPENDED keeps it task-suspended).
    instrument(pid);

    task_t task = get_uikitsystem_task();
    patch_is_application(task);

    // Now set CS_DEBUGGED via ptrace so the modified dyld pages
    // won't trigger AMFI's code signature page validation.
    if (ptrace(PT_ATTACHEXC, pid, 0, 0) == -1) {
        perror("ptrace PT_ATTACHEXC");
        return -1;
    }
    puts("[*] CS_DEBUGGED set via ptrace");

    // Ensure the task is resumed so ptrace's SIGSTOP can be delivered.
    // ptrace may or may not have already resumed the spawn suspension internally.
    task_t child_task;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &child_task);
    if (kr == KERN_SUCCESS) {
        task_resume(child_task); // OK if this fails (already resumed)
    }

    // Wait for the process to stop on ptrace's SIGSTOP
    int status;
    if (wait_for_child_stop(pid, &status, "ptrace attach") != 0) {
        return -1;
    }

    if (pause) {
        // Queue a real SIGSTOP before detaching so the child stops again as soon
        // as the tracer is released and the debugger can attach to a stopped task.
        if (kill(pid, SIGSTOP) == -1) {
            perror("kill SIGSTOP");
            return -1;
        }
        if (ptrace(PT_DETACH, pid, (caddr_t)1, 0) == -1) {
            perror("ptrace PT_DETACH");
            return -1;
        }

        if (wait_for_child_stop_nohang(pid, &status, "pause handoff", 10000, 200) != 0) {
            // Fall back to a post-detach stop if the queued SIGSTOP was not observed.
            if (kill(pid, SIGSTOP) == -1) {
                perror("kill SIGSTOP fallback");
                return -1;
            }
            if (wait_for_child_stop(pid, &status, "pause fallback") != 0) {
                return -1;
            }
        }

        printf("[*] Process paused (pid: %d). Attach your debugger now.\n", pid);
        printf("[*] Press Enter to send SIGCONT...\n");
        if (wait_for_enter_on_tty() != 0) {
            fprintf(stderr, "[-] Failed to read Enter from the controlling terminal; process remains stopped.\n");
            return -1;
        }
        if (kill(pid, SIGCONT) == -1) {
            perror("kill SIGCONT");
            return -1;
        }
    } else {
        // Detach ptrace and let the process run. CS_DEBUGGED persists after detach.
        if (ptrace(PT_DETACH, pid, (caddr_t)1, 0) == -1) {
            perror("ptrace PT_DETACH");
            return -1;
        }
    }

    // Wait for the process to exit
    rv = waitpid(pid, &status, 0);
    if (rv == -1) {
         perror("waitpid");
        return -1;
    }

    printf("[*] Child exited with status %i\n", status);
    posix_spawnattr_destroy(&attr);
    return 0;

}


int main(int argc, char* argv[]) {

    if (argc <= 1) {
        printf("Usage: %s [--pause] path/to/ios_binary [args...]\n", argv[0]);
        printf("       %s [runner_options] path/to/ios_binary [args...]\n", argv[0]);
        printf("       Use -- to stop parsing runner options.\n");
        return 0;
    }

    int pause = 0;
    int passthrough = 0;
    int child_argc = 0;
    char **child_argv = calloc((size_t)argc, sizeof(char *));
    if (!child_argv) {
        perror("calloc");
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (!passthrough && strcmp(argv[i], "--") == 0) {
            passthrough = 1;
            continue;
        }

        if (!passthrough && strcmp(argv[i], "--pause") == 0) {
            pause = 1;
            continue;
        }

        child_argv[child_argc++] = argv[i];
    }

    if (child_argc == 0) {
        printf("Usage: %s [--pause] path/to/ios_binary [args...]\n", argv[0]);
        printf("       %s [runner_options] path/to/ios_binary [args...]\n", argv[0]);
        printf("       Use -- to stop parsing runner options.\n");
        free(child_argv);
        return 0;
    }

    child_argv[child_argc] = NULL;

    printf("[*] Preparing to execute iOS binary %s\n", child_argv[0]);
    int exit_code = run(child_argv, pause);
    free(child_argv);
    return exit_code;

}
