#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/reg.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <errno.h>
#include <signal.h>
#include <ctype.h>

#define INJECT_BUFFER_SIZE 256
#define MAX_SHELLCODE_SIZE 64

typedef enum {
    MODE_ATTACH_ONLY,
    MODE_MEM_READ,
    MODE_MEM_WRITE,
    MODE_REG_MODIFY,
    MODE_SHELLCODE,
    MODE_ALL
} InjectMode;

typedef struct {
    pid_t target_pid;
    InjectMode mode;
    int verbose;
} InjectConfig;

const char *shellcode_nop[] = {
#if defined(__x86_64__)
    "\x90\x90\x90\x90",
#else
    "\x90\x90\x90\x90",
#endif
};

void print_usage(const char *prog_name) {
    printf("用法: %s [选项] <目标PID>\n", prog_name);
    printf("无害注入模拟程序 - 用于测试安全监控工具\n\n");
    printf("选项:\n");
    printf("  -m, --mode <模式>     注入测试模式:\n");
    printf("                          attach   - 仅ptrace附加 (默认)\n");
    printf("                          read     - 读取目标内存\n");
    printf("                          write    - 写入目标内存 (需谨慎)\n");
    printf("                          reg      - 修改寄存器\n");
    printf("                          shellcode - 注入nop指令\n");
    printf("                          all      - 执行所有测试\n");
    printf("  -v, --verbose         详细输出\n");
    printf("  -h, --help            显示帮助信息\n\n");
    printf("警告:\n");
    printf("  除了 'attach' 和 'read' 模式外，其他模式可能会影响目标进程。\n");
    printf("  建议仅对测试目标进程使用这些模式。\n\n");
    printf("示例:\n");
    printf("  %s -m attach 12345\n", prog_name);
    printf("  %s -m read -v 12345\n", prog_name);
    printf("  %s -m all 12345\n", prog_name);
}

long get_syscall_number(struct user_regs_struct *regs) {
#if defined(__x86_64__)
    return regs->orig_rax;
#elif defined(__i386__)
    return regs->orig_eax;
#else
    return 0;
#endif
}

void set_syscall_return(struct user_regs_struct *regs, long value) {
#if defined(__x86_64__)
    regs->rax = value;
#elif defined(__i386__)
    regs->eax = value;
#endif
}

int attach_process(pid_t pid, int verbose) {
    if (verbose) printf("[*] 正在附加到进程 PID: %d\n", pid);
    
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) {
        perror("ptrace PTRACE_ATTACH 失败");
        return -1;
    }
    
    if (verbose) printf("[+] 已成功附加到进程\n");
    return 0;
}

int wait_for_stop(pid_t pid, int verbose) {
    int status;
    if (verbose) printf("[*] 等待进程停止...\n");
    
    if (waitpid(pid, &status, 0) == -1) {
        perror("waitpid 失败");
        return -1;
    }
    
    if (WIFSTOPPED(status)) {
        if (verbose) printf("[+] 进程已停止，信号: %d\n", WSTOPSIG(status));
        return 0;
    }
    
    printf("[-] 进程状态异常\n");
    return -1;
}

int detach_process(pid_t pid, int verbose) {
    if (verbose) printf("[*] 正在从进程分离...\n");
    
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        perror("ptrace PTRACE_DETACH 失败");
        return -1;
    }
    
    if (verbose) printf("[+] 已成功分离\n");
    return 0;
}

int read_registers(pid_t pid, struct user_regs_struct *regs, int verbose) {
    if (verbose) printf("[*] 正在读取寄存器...\n");
    
    if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1) {
        perror("ptrace PTRACE_GETREGS 失败");
        return -1;
    }
    
    if (verbose) {
        printf("[+] 寄存器读取成功\n");
#if defined(__x86_64__)
        printf("    RIP: 0x%llx\n", (unsigned long long)regs->rip);
        printf("    RSP: 0x%llx\n", (unsigned long long)regs->rsp);
        printf("    RAX: 0x%llx\n", (unsigned long long)regs->rax);
        printf("    RBX: 0x%llx\n", (unsigned long long)regs->rbx);
        printf("    RCX: 0x%llx\n", (unsigned long long)regs->rcx);
        printf("    RDX: 0x%llx\n", (unsigned long long)regs->rdx);
#elif defined(__i386__)
        printf("    EIP: 0x%lx\n", (unsigned long)regs->eip);
        printf("    ESP: 0x%lx\n", (unsigned long)regs->esp);
        printf("    EAX: 0x%lx\n", (unsigned long)regs->eax);
        printf("    EBX: 0x%lx\n", (unsigned long)regs->ebx);
#endif
    }
    return 0;
}

int write_registers(pid_t pid, struct user_regs_struct *regs, int verbose) {
    if (verbose) printf("[*] 正在写入寄存器...\n");
    
    if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1) {
        perror("ptrace PTRACE_SETREGS 失败");
        return -1;
    }
    
    if (verbose) printf("[+] 寄存器写入成功\n");
    return 0;
}

long read_memory(pid_t pid, unsigned long addr, int verbose) {
    errno = 0;
    long data = ptrace(PTRACE_PEEKTEXT, pid, (void*)addr, NULL);
    
    if (errno != 0) {
        if (verbose) printf("[-] 读取内存 0x%lx 失败: %s\n", addr, strerror(errno));
        return -1;
    }
    
    if (verbose) printf("[+] 内存 0x%lx = 0x%lx\n", addr, data);
    return data;
}

int write_memory(pid_t pid, unsigned long addr, long data, int verbose) {
    if (verbose) printf("[*] 正在写入内存 0x%lx = 0x%lx...\n", addr, data);
    
    if (ptrace(PTRACE_POKETEXT, pid, (void*)addr, (void*)data) == -1) {
        perror("ptrace PTRACE_POKETEXT 失败");
        return -1;
    }
    
    if (verbose) printf("[+] 内存写入成功\n");
    return 0;
}

int test_attach_only(InjectConfig *config) {
    printf("\n========================================\n");
    printf("  测试模式: PTRACE_ATTACH (仅附加)\n");
    printf("========================================\n");
    
    if (attach_process(config->target_pid, config->verbose) != 0) {
        return -1;
    }
    
    if (wait_for_stop(config->target_pid, config->verbose) != 0) {
        ptrace(PTRACE_DETACH, config->target_pid, NULL, NULL);
        return -1;
    }
    
    struct user_regs_struct regs;
    read_registers(config->target_pid, &regs, config->verbose);
    
    printf("\n[!] 安全监控工具应该检测到 Ptrace附加 行为\n");
    printf("[!] 源进程: injector, 目标进程: PID %d\n", config->target_pid);
    
    printf("\n[*] 正在分离...\n");
    detach_process(config->target_pid, config->verbose);
    
    return 0;
}

int test_mem_read(InjectConfig *config) {
    printf("\n========================================\n");
    printf("  测试模式: 内存读取\n");
    printf("========================================\n");
    
    if (attach_process(config->target_pid, config->verbose) != 0) {
        return -1;
    }
    
    if (wait_for_stop(config->target_pid, config->verbose) != 0) {
        ptrace(PTRACE_DETACH, config->target_pid, NULL, NULL);
        return -1;
    }
    
    struct user_regs_struct regs;
    if (read_registers(config->target_pid, &regs, config->verbose) == 0) {
        unsigned long read_addr;
#if defined(__x86_64__)
        read_addr = (unsigned long)regs.rip;
#elif defined(__i386__)
        read_addr = (unsigned long)regs.eip;
#else
        read_addr = 0;
#endif
        
        if (read_addr != 0) {
            printf("[*] 尝试从 RIP/EIP 读取内存...\n");
            for (int i = 0; i < 3; i++) {
                read_memory(config->target_pid, read_addr + i * sizeof(long), config->verbose);
            }
        }
    }
    
    printf("\n[!] 安全监控工具应该检测到 Ptrace附加 行为\n");
    
    printf("\n[*] 正在分离...\n");
    detach_process(config->target_pid, config->verbose);
    
    return 0;
}

int test_mem_write(InjectConfig *config) {
    printf("\n========================================\n");
    printf("  测试模式: 内存写入\n");
    printf("========================================\n");
    printf("[!] 警告: 此操作会修改目标进程内存，可能导致目标进程崩溃\n");
    printf("[!] 建议仅对测试目标进程使用\n");
    printf("[!] 是否继续? (y/N): ");
    fflush(stdout);
    
    char response[8];
    if (fgets(response, sizeof(response), stdin) == NULL) {
        printf("[-] 已取消\n");
        return 0;
    }
    
    if (response[0] != 'y' && response[0] != 'Y') {
        printf("[-] 已取消\n");
        return 0;
    }
    
    if (attach_process(config->target_pid, config->verbose) != 0) {
        return -1;
    }
    
    if (wait_for_stop(config->target_pid, config->verbose) != 0) {
        ptrace(PTRACE_DETACH, config->target_pid, NULL, NULL);
        return -1;
    }
    
    struct user_regs_struct regs;
    if (read_registers(config->target_pid, &regs, config->verbose) == 0) {
        unsigned long write_addr;
#if defined(__x86_64__)
        write_addr = (unsigned long)regs.rip;
#elif defined(__i386__)
        write_addr = (unsigned long)regs.eip;
#else
        write_addr = 0;
#endif
        
        if (write_addr != 0) {
            long original = read_memory(config->target_pid, write_addr, 1);
            
            long nop_sled = 0x9090909090909090;
            printf("[*] 写入 NOP 指令到 0x%lx...\n", write_addr);
            if (write_memory(config->target_pid, write_addr, nop_sled, config->verbose) == 0) {
                printf("[+] 写入成功\n");
                printf("[!] 安全监控工具应该检测到 跨进程内存写入 行为\n");
                
                printf("[*] 恢复原始数据...\n");
                if (original != -1) {
                    write_memory(config->target_pid, write_addr, original, config->verbose);
                }
            }
        }
    }
    
    printf("\n[*] 正在分离...\n");
    detach_process(config->target_pid, config->verbose);
    
    return 0;
}

int test_reg_modify(InjectConfig *config) {
    printf("\n========================================\n");
    printf("  测试模式: 寄存器修改\n");
    printf("========================================\n");
    printf("[!] 警告: 此操作会修改目标进程寄存器，可能导致目标进程崩溃\n");
    printf("[!] 建议仅对测试目标进程使用\n");
    printf("[!] 是否继续? (y/N): ");
    fflush(stdout);
    
    char response[8];
    if (fgets(response, sizeof(response), stdin) == NULL) {
        printf("[-] 已取消\n");
        return 0;
    }
    
    if (response[0] != 'y' && response[0] != 'Y') {
        printf("[-] 已取消\n");
        return 0;
    }
    
    if (attach_process(config->target_pid, config->verbose) != 0) {
        return -1;
    }
    
    if (wait_for_stop(config->target_pid, config->verbose) != 0) {
        ptrace(PTRACE_DETACH, config->target_pid, NULL, NULL);
        return -1;
    }
    
    struct user_regs_struct original_regs;
    if (read_registers(config->target_pid, &original_regs, config->verbose) == 0) {
        struct user_regs_struct modified_regs = original_regs;
        
#if defined(__x86_64__)
        unsigned long long original_rax = modified_regs.rax;
        modified_regs.rax = 0x12345678;
#elif defined(__i386__)
        unsigned long original_eax = modified_regs.eax;
        modified_regs.eax = 0x12345678;
#endif
        
        printf("[*] 修改寄存器...\n");
        if (write_registers(config->target_pid, &modified_regs, config->verbose) == 0) {
            printf("[+] 寄存器修改成功\n");
            printf("[!] 安全监控工具应该检测到 Ptrace相关 行为\n");
            
            printf("[*] 恢复原始寄存器...\n");
            write_registers(config->target_pid, &original_regs, config->verbose);
        }
    }
    
    printf("\n[*] 正在分离...\n");
    detach_process(config->target_pid, config->verbose);
    
    return 0;
}

int run_tests(InjectConfig *config) {
    printf("========================================\n");
    printf("  无害注入模拟程序\n");
    printf("========================================\n");
    printf("目标PID: %d\n", config->target_pid);
    printf("测试模式: ");
    switch (config->mode) {
        case MODE_ATTACH_ONLY: printf("仅附加\n"); break;
        case MODE_MEM_READ: printf("内存读取\n"); break;
        case MODE_MEM_WRITE: printf("内存写入\n"); break;
        case MODE_REG_MODIFY: printf("寄存器修改\n"); break;
        case MODE_SHELLCODE: printf("Shellcode注入\n"); break;
        case MODE_ALL: printf("所有测试\n"); break;
    }
    printf("========================================\n");
    
    int result = 0;
    
    switch (config->mode) {
        case MODE_ATTACH_ONLY:
            result = test_attach_only(config);
            break;
        case MODE_MEM_READ:
            result = test_mem_read(config);
            break;
        case MODE_MEM_WRITE:
            result = test_mem_write(config);
            break;
        case MODE_REG_MODIFY:
            result = test_reg_modify(config);
            break;
        case MODE_SHELLCODE:
            printf("\n[!] Shellcode 模式需要更复杂的操作，已合并到内存写入测试\n");
            result = test_mem_write(config);
            break;
        case MODE_ALL:
            result = test_attach_only(config);
            if (result == 0) {
                printf("\n[*] 等待 2 秒后进行下一个测试...\n");
                sleep(2);
                result = test_mem_read(config);
            }
            break;
    }
    
    if (result == 0) {
        printf("\n========================================\n");
        printf("  测试完成\n");
        printf("========================================\n");
        printf("[!] 请检查安全监控工具的输出，确认是否检测到注入行为\n");
        printf("[!] 预期检测结果:\n");
        if (config->mode == MODE_ATTACH_ONLY || config->mode == MODE_MEM_READ || config->mode == MODE_ALL) {
            printf("    - 类型: Ptrace附加\n");
            printf("    - 源进程: injector\n");
            printf("    - 目标进程: PID %d\n", config->target_pid);
        }
    } else {
        printf("\n[-] 测试执行失败\n");
    }
    
    return result;
}

int main(int argc, char *argv[]) {
    InjectConfig config;
    memset(&config, 0, sizeof(config));
    config.mode = MODE_ATTACH_ONLY;
    config.verbose = 0;
    config.target_pid = -1;
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mode") == 0) {
            if (i + 1 < argc) {
                i++;
                if (strcmp(argv[i], "attach") == 0) {
                    config.mode = MODE_ATTACH_ONLY;
                } else if (strcmp(argv[i], "read") == 0) {
                    config.mode = MODE_MEM_READ;
                } else if (strcmp(argv[i], "write") == 0) {
                    config.mode = MODE_MEM_WRITE;
                } else if (strcmp(argv[i], "reg") == 0) {
                    config.mode = MODE_REG_MODIFY;
                } else if (strcmp(argv[i], "shellcode") == 0) {
                    config.mode = MODE_SHELLCODE;
                } else if (strcmp(argv[i], "all") == 0) {
                    config.mode = MODE_ALL;
                } else {
                    fprintf(stderr, "未知模式: %s\n", argv[i]);
                    print_usage(argv[0]);
                    return 1;
                }
            }
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            config.verbose = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (isdigit((unsigned char)argv[i][0])) {
            config.target_pid = atoi(argv[i]);
        } else {
            fprintf(stderr, "未知选项: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }
    
    if (config.target_pid <= 0) {
        fprintf(stderr, "错误: 未指定目标PID\n");
        print_usage(argv[0]);
        return 1;
    }
    
    if (config.target_pid == getpid()) {
        fprintf(stderr, "错误: 不能注入自己的进程\n");
        return 1;
    }
    
    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d", config.target_pid);
    if (access(proc_path, F_OK) != 0) {
        fprintf(stderr, "错误: 目标进程 %d 不存在\n", config.target_pid);
        return 1;
    }
    
    if (getuid() != 0) {
        printf("[WARN] 建议以 root 权限运行以获得完整的 ptrace 能力\n");
    }
    
    return run_tests(&config);
}
