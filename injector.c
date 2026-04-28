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
#include <errno.h>
#include <signal.h>

#define INJECT_BUFFER_SIZE 64

void print_usage(const char *prog_name) {
    printf("用法: %s <目标PID>\n", prog_name);
    printf("无害注入模拟程序 - 用于测试安全监控工具\n\n");
    printf("说明:\n");
    printf("  此程序使用 ptrace 附加到目标进程，执行无害操作模拟注入行为。\n");
    printf("  仅用于安全监控工具的测试验证，不会对目标进程造成实际危害。\n\n");
    printf("示例:\n");
    printf("  %s 12345\n", prog_name);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    pid_t target_pid = atoi(argv[1]);
    if (target_pid <= 0) {
        fprintf(stderr, "错误: 无效的目标PID\n");
        return 1;
    }
    
    printf("[INFO] 无害注入模拟程序启动\n");
    printf("[INFO] 目标PID: %d\n", target_pid);
    printf("[INFO] 注意: 这是一个测试程序，仅执行无害操作\n\n");
    
    printf("[STEP 1] 正在附加到目标进程 (ptrace PTRACE_ATTACH)...\n");
    if (ptrace(PTRACE_ATTACH, target_pid, NULL, NULL) == -1) {
        perror("ptrace ATTACH 失败");
        fprintf(stderr, "可能原因:\n");
        fprintf(stderr, "  1. 目标进程不存在\n");
        fprintf(stderr, "  2. 需要root权限 (目标进程不属于当前用户)\n");
        fprintf(stderr, "  3. 目标进程已被其他调试器附加\n");
        return 1;
    }
    printf("[SUCCESS] 已成功附加到目标进程\n");
    
    printf("[STEP 2] 等待目标进程停止...\n");
    int status;
    if (waitpid(target_pid, &status, 0) == -1) {
        perror("waitpid 失败");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    
    if (WIFSTOPPED(status)) {
        printf("[SUCCESS] 目标进程已停止，停止信号: %d\n", WSTOPSIG(status));
    } else {
        printf("[WARN] 目标进程状态异常\n");
    }
    
    printf("[STEP 3] 读取目标进程寄存器 (模拟注入准备)...\n");
    struct user_regs_struct regs;
    memset(&regs, 0, sizeof(regs));
    
    if (ptrace(PTRACE_GETREGS, target_pid, NULL, &regs) == -1) {
        perror("ptrace GETREGS 失败 (某些架构可能不支持)");
        printf("[INFO] 继续执行其他测试操作...\n");
    } else {
        printf("[SUCCESS] 已读取目标进程寄存器\n");
#if defined(__x86_64__)
        printf("[INFO] 目标 RIP: 0x%llx\n", (unsigned long long)regs.rip);
        printf("[INFO] 目标 RSP: 0x%llx\n", (unsigned long long)regs.rsp);
#elif defined(__i386__)
        printf("[INFO] 目标 EIP: 0x%lx\n", (unsigned long)regs.eip);
        printf("[INFO] 目标 ESP: 0x%lx\n", (unsigned long)regs.esp);
#endif
    }
    
    printf("[STEP 4] 读取目标进程内存 (无害模拟)...\n");
    unsigned long read_addr = 0;
#if defined(__x86_64__)
    if (regs.rip != 0) {
        read_addr = regs.rip;
    }
#elif defined(__i386__)
    if (regs.eip != 0) {
        read_addr = regs.eip;
    }
#endif
    
    if (read_addr != 0) {
        errno = 0;
        long data = ptrace(PTRACE_PEEKTEXT, target_pid, (void*)read_addr, NULL);
        if (errno == 0) {
            printf("[SUCCESS] 已读取目标内存地址 0x%lx 的数据: 0x%lx\n", 
                   (unsigned long)read_addr, (unsigned long)data);
        } else {
            printf("[INFO] 读取内存失败 (可能地址不可读)，这是正常的\n");
        }
    } else {
        printf("[INFO] 无法获取有效读取地址，跳过内存读取\n");
    }
    
    printf("\n[INFO] 所有测试操作已完成\n");
    printf("[INFO] 此程序仅执行了以下无害操作:\n");
    printf("  1. ptrace PTRACE_ATTACH - 附加到进程\n");
    printf("  2. 读取寄存器 - 获取进程上下文\n");
    printf("  3. 尝试读取内存 - 不修改任何数据\n");
    printf("\n[INFO] 安全监控工具应该能够检测到这个 ptrace 附加行为\n");
    printf("[INFO] 现在从目标进程分离...\n");
    
    printf("[STEP 5] 从目标进程分离 (ptrace PTRACE_DETACH)...\n");
    if (ptrace(PTRACE_DETACH, target_pid, NULL, NULL) == -1) {
        perror("ptrace DETACH 失败");
        return 1;
    }
    printf("[SUCCESS] 已成功从目标进程分离\n");
    printf("[INFO] 目标进程应该已恢复正常运行\n");
    
    printf("\n[完成] 无害注入模拟程序执行完毕\n");
    printf("[提示] 请检查监控工具的输出，确认是否检测到此次注入行为\n");
    
    return 0;
}
