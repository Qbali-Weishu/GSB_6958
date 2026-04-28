#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>

volatile sig_atomic_t running = 1;

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        printf("\n[INFO] 收到终止信号，正在退出...\n");
        running = 0;
    }
}

int main(int argc, char *argv[]) {
    int is_daemon = 0;
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--daemon") == 0) {
            is_daemon = 1;
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("========================================\n");
    printf("  目标测试进程 (用于注入测试)\n");
    printf("========================================\n");
    printf("进程PID: %d\n", getpid());
    printf("进程名: target\n");
    printf("\n");
    printf("说明:\n");
    printf("  这是一个用于安全监控工具测试的目标进程。\n");
    printf("  它是一个无害的、仅执行空循环的进程。\n");
    printf("\n");
    printf("用法:\n");
    printf("  1. 记下此进程的 PID: %d\n", getpid());
    printf("  2. 在另一个终端运行监控工具\n");
    printf("  3. 运行注入程序: ./injector %d\n", getpid());
    printf("  4. 观察监控工具是否检测到注入行为\n");
    printf("\n");
    printf("按 Ctrl+C 或发送 SIGTERM 信号可终止此进程\n");
    printf("----------------------------------------\n\n");
    
    if (is_daemon) {
        printf("[INFO] 以守护进程模式运行...\n");
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork 失败");
            return 1;
        }
        if (pid > 0) {
            printf("[INFO] 子进程 PID: %d\n", pid);
            return 0;
        }
        
        if (setsid() < 0) {
            perror("setsid 失败");
            return 1;
        }
        
        signal(SIGHUP, SIG_IGN);
        
        pid = fork();
        if (pid < 0) {
            perror("fork 失败");
            return 1;
        }
        if (pid > 0) {
            return 0;
        }
        
        chdir("/");
        umask(0);
        
        freopen("/dev/null", "r", stdin);
        freopen("/dev/null", "w", stdout);
        freopen("/dev/null", "w", stderr);
    }
    
    long counter = 0;
    time_t last_report = time(NULL);
    
    while (running) {
        counter++;
        usleep(100000);
        
        time_t now = time(NULL);
        if (!is_daemon && difftime(now, last_report) >= 5.0) {
            printf("[运行中] 已运行 %ld 次循环 (PID: %d)\n", counter, getpid());
            last_report = now;
        }
    }
    
    printf("[退出] 目标进程已终止，总共运行 %ld 次循环\n", counter);
    return 0;
}
