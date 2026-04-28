#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <errno.h>

volatile sig_atomic_t running = 1;
volatile sig_atomic_t create_thread_flag = 0;
pthread_mutex_t print_mutex = PTHREAD_MUTEX_INITIALIZER;

pid_t gettid(void) {
    return syscall(SYS_gettid);
}

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        printf("\n[INFO] 收到终止信号，正在退出...\n");
        running = 0;
    } else if (sig == SIGUSR1) {
        printf("\n[INFO] 收到 SIGUSR1，将创建新线程进行测试\n");
        create_thread_flag = 1;
    }
}

void* test_thread_func(void *arg) {
    int thread_id = *(int*)arg;
    free(arg);
    
    pthread_mutex_lock(&print_mutex);
    printf("[THREAD] 新线程已启动，TID: %d (主线程 PID: %d)\n", gettid(), getpid());
    printf("[THREAD] 这是一个测试线程，用于验证远程线程创建检测功能\n");
    printf("[THREAD] 线程将运行 3 秒后自动退出\n");
    pthread_mutex_unlock(&print_mutex);
    
    for (int i = 0; i < 30 && running; i++) {
        usleep(100000);
    }
    
    pthread_mutex_lock(&print_mutex);
    printf("[THREAD] 线程 TID %d 正在退出\n", gettid());
    pthread_mutex_unlock(&print_mutex);
    
    return NULL;
}

void create_test_thread() {
    pthread_t thread;
    int *thread_id = malloc(sizeof(int));
    if (!thread_id) return;
    
    *thread_id = 0;
    
    pthread_mutex_lock(&print_mutex);
    printf("[MAIN] 正在创建测试线程...\n");
    pthread_mutex_unlock(&print_mutex);
    
    int ret = pthread_create(&thread, NULL, test_thread_func, thread_id);
    if (ret != 0) {
        pthread_mutex_lock(&print_mutex);
        printf("[ERROR] pthread_create 失败: %s\n", strerror(ret));
        pthread_mutex_unlock(&print_mutex);
        free(thread_id);
        return;
    }
    
    pthread_mutex_lock(&print_mutex);
    printf("[MAIN] 线程已创建 (pthread_t: %p)\n", (void*)thread);
    printf("[MAIN] 监控工具应该检测到新线程创建\n");
    pthread_mutex_unlock(&print_mutex);
    
    pthread_detach(thread);
}

void print_usage(const char *prog_name) {
    printf("用法: %s [选项]\n", prog_name);
    printf("目标测试进程 - 用于注入测试\n\n");
    printf("选项:\n");
    printf("  -d, --daemon         以守护进程模式运行\n");
    printf("  -t, --thread         启动时创建测试线程\n");
    printf("  -T, --thread-delay N  N 秒后创建测试线程\n");
    printf("  -h, --help           显示帮助信息\n\n");
    printf("交互命令 (运行时):\n");
    printf("  发送 SIGUSR1 信号可触发创建新线程:\n");
    printf("    kill -SIGUSR1 <PID>\n\n");
    printf("测试说明:\n");
    printf("  - 正常运行时，主线程循环等待\n");
    printf("  - 创建新线程可测试监控工具的线程检测能力\n");
    printf("  - 此程序本身是无害的，仅用于测试\n");
}

int main(int argc, char *argv[]) {
    int is_daemon = 0;
    int create_thread_at_start = 0;
    int thread_delay = 0;
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--daemon") == 0) {
            is_daemon = 1;
        } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--thread") == 0) {
            create_thread_at_start = 1;
        } else if (strcmp(argv[i], "-T") == 0 || strcmp(argv[i], "--thread-delay") == 0) {
            if (i + 1 < argc) {
                i++;
                thread_delay = atoi(argv[i]);
                if (thread_delay <= 0) thread_delay = 5;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }
    
    struct sigaction sa;
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    
    printf("========================================\n");
    printf("  目标测试进程 (用于注入测试)\n");
    printf("========================================\n");
    printf("进程 PID: %d\n", getpid());
    printf("进程 TID: %d\n", gettid());
    printf("进程名: target\n");
    printf("\n");
    printf("说明:\n");
    printf("  这是一个用于安全监控工具测试的目标进程。\n");
    printf("  支持创建新线程以测试线程检测功能。\n");
    printf("\n");
    printf("可用测试:\n");
    printf("  1. Ptrace 注入测试: 使用 ./injector 附加到此进程\n");
    printf("  2. 线程创建测试: 发送 SIGUSR1 或使用 -t/-T 选项\n");
    printf("\n");
    printf("按 Ctrl+C 可终止此进程\n");
    printf("发送 SIGUSR1 可创建新测试线程\n");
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
    
    if (create_thread_at_start) {
        printf("[INFO] 启动时创建测试线程...\n");
        create_test_thread();
    }
    
    long counter = 0;
    time_t last_report = time(NULL);
    time_t start_time = time(NULL);
    int thread_created = 0;
    
    while (running) {
        counter++;
        usleep(100000);
        
        if (create_thread_flag) {
            create_thread_flag = 0;
            create_test_thread();
            thread_created = 1;
        }
        
        if (thread_delay > 0 && !thread_created) {
            time_t now = time(NULL);
            if (difftime(now, start_time) >= thread_delay) {
                printf("\n[INFO] 延迟 %d 秒后创建测试线程...\n", thread_delay);
                create_test_thread();
                thread_created = 1;
            }
        }
        
        time_t now = time(NULL);
        if (!is_daemon && difftime(now, last_report) >= 5.0) {
            printf("[运行中] 已运行 %ld 次循环 (PID: %d, TID: %d)\n", 
                   counter, getpid(), gettid());
            last_report = now;
        }
    }
    
    printf("[退出] 目标进程已终止，总共运行 %ld 次循环\n", counter);
    return 0;
}
