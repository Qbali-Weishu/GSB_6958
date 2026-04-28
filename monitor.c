#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <time.h>
#include <sys/wait.h>
#include <ctype.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/audit.h>

#define MAX_PATH 4096
#define MAX_LINE 8192
#define MAX_WHITELIST 1024
#define MAX_PROCS 65536

typedef struct {
    char name[MAX_PATH];
    char cmdline[MAX_PATH];
} WhitelistEntry;

typedef struct {
    char exe_path[MAX_PATH];
    pid_t pid;
    time_t start_time;
} ProcessInfo;

typedef enum {
    MONITOR_PROC,
    MONITOR_AUDIT
} MonitorMode;

WhitelistEntry whitelist[MAX_WHITELIST];
int whitelist_count = 0;
ProcessInfo proc_table[MAX_PROCS];
FILE *log_file = NULL;
char alert_script[MAX_PATH] = "";
MonitorMode monitor_mode = MONITOR_PROC;
int running = 1;

const char *INJECT_TYPE_MEM_WRITE = "跨进程内存写入";
const char *INJECT_TYPE_REMOTE_THREAD = "远程线程创建";
const char *INJECT_TYPE_LD_PRELOAD = "LD_PRELOAD注入";

void log_message(const char *level, const char *msg) {
    time_t now;
    time(&now);
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    
    fprintf(stdout, "[%s] [%s] %s\n", time_buf, level, msg);
    if (log_file) {
        fprintf(log_file, "[%s] [%s] %s\n", time_buf, level, msg);
        fflush(log_file);
    }
}

void trigger_alert(const char *inject_type, const char *source_proc, pid_t source_pid, 
                    const char *target_proc, pid_t target_pid) {
    char alert_msg[MAX_LINE];
    snprintf(alert_msg, sizeof(alert_msg), 
             "检测到可疑注入操作! 类型: %s, 源进程: %s(PID:%d) -> 目标进程: %s(PID:%d)",
             inject_type, source_proc, source_pid, target_proc, target_pid);
    
    log_message("ALERT", alert_msg);
    
    if (strlen(alert_script) > 0) {
        char cmd[MAX_LINE * 2];
        snprintf(cmd, sizeof(cmd), 
                 "%s \"%s\" \"%s\" \"%d\" \"%s\" \"%d\"",
                 alert_script, inject_type, source_proc, source_pid, target_proc, target_pid);
        
        log_message("INFO", "执行告警脚本...");
        int ret = system(cmd);
        if (ret == -1) {
            log_message("ERROR", "执行告警脚本失败");
        }
    }
}

int is_whitelisted(const char *proc_name) {
    for (int i = 0; i < whitelist_count; i++) {
        if (strstr(proc_name, whitelist[i].name) != NULL) {
            return 1;
        }
    }
    return 0;
}

int load_whitelist(const char *filepath) {
    FILE *f = fopen(filepath, "r");
    if (!f) {
        log_message("WARN", "无法打开白名单文件，将无白名单运行");
        return 0;
    }
    
    char line[MAX_LINE];
    whitelist_count = 0;
    
    while (fgets(line, sizeof(line), f) && whitelist_count < MAX_WHITELIST) {
        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0 || line[0] == '#') continue;
        
        char *trimmed = line;
        while (isspace((unsigned char)*trimmed)) trimmed++;
        char *end = trimmed + strlen(trimmed) - 1;
        while (end > trimmed && isspace((unsigned char)*end)) *end-- = 0;
        
        if (strlen(trimmed) > 0) {
            strncpy(whitelist[whitelist_count].name, trimmed, MAX_PATH - 1);
            whitelist_count++;
            log_message("INFO", "已加载白名单项");
        }
    }
    fclose(f);
    log_message("INFO", "白名单加载完成");
    return 1;
}

int get_process_name(pid_t pid, char *name_buf, size_t buf_size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    
    if (fgets(name_buf, buf_size, f) == NULL) {
        fclose(f);
        return -1;
    }
    name_buf[strcspn(name_buf, "\r\n")] = 0;
    fclose(f);
    return 0;
}

int get_process_cmdline(pid_t pid, char *buf, size_t buf_size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    
    size_t read_len = fread(buf, 1, buf_size - 1, f);
    fclose(f);
    
    if (read_len <= 0) return -1;
    
    for (size_t i = 0; i < read_len - 1; i++) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    buf[read_len] = '\0';
    return 0;
}

int check_ld_preload_env(pid_t pid) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    
    char buf[MAX_LINE];
    size_t pos = 0;
    int c;
    
    while ((c = fgetc(f)) != EOF && pos < sizeof(buf) - 1) {
        if (c == '\0') {
            buf[pos] = '\0';
            if (strncmp(buf, "LD_PRELOAD=", 11) == 0) {
                fclose(f);
                return 1;
            }
            pos = 0;
        } else {
            buf[pos++] = c;
        }
    }
    
    fclose(f);
    return 0;
}

void scan_process_maps_for_writable(pid_t pid) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return;
    
    char line[MAX_LINE];
    char source_proc[MAX_PATH] = "unknown";
    get_process_name(pid, source_proc, sizeof(source_proc));
    
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, " rwxp ") != NULL || strstr(line, " rwx ") != NULL) {
            if (!is_whitelisted(source_proc)) {
                char target_proc[MAX_PATH] = "self";
                trigger_alert("可疑内存权限", source_proc, pid, target_proc, pid);
            }
        }
    }
    fclose(f);
}

void build_process_table() {
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) return;
    
    memset(proc_table, 0, sizeof(proc_table));
    
    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        if (!isdigit((unsigned char)entry->d_name[0])) continue;
        
        pid_t pid = atoi(entry->d_name);
        if (pid <= 0 || pid >= MAX_PROCS) continue;
        
        char exe_path[MAX_PATH];
        char link_path[MAX_PATH];
        snprintf(link_path, sizeof(link_path), "/proc/%d/exe", pid);
        
        ssize_t len = readlink(link_path, exe_path, sizeof(exe_path) - 1);
        if (len > 0) {
            exe_path[len] = '\0';
            strncpy(proc_table[pid].exe_path, exe_path, MAX_PATH - 1);
            proc_table[pid].pid = pid;
            proc_table[pid].start_time = time(NULL);
        }
    }
    closedir(proc_dir);
}

void monitor_procfs_loop() {
    log_message("INFO", "启动 proc 文件系统监控模式");
    
    build_process_table();
    
    while (running) {
        DIR *proc_dir = opendir("/proc");
        if (!proc_dir) {
            log_message("ERROR", "无法打开 /proc 目录");
            sleep(1);
            continue;
        }
        
        struct dirent *entry;
        while ((entry = readdir(proc_dir)) != NULL && running) {
            if (!isdigit((unsigned char)entry->d_name[0])) continue;
            
            pid_t pid = atoi(entry->d_name);
            if (pid <= 0 || pid >= MAX_PROCS) continue;
            
            char proc_name[MAX_PATH] = "unknown";
            get_process_name(pid, proc_name, sizeof(proc_name));
            
            if (check_ld_preload_env(pid)) {
                if (!is_whitelisted(proc_name)) {
                    char parent_name[MAX_PATH] = "unknown";
                    trigger_alert(INJECT_TYPE_LD_PRELOAD, "环境变量注入", 0, proc_name, pid);
                }
            }
            
            char status_path[MAX_PATH];
            snprintf(status_path, sizeof(status_path), "/proc/%d/status", pid);
            FILE *status_f = fopen(status_path, "r");
            if (status_f) {
                char line[MAX_LINE];
                while (fgets(line, sizeof(line), status_f)) {
                    if (strncmp(line, "TracerPid:", 10) == 0) {
                        pid_t tracer_pid = atoi(line + 10);
                        if (tracer_pid > 0 && tracer_pid != pid) {
                            char tracer_name[MAX_PATH] = "unknown";
                            get_process_name(tracer_pid, tracer_name, sizeof(tracer_name));
                            
                            if (!is_whitelisted(tracer_name) && !is_whitelisted(proc_name)) {
                                if (strcmp(tracer_name, "gdb") != 0 && 
                                    strcmp(tracer_name, "strace") != 0 &&
                                    strcmp(tracer_name, "ltrace") != 0) {
                                    trigger_alert(INJECT_TYPE_MEM_WRITE, tracer_name, tracer_pid, proc_name, pid);
                                }
                            }
                        }
                        break;
                    }
                }
                fclose(status_f);
            }
            
            char task_path[MAX_PATH];
            snprintf(task_path, sizeof(task_path), "/proc/%d/task", pid);
            DIR *task_dir = opendir(task_path);
            if (task_dir) {
                int thread_count = 0;
                struct dirent *task_entry;
                while ((task_entry = readdir(task_dir)) != NULL) {
                    if (isdigit((unsigned char)task_entry->d_name[0])) {
                        thread_count++;
                    }
                }
                closedir(task_dir);
            }
        }
        
        closedir(proc_dir);
        
        int new_procs = 0;
        DIR *proc_dir2 = opendir("/proc");
        if (proc_dir2) {
            while ((entry = readdir(proc_dir2)) != NULL && running) {
                if (!isdigit((unsigned char)entry->d_name[0])) continue;
                pid_t pid = atoi(entry->d_name);
                if (pid > 0 && pid < MAX_PROCS && strlen(proc_table[pid].exe_path) == 0) {
                    char exe_path[MAX_PATH];
                    char link_path[MAX_PATH];
                    snprintf(link_path, sizeof(link_path), "/proc/%d/exe", pid);
                    ssize_t len = readlink(link_path, exe_path, sizeof(exe_path) - 1);
                    if (len > 0) {
                        exe_path[len] = '\0';
                        strncpy(proc_table[pid].exe_path, exe_path, MAX_PATH - 1);
                        proc_table[pid].pid = pid;
                        proc_table[pid].start_time = time(NULL);
                        new_procs++;
                    }
                }
            }
            closedir(proc_dir2);
        }
        
        for (int i = 1; i < MAX_PROCS; i++) {
            if (strlen(proc_table[i].exe_path) > 0) {
                char check_path[MAX_PATH];
                snprintf(check_path, sizeof(check_path), "/proc/%d", i);
                if (access(check_path, F_OK) != 0) {
                    memset(&proc_table[i], 0, sizeof(ProcessInfo));
                }
            }
        }
        
        usleep(100000);
    }
}

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        log_message("INFO", "收到终止信号，正在关闭监控...");
        running = 0;
    }
}

void print_usage(const char *prog_name) {
    printf("用法: %s [选项]\n", prog_name);
    printf("安全监控工具 - 监控进程注入行为\n\n");
    printf("选项:\n");
    printf("  -m, --mode <模式>     监控模式: proc (proc文件系统) 或 audit (审计,需root)\n");
    printf("  -w, --whitelist <文件> 白名单文件路径\n");
    printf("  -a, --alert <脚本>     告警触发时执行的脚本\n");
    printf("  -l, --log <文件>       日志输出文件\n");
    printf("  -h, --help             显示帮助信息\n\n");
    printf("示例:\n");
    printf("  %s -m proc -w whitelist.txt -a alert.sh -l monitor.log\n", prog_name);
}

int main(int argc, char *argv[]) {
    char whitelist_file[MAX_PATH] = "";
    char log_file_path[MAX_PATH] = "";
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mode") == 0) {
            if (i + 1 < argc) {
                i++;
                if (strcmp(argv[i], "proc") == 0) {
                    monitor_mode = MONITOR_PROC;
                } else if (strcmp(argv[i], "audit") == 0) {
                    monitor_mode = MONITOR_AUDIT;
                    log_message("WARN", "audit模式需要内核审计支持，默认使用proc模式");
                    monitor_mode = MONITOR_PROC;
                } else {
                    fprintf(stderr, "未知监控模式: %s\n", argv[i]);
                    print_usage(argv[0]);
                    return 1;
                }
            }
        } else if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--whitelist") == 0) {
            if (i + 1 < argc) {
                i++;
                strncpy(whitelist_file, argv[i], MAX_PATH - 1);
            }
        } else if (strcmp(argv[i], "-a") == 0 || strcmp(argv[i], "--alert") == 0) {
            if (i + 1 < argc) {
                i++;
                strncpy(alert_script, argv[i], MAX_PATH - 1);
            }
        } else if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--log") == 0) {
            if (i + 1 < argc) {
                i++;
                strncpy(log_file_path, argv[i], MAX_PATH - 1);
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "未知选项: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    if (strlen(log_file_path) > 0) {
        log_file = fopen(log_file_path, "a");
        if (!log_file) {
            perror("无法打开日志文件");
        }
    }
    
    log_message("INFO", "安全监控工具启动");
    log_message("INFO", "监控模式: proc文件系统");
    
    if (strlen(whitelist_file) > 0) {
        load_whitelist(whitelist_file);
    }
    
    if (strlen(alert_script) > 0) {
        char msg[MAX_LINE];
        snprintf(msg, sizeof(msg), "告警脚本: %s", alert_script);
        log_message("INFO", msg);
    }
    
    if (getuid() != 0) {
        log_message("WARN", "建议以root权限运行以获得完整的监控能力");
    }
    
    monitor_procfs_loop();
    
    log_message("INFO", "监控工具已停止");
    if (log_file) fclose(log_file);
    
    return 0;
}
