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
#include <limits.h>
#include <libgen.h>

#define MAX_PATH 4096
#define MAX_LINE 8192
#define MAX_WHITELIST 4096
#define MAX_PROCS 65536
#define MAX_THREADS 1024
#define SCAN_INTERVAL_US 500000

const char *INJECT_TYPE_PTRACE_ATTACH = "Ptrace附加";
const char *INJECT_TYPE_MEM_WRITE = "跨进程内存写入";
const char *INJECT_TYPE_REMOTE_THREAD = "远程线程创建";
const char *INJECT_TYPE_LD_PRELOAD = "动态库预加载注入";
const char *INJECT_TYPE_SUSPICIOUS_MEM = "可疑内存权限";

typedef enum {
    WHITELIST_NAME,
    WHITELIST_PATH,
    WHITELIST_PREFIX
} WhitelistType;

typedef struct {
    char pattern[MAX_PATH];
    WhitelistType type;
} WhitelistEntry;

typedef struct {
    pid_t tids[MAX_THREADS];
    int count;
} ThreadList;

typedef struct {
    char comm[MAX_PATH];
    char exe_path[MAX_PATH];
    pid_t tracer_pid;
    ThreadList threads;
    int maps_rwx_count;
    time_t last_scan;
    int is_valid;
    int has_ld_preload_env;
} ProcessState;

WhitelistEntry whitelist[MAX_WHITELIST];
int whitelist_count = 0;
ProcessState proc_table[MAX_PROCS];
FILE *log_file = NULL;
char alert_script[MAX_PATH] = "";
pid_t self_pid;
int running = 1;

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
                    const char *target_proc, pid_t target_pid, const char *details) {
    char alert_msg[MAX_LINE * 2];
    if (details && strlen(details) > 0) {
        snprintf(alert_msg, sizeof(alert_msg), 
                 "检测到可疑注入操作! 类型: %s, 源进程: %s(PID:%d) -> 目标进程: %s(PID:%d), 详情: %s",
                 inject_type, source_proc, source_pid, target_proc, target_pid, details);
    } else {
        snprintf(alert_msg, sizeof(alert_msg), 
                 "检测到可疑注入操作! 类型: %s, 源进程: %s(PID:%d) -> 目标进程: %s(PID:%d)",
                 inject_type, source_proc, source_pid, target_proc, target_pid);
    }
    
    log_message("ALERT", alert_msg);
    
    if (strlen(alert_script) > 0) {
        char cmd[MAX_LINE * 3];
        snprintf(cmd, sizeof(cmd), 
                 "%s \"%s\" \"%s\" \"%d\" \"%s\" \"%d\" \"%s\"",
                 alert_script, inject_type, source_proc, source_pid, target_proc, target_pid, 
                 details ? details : "");
        
        log_message("INFO", "执行告警脚本...");
        int ret = system(cmd);
        if (ret == -1) {
            log_message("ERROR", "执行告警脚本失败");
        }
    }
}

int read_process_comm(pid_t pid, char *buf, size_t buf_size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    
    if (fgets(buf, buf_size, f) == NULL) {
        fclose(f);
        return -1;
    }
    buf[strcspn(buf, "\r\n")] = 0;
    fclose(f);
    return 0;
}

int read_process_exe(pid_t pid, char *buf, size_t buf_size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    
    ssize_t len = readlink(path, buf, buf_size - 1);
    if (len <= 0) return -1;
    
    buf[len] = '\0';
    return 0;
}

pid_t read_tracer_pid(pid_t pid) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    
    char line[MAX_LINE];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            pid_t tracer = atoi(line + 10);
            fclose(f);
            return tracer;
        }
    }
    fclose(f);
    return 0;
}

int get_thread_list(pid_t pid, ThreadList *threads) {
    char task_path[MAX_PATH];
    snprintf(task_path, sizeof(task_path), "/proc/%d/task", pid);
    
    DIR *dir = opendir(task_path);
    if (!dir) return -1;
    
    threads->count = 0;
    struct dirent *entry;
    
    while ((entry = readdir(dir)) != NULL && threads->count < MAX_THREADS) {
        if (!isdigit((unsigned char)entry->d_name[0])) continue;
        threads->tids[threads->count++] = atoi(entry->d_name);
    }
    
    closedir(dir);
    return 0;
}

int check_ld_preload_environ(pid_t pid) {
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

int count_rwx_segments(pid_t pid) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    
    int count = 0;
    char line[MAX_LINE];
    
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, " rwx ") != NULL || strstr(line, " rwxp ") != NULL) {
            if (strstr(line, "[vdso]") == NULL && 
                strstr(line, "[vvar]") == NULL &&
                strstr(line, "[stack]") == NULL) {
                count++;
            }
        }
    }
    fclose(f);
    return count;
}

int check_suspicious_libraries(pid_t pid, char *suspicious_lib, size_t lib_buf_size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    
    char line[MAX_LINE];
    int has_suspicious = 0;
    
    const char *standard_paths[] = {
        "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/",
        "/usr/local/lib/", "/usr/local/lib64/",
        NULL
    };
    
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, ".so") == NULL && strstr(line, ".dll") == NULL) continue;
        
        char *path_start = strchr(line, '/');
        if (!path_start) continue;
        
        path_start[strcspn(path_start, "\r\n")] = 0;
        
        int is_standard = 0;
        for (int i = 0; standard_paths[i] != NULL; i++) {
            if (strncmp(path_start, standard_paths[i], strlen(standard_paths[i])) == 0) {
                is_standard = 1;
                break;
            }
        }
        
        if (!is_standard) {
            char *lib_name = basename(path_start);
            if (lib_name && strstr(lib_name, ".so") != NULL) {
                if (strncmp(lib_name, "lib", 3) != 0 || 
                    strstr(lib_name, "inject") != NULL ||
                    strstr(lib_name, "malicious") != NULL ||
                    strstr(lib_name, "backdoor") != NULL ||
                    strstr(lib_name, "rootkit") != NULL) {
                    if (suspicious_lib && lib_buf_size > 0) {
                        strncpy(suspicious_lib, path_start, lib_buf_size - 1);
                        suspicious_lib[lib_buf_size - 1] = '\0';
                    }
                    has_suspicious = 1;
                }
            }
        }
    }
    
    fclose(f);
    return has_suspicious;
}

int parse_whitelist_entry(const char *line, WhitelistEntry *entry) {
    char trimmed[MAX_PATH];
    strncpy(trimmed, line, MAX_PATH - 1);
    trimmed[MAX_PATH - 1] = '\0';
    
    char *start = trimmed;
    while (isspace((unsigned char)*start)) start++;
    if (*start == '\0' || *start == '#') return -1;
    
    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) *end-- = '\0';
    
    if (strlen(start) == 0) return -1;
    
    if (strchr(start, '/') != NULL) {
        if (start[strlen(start) - 1] == '/') {
            entry->type = WHITELIST_PREFIX;
            start[strlen(start) - 1] = '\0';
        } else {
            entry->type = WHITELIST_PATH;
        }
    } else {
        entry->type = WHITELIST_NAME;
    }
    
    strncpy(entry->pattern, start, MAX_PATH - 1);
    entry->pattern[MAX_PATH - 1] = '\0';
    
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
        if (parse_whitelist_entry(line, &whitelist[whitelist_count]) == 0) {
            whitelist_count++;
        }
    }
    fclose(f);
    
    char msg[MAX_LINE];
    snprintf(msg, sizeof(msg), "白名单加载完成，共 %d 条规则", whitelist_count);
    log_message("INFO", msg);
    return 1;
}

int is_whitelisted(pid_t pid, const char *comm, const char *exe_path) {
    for (int i = 0; i < whitelist_count; i++) {
        WhitelistEntry *e = &whitelist[i];
        
        switch (e->type) {
            case WHITELIST_NAME:
                if (comm && strcmp(comm, e->pattern) == 0) {
                    return 1;
                }
                break;
                
            case WHITELIST_PATH:
                if (exe_path && strcmp(exe_path, e->pattern) == 0) {
                    return 1;
                }
                break;
                
            case WHITELIST_PREFIX:
                if (exe_path && strncmp(exe_path, e->pattern, strlen(e->pattern)) == 0) {
                    return 1;
                }
                break;
        }
    }
    return 0;
}

int is_whitelisted_pid(pid_t pid) {
    if (pid <= 0 || pid >= MAX_PROCS) return 0;
    if (!proc_table[pid].is_valid) return 0;
    
    return is_whitelisted(pid, proc_table[pid].comm, proc_table[pid].exe_path);
}

const char* get_process_name_safe(pid_t pid) {
    if (pid <= 0 || pid >= MAX_PROCS) return "unknown";
    if (proc_table[pid].is_valid && strlen(proc_table[pid].comm) > 0) {
        return proc_table[pid].comm;
    }
    return "unknown";
}

void init_process_table() {
    memset(proc_table, 0, sizeof(proc_table));
    self_pid = getpid();
}

int scan_process(pid_t pid, ProcessState *state) {
    if (pid == self_pid) return -1;
    
    memset(state, 0, sizeof(ProcessState));
    state->is_valid = 0;
    
    char check_path[MAX_PATH];
    snprintf(check_path, sizeof(check_path), "/proc/%d", pid);
    if (access(check_path, F_OK) != 0) return -1;
    
    if (read_process_comm(pid, state->comm, sizeof(state->comm)) != 0) {
        return -1;
    }
    
    read_process_exe(pid, state->exe_path, sizeof(state->exe_path));
    state->tracer_pid = read_tracer_pid(pid);
    get_thread_list(pid, &state->threads);
    state->maps_rwx_count = count_rwx_segments(pid);
    state->has_ld_preload_env = check_ld_preload_environ(pid);
    state->last_scan = time(NULL);
    state->is_valid = 1;
    
    return 0;
}

void detect_thread_injection(pid_t pid, ProcessState *old_state, ProcessState *new_state) {
    if (!old_state->is_valid) return;
    
    for (int i = 0; i < new_state->threads.count; i++) {
        pid_t new_tid = new_state->threads.tids[i];
        int found = 0;
        
        for (int j = 0; j < old_state->threads.count; j++) {
            if (old_state->threads.tids[j] == new_tid) {
                found = 1;
                break;
            }
        }
        
        if (!found) {
            if (new_tid != pid) {
                char details[MAX_LINE];
                snprintf(details, sizeof(details), "新线程 TID: %d", new_tid);
                
                if (!is_whitelisted_pid(pid)) {
                    trigger_alert(INJECT_TYPE_REMOTE_THREAD, 
                                  "进程内创建", 0,
                                  new_state->comm, pid,
                                  details);
                }
            }
        }
    }
}

void detect_ptrace_activity(pid_t pid, ProcessState *old_state, ProcessState *new_state) {
    if (new_state->tracer_pid > 0 && new_state->tracer_pid != pid) {
        int was_traced = (old_state->is_valid && old_state->tracer_pid > 0);
        
        if (!was_traced) {
            const char *tracer_name = get_process_name_safe(new_state->tracer_pid);
            
            int is_known_debugger = 0;
            if (strcmp(tracer_name, "gdb") == 0 ||
                strcmp(tracer_name, "gdbserver") == 0 ||
                strcmp(tracer_name, "lldb") == 0 ||
                strcmp(tracer_name, "strace") == 0 ||
                strcmp(tracer_name, "ltrace") == 0 ||
                strcmp(tracer_name, "valgrind") == 0) {
                is_known_debugger = 1;
            }
            
            if (is_whitelisted_pid(new_state->tracer_pid) || is_whitelisted_pid(pid)) {
                char msg[MAX_LINE];
                snprintf(msg, sizeof(msg), "白名单进程: %s(PID:%d) 正在追踪 %s(PID:%d)",
                         tracer_name, new_state->tracer_pid, new_state->comm, pid);
                log_message("INFO", msg);
            } else if (is_known_debugger) {
                char msg[MAX_LINE];
                snprintf(msg, sizeof(msg), "调试工具: %s(PID:%d) 正在追踪 %s(PID:%d)",
                         tracer_name, new_state->tracer_pid, new_state->comm, pid);
                log_message("INFO", msg);
            } else {
                char details[MAX_LINE];
                snprintf(details, sizeof(details), "TracerPID: %d, TracerName: %s",
                         new_state->tracer_pid, tracer_name);
                
                trigger_alert(INJECT_TYPE_PTRACE_ATTACH,
                              tracer_name, new_state->tracer_pid,
                              new_state->comm, pid,
                              details);
            }
        }
    }
}

void detect_ld_preload_injection(pid_t pid, ProcessState *state) {
    if (!state->is_valid) return;
    
    char suspicious_lib[MAX_PATH] = "";
    int has_suspicious = check_suspicious_libraries(pid, suspicious_lib, sizeof(suspicious_lib));
    
    if (state->has_ld_preload_env || has_suspicious) {
        if (!is_whitelisted_pid(pid)) {
            char details[MAX_LINE];
            if (state->has_ld_preload_env && has_suspicious) {
                snprintf(details, sizeof(details), "LD_PRELOAD环境变量已设置 + 可疑库: %s", suspicious_lib);
            } else if (state->has_ld_preload_env) {
                snprintf(details, sizeof(details), "LD_PRELOAD环境变量已设置");
            } else {
                snprintf(details, sizeof(details), "可疑库已加载: %s", suspicious_lib);
            }
            
            trigger_alert(INJECT_TYPE_LD_PRELOAD,
                          "外部注入", 0,
                          state->comm, pid,
                          details);
        }
    }
}

void detect_suspicious_memory(pid_t pid, ProcessState *old_state, ProcessState *new_state) {
    if (!new_state->is_valid) return;
    if (is_whitelisted_pid(pid)) return;
    
    if (new_state->maps_rwx_count > 0) {
        int had_rwx = (old_state->is_valid && old_state->maps_rwx_count > 0);
        
        if (!had_rwx) {
            int is_likely_jit = 0;
            const char *comm = new_state->comm;
            
            if (strstr(comm, "java") != NULL ||
                strstr(comm, "node") != NULL ||
                strstr(comm, "python") != NULL ||
                strstr(comm, "lua") != NULL ||
                strstr(comm, "v8") != NULL ||
                strstr(comm, "firefox") != NULL ||
                strstr(comm, "chrome") != NULL ||
                strstr(comm, "chromium") != NULL ||
                strstr(comm, "dotnet") != NULL ||
                strstr(comm, "mono") != NULL) {
                is_likely_jit = 1;
            }
            
            if (!is_likely_jit) {
                char details[MAX_LINE];
                snprintf(details, sizeof(details), "发现 %d 个 RWX 内存段", new_state->maps_rwx_count);
                
                trigger_alert(INJECT_TYPE_SUSPICIOUS_MEM,
                              "自身", pid,
                              new_state->comm, pid,
                              details);
            }
        }
    }
}

void monitor_loop() {
    log_message("INFO", "启动监控循环，扫描间隔: 500ms");
    
    DIR *proc_dir;
    struct dirent *entry;
    
    while (running) {
        proc_dir = opendir("/proc");
        if (!proc_dir) {
            log_message("ERROR", "无法打开 /proc 目录");
            usleep(SCAN_INTERVAL_US);
            continue;
        }
        
        while ((entry = readdir(proc_dir)) != NULL && running) {
            if (!isdigit((unsigned char)entry->d_name[0])) continue;
            
            pid_t pid = atoi(entry->d_name);
            if (pid <= 0 || pid >= MAX_PROCS || pid == self_pid) continue;
            
            ProcessState new_state;
            if (scan_process(pid, &new_state) != 0) {
                if (proc_table[pid].is_valid) {
                    memset(&proc_table[pid], 0, sizeof(ProcessState));
                }
                continue;
            }
            
            ProcessState *old_state = &proc_table[pid];
            
            if (old_state->is_valid) {
                detect_ptrace_activity(pid, old_state, &new_state);
                detect_thread_injection(pid, old_state, &new_state);
                detect_suspicious_memory(pid, old_state, &new_state);
            } else {
                detect_ld_preload_injection(pid, &new_state);
            }
            
            memcpy(old_state, &new_state, sizeof(ProcessState));
        }
        
        closedir(proc_dir);
        usleep(SCAN_INTERVAL_US);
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
    printf("  -w, --whitelist <文件> 白名单文件路径\n");
    printf("  -a, --alert <脚本>     告警触发时执行的脚本\n");
    printf("  -l, --log <文件>       日志输出文件\n");
    printf("  -h, --help             显示帮助信息\n\n");
    printf("白名单规则格式:\n");
    printf("  进程名:        gdb          精确匹配进程名\n");
    printf("  完整路径:      /usr/bin/gdb 精确匹配可执行文件路径\n");
    printf("  路径前缀:      /opt/myapp/  匹配路径下的所有程序\n\n");
    printf("检测能力:\n");
    printf("  1. Ptrace附加检测         - 检测进程被调试/追踪\n");
    printf("  2. 远程线程创建检测       - 检测可疑的新线程\n");
    printf("  3. LD_PRELOAD注入检测     - 检测可疑动态库加载\n");
    printf("  4. 可疑内存权限检测       - 检测RWX内存段(JIT排除)\n\n");
    printf("示例:\n");
    printf("  %s -w whitelist.txt -a alert.sh -l monitor.log\n", prog_name);
}

int main(int argc, char *argv[]) {
    char whitelist_file[MAX_PATH] = "";
    char log_file_path[MAX_PATH] = "";
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--whitelist") == 0) {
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
        } else if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mode") == 0) {
            if (i + 1 < argc) {
                i++;
                if (strcmp(argv[i], "proc") != 0) {
                    log_message("WARN", "已移除audit模式，仅支持proc文件系统监控");
                }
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
    log_message("INFO", "监控模式: proc文件系统 (已移除未实现的audit模式)");
    
    init_process_table();
    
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
    
    monitor_loop();
    
    log_message("INFO", "监控工具已停止");
    if (log_file) fclose(log_file);
    
    return 0;
}
