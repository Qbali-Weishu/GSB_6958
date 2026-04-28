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
#include <limits.h>
#include <libgen.h>
#include <fcntl.h>

#define MAX_PATH 4096
#define MAX_LINE 8192
#define MAX_WHITELIST 4096
#define MAX_PROCS 65536
#define MAX_THREADS 1024
#define MAX_LIBS 512
#define SCAN_INTERVAL_US 500000

const char *INJECT_TYPE_PTRACE_ATTACH = "Ptrace附加";
const char *INJECT_TYPE_PTRACE_WRITE = "Ptrace内存写入";
const char *INJECT_TYPE_REMOTE_THREAD = "远程线程创建";
const char *INJECT_TYPE_LD_PRELOAD = "动态库预加载注入";
const char *INJECT_TYPE_SUSPICIOUS_LIB = "可疑动态库加载";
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
    char lib_path[MAX_PATH];
    unsigned long start_addr;
    unsigned long end_addr;
} LibEntry;

typedef struct {
    LibEntry libs[MAX_LIBS];
    int count;
} LibList;

typedef struct {
    char comm[MAX_PATH];
    char exe_path[MAX_PATH];
    pid_t tracer_pid;
    ThreadList threads;
    LibList libs;
    int maps_rwx_count;
    time_t last_scan;
    int is_valid;
    int has_ld_preload_env;
    int thread_count_at_start;
} ProcessState;

WhitelistEntry whitelist[MAX_WHITELIST];
int whitelist_count = 0;
ProcessState proc_table[MAX_PROCS];
FILE *log_file = NULL;
char alert_script[MAX_PATH] = "";
pid_t self_pid;
int running = 1;

const char *standard_lib_paths[] = {
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/lib32/",
    "/usr/local/lib/",
    "/usr/local/lib64/",
    "/opt/",
    NULL
};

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

int write_alert_file(const char *inject_type, const char *source_proc, pid_t source_pid,
                     const char *target_proc, pid_t target_pid, const char *details,
                     char *filepath, size_t filepath_size) {
    char template[] = "/tmp/monitor_alert_XXXXXX";
    int fd = mkstemp(template);
    if (fd == -1) {
        perror("mkstemp 失败");
        return -1;
    }
    
    strncpy(filepath, template, filepath_size - 1);
    filepath[filepath_size - 1] = '\0';
    
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(template);
        return -1;
    }
    
    fprintf(f, "ALERT_TYPE=%s\n", inject_type);
    fprintf(f, "SOURCE_PROC=%s\n", source_proc ? source_proc : "");
    fprintf(f, "SOURCE_PID=%d\n", source_pid);
    fprintf(f, "TARGET_PROC=%s\n", target_proc ? target_proc : "");
    fprintf(f, "TARGET_PID=%d\n", target_pid);
    
    if (details && strlen(details) > 0) {
        fprintf(f, "DETAILS=%s\n", details);
    }
    
    time_t now;
    time(&now);
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    fprintf(f, "TIMESTAMP=%s\n", time_buf);
    
    fclose(f);
    return 0;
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
        char alert_file[MAX_PATH];
        if (write_alert_file(inject_type, source_proc, source_pid, 
                             target_proc, target_pid, details,
                             alert_file, sizeof(alert_file)) == 0) {
            char cmd[MAX_LINE * 2];
            snprintf(cmd, sizeof(cmd), "%s %s", alert_script, alert_file);
            
            log_message("INFO", "执行告警脚本...");
            int ret = system(cmd);
            if (ret == -1) {
                log_message("ERROR", "执行告警脚本失败");
            }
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

int is_standard_lib_path(const char *lib_path) {
    if (!lib_path || strlen(lib_path) == 0) return 0;
    
    for (int i = 0; standard_lib_paths[i] != NULL; i++) {
        if (strncmp(lib_path, standard_lib_paths[i], strlen(standard_lib_paths[i])) == 0) {
            return 1;
        }
    }
    return 0;
}

int get_lib_list(pid_t pid, LibList *libs) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    
    libs->count = 0;
    char line[MAX_LINE];
    
    while (fgets(line, sizeof(line), f) && libs->count < MAX_LIBS) {
        if (strstr(line, ".so") == NULL) continue;
        
        char *path_start = strchr(line, '/');
        if (!path_start) continue;
        
        path_start[strcspn(path_start, "\r\n")] = 0;
        
        if (!is_standard_lib_path(path_start)) {
            char *lib_name = basename(path_start);
            if (lib_name && strstr(lib_name, ".so") != NULL) {
                strncpy(libs->libs[libs->count].lib_path, path_start, MAX_PATH - 1);
                libs->libs[libs->count].lib_path[MAX_PATH - 1] = '\0';
                
                sscanf(line, "%lx-%lx", 
                       &libs->libs[libs->count].start_addr,
                       &libs->libs[libs->count].end_addr);
                
                libs->count++;
            }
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
    get_lib_list(pid, &state->libs);
    state->maps_rwx_count = count_rwx_segments(pid);
    state->has_ld_preload_env = check_ld_preload_environ(pid);
    state->last_scan = time(NULL);
    state->is_valid = 1;
    
    return 0;
}

int is_likely_thread_injection(pid_t pid, int new_tid, ProcessState *state) {
    if (is_whitelisted_pid(pid)) return 0;
    
    const char *comm = state->comm;
    
    if (strstr(comm, "java") != NULL ||
        strstr(comm, "node") != NULL ||
        strstr(comm, "python") != NULL ||
        strstr(comm, "chrome") != NULL ||
        strstr(comm, "firefox") != NULL ||
        strstr(comm, "chromium") != NULL) {
        return 0;
    }
    
    if (state->tracer_pid > 0) {
        return 1;
    }
    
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
                snprintf(details, sizeof(details), "新线程 TID: %d, 当前线程数: %d", 
                         new_tid, new_state->threads.count);
                
                if (is_likely_thread_injection(pid, new_tid, new_state)) {
                    if (!is_whitelisted_pid(pid)) {
                        const char *tracer_name = get_process_name_safe(new_state->tracer_pid);
                        char full_details[MAX_LINE * 2];
                        if (new_state->tracer_pid > 0) {
                            snprintf(full_details, sizeof(full_details), 
                                     "%s, 检测到 Ptrace 追踪者: %s(PID:%d)",
                                     details, tracer_name, new_state->tracer_pid);
                        } else {
                            strncpy(full_details, details, sizeof(full_details) - 1);
                        }
                        
                        trigger_alert(INJECT_TYPE_REMOTE_THREAD,
                                      tracer_name, new_state->tracer_pid > 0 ? new_state->tracer_pid : 0,
                                      new_state->comm, pid,
                                      full_details);
                    }
                } else {
                    char msg[MAX_LINE];
                    snprintf(msg, sizeof(msg), 
                             "进程 %s(PID:%d) 创建了新线程 TID:%d (正常行为，未触发告警)",
                             new_state->comm, pid, new_tid);
                    log_message("INFO", msg);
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

void detect_suspicious_libraries(pid_t pid, ProcessState *old_state, ProcessState *new_state) {
    if (!new_state->is_valid) return;
    if (is_whitelisted_pid(pid)) return;
    
    for (int i = 0; i < new_state->libs.count; i++) {
        LibEntry *new_lib = &new_state->libs[i];
        int found = 0;
        
        if (old_state->is_valid) {
            for (int j = 0; j < old_state->libs.count; j++) {
                if (strcmp(new_lib->lib_path, old_state->libs[j].lib_path) == 0) {
                    found = 1;
                    break;
                }
            }
        }
        
        if (!found) {
            char *lib_name = basename(new_lib->lib_path);
            int is_suspicious = 0;
            char reason[MAX_LINE] = "";
            
            if (strncmp(lib_name, "lib", 3) != 0) {
                is_suspicious = 1;
                snprintf(reason, sizeof(reason), "库名不以 'lib' 开头");
            }
            
            if (strstr(lib_name, "inject") != NULL ||
                strstr(lib_name, "malicious") != NULL ||
                strstr(lib_name, "backdoor") != NULL ||
                strstr(lib_name, "rootkit") != NULL) {
                is_suspicious = 1;
                snprintf(reason, sizeof(reason), "库名包含可疑关键词");
            }
            
            if (is_suspicious) {
                char details[MAX_LINE * 2];
                snprintf(details, sizeof(details), 
                         "库路径: %s, 地址: 0x%lx-0x%lx, 原因: %s",
                         new_lib->lib_path, new_lib->start_addr, new_lib->end_addr, reason);
                
                if (new_state->has_ld_preload_env) {
                    strncat(details, ", 检测到 LD_PRELOAD 环境变量", sizeof(details) - 1);
                }
                
                trigger_alert(INJECT_TYPE_SUSPICIOUS_LIB,
                              "外部加载", 0,
                              new_state->comm, pid,
                              details);
            } else {
                char msg[MAX_LINE];
                snprintf(msg, sizeof(msg), 
                         "进程 %s(PID:%d) 加载了非标准路径库: %s (未触发告警)",
                         new_state->comm, pid, new_lib->lib_path);
                log_message("INFO", msg);
            }
        }
    }
    
    if (new_state->has_ld_preload_env && !old_state->is_valid) {
        char details[MAX_LINE];
        snprintf(details, sizeof(details), "检测到 LD_PRELOAD 环境变量已设置");
        log_message("INFO", details);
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
                strstr(comm, "luajit") != NULL ||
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
            } else {
                char msg[MAX_LINE];
                snprintf(msg, sizeof(msg), 
                         "进程 %s(PID:%d) 有 RWX 内存段，疑似 JIT 编译器 (未触发告警)",
                         new_state->comm, pid);
                log_message("INFO", msg);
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
                detect_suspicious_libraries(pid, old_state, &new_state);
                detect_suspicious_memory(pid, old_state, &new_state);
            } else {
                detect_suspicious_libraries(pid, old_state, &new_state);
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
    printf("  2. 远程线程创建检测       - 检测可疑的新线程创建\n");
    printf("  3. 可疑动态库检测         - 检测非标准路径的库加载\n");
    printf("  4. LD_PRELOAD检测         - 检测环境变量注入\n");
    printf("  5. 可疑内存权限检测       - 检测RWX内存段(JIT排除)\n\n");
    printf("告警机制:\n");
    printf("  - 使用临时文件传递告警信息，避免命令行注入\n");
    printf("  - 告警脚本接收一个参数：告警信息文件路径\n");
    printf("  - 文件格式: KEY=VALUE 每行一个\n\n");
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
                log_message("WARN", "已移除 -m/--mode 选项，仅支持 proc 文件系统监控");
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
    
    init_process_table();
    
    if (strlen(whitelist_file) > 0) {
        load_whitelist(whitelist_file);
    }
    
    if (strlen(alert_script) > 0) {
        char msg[MAX_LINE];
        snprintf(msg, sizeof(msg), "告警脚本: %s", alert_script);
        log_message("INFO", msg);
        log_message("INFO", "告警信息将通过临时文件传递");
    }
    
    if (getuid() != 0) {
        log_message("WARN", "建议以root权限运行以获得完整的监控能力");
    }
    
    monitor_loop();
    
    log_message("INFO", "监控工具已停止");
    if (log_file) fclose(log_file);
    
    return 0;
}
