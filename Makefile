# 安全监控工具 Makefile
# 编译环境要求: Linux, GCC

CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE -std=c11
LDFLAGS = 
PTHREAD_LIBS = -pthread

TARGETS = monitor injector target

.PHONY: all clean test help

all: $(TARGETS)

monitor: monitor.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

injector: injector.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

target: target.c
	$(CC) $(CFLAGS) $(PTHREAD_LIBS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGETS) *.o
	rm -f monitor.log
	rm -f /tmp/security_alerts.log
	rm -f /tmp/monitor_alert_*

test: all
	@echo ""
	@echo "========================================"
	@echo "  安全监控工具 - 测试指南"
	@echo "========================================"
	@echo ""
	@echo "注意: 这些工具需要在 Linux 环境下运行"
	@echo "      因为它们依赖于 Linux 的 /proc 文件系统"
	@echo ""
	@echo "测试步骤:"
	@echo "  步骤1: 启动目标进程"
	@echo ""
	@echo "    # 前台运行"
	@echo "    ./target"
	@echo ""
	@echo "    # 或者启动时创建测试线程"
	@echo "    ./target -t"
	@echo ""
	@echo "    # 或者延迟 N 秒后创建线程"
	@echo "    ./target -T 10"
	@echo ""
	@echo "    # 运行时发送信号创建线程"
	@echo "    kill -SIGUSR1 <PID>"
	@echo ""
	@echo "  步骤2: 启动监控工具 (建议 sudo)"
	@echo "    sudo ./monitor -w whitelist.txt -a alert.sh -l monitor.log"
	@echo ""
	@echo "  步骤3: 运行注入模拟程序"
	@echo ""
	@echo "    模式1: 仅附加 (最安全，推荐用于测试)"
	@echo "      sudo ./injector -m attach <目标PID>"
	@echo ""
	@echo "    模式2: 读取内存"
	@echo "      sudo ./injector -m read -v <目标PID>"
	@echo ""
	@echo "    模式3: 写入内存 (需确认，会恢复原始数据)"
	@echo "      sudo ./injector -m write <目标PID>"
	@echo ""
	@echo "    模式4: 所有测试"
	@echo "      sudo ./injector -m all <目标PID>"
	@echo ""
	@echo "  步骤4: 线程创建测试"
	@echo "    # 向目标进程发送 SIGUSR1 信号"
	@echo "    kill -SIGUSR1 <目标PID>"
	@echo ""
	@echo "    # 如果有 ptrace 追踪者同时存在，会触发 远程线程创建 告警"
	@echo ""
	@echo "预期检测结果:"
	@echo "  - attach/read/all 模式 → Ptrace附加 告警"
	@echo "  - 线程创建 + ptrace 追踪 → 远程线程创建 告警"
	@echo ""

help:
	@echo "可用目标:"
	@echo "  all      - 编译所有程序 (默认)"
	@echo "  clean    - 清理编译产物和日志"
	@echo "  test     - 显示测试说明"
	@echo "  help     - 显示此帮助信息"
	@echo ""
	@echo "各程序说明:"
	@echo "  monitor   - 安全监控工具主程序"
	@echo "              检测: Ptrace附加、远程线程创建、"
	@echo "                    可疑动态库加载、LD_PRELOAD注入、"
	@echo "                    可疑内存权限"
	@echo ""
	@echo "  injector  - 无害注入模拟程序 (用于测试监控工具)"
	@echo "              模式: attach, read, write, reg, all"
	@echo ""
	@echo "  target    - 目标进程测试程序"
	@echo "              支持动态创建线程以测试线程检测"
	@echo "              选项: -t (启动时创建线程)"
	@echo "                    -T N (延迟N秒创建线程)"
	@echo "                    运行时: kill -SIGUSR1 <PID>"
	@echo ""
	@echo "配置文件:"
	@echo "  whitelist.txt - 白名单配置"
	@echo "                  支持: 精确进程名、精确路径、路径前缀"
	@echo ""
	@echo "  alert.sh      - 告警脚本"
	@echo "                  参数: 告警信息文件路径"
	@echo "                  文件格式: KEY=VALUE 每行一个"
	@echo ""
	@echo "严重程度:"
	@echo "  CRITICAL: 跨进程内存写入、远程线程创建"
	@echo "  HIGH:     动态库预加载注入、可疑动态库加载"
	@echo "  MEDIUM:   Ptrace附加、可疑内存权限"
