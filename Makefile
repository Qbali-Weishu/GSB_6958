# 安全监控工具 Makefile
# 编译环境要求: Linux, GCC

CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE -std=c11
LDFLAGS = 

TARGETS = monitor injector target

.PHONY: all clean test help

all: $(TARGETS)

monitor: monitor.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

injector: injector.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

target: target.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGETS) *.o
	rm -f monitor.log
	rm -f /tmp/security_alerts.log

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
	@echo "    ./target"
	@echo "    记下显示的 PID"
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
	@echo "  步骤4: 观察监控输出"
	@echo "    应该看到类似:"
	@echo "    [ALERT] 检测到可疑注入操作! 类型: Ptrace附加..."
	@echo ""
	@echo "预期检测结果:"
	@echo "  - attach/read/all 模式 → Ptrace附加 告警"
	@echo "  - write 模式 → 跨进程内存写入 告警 (如果启用)"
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
	@echo "              检测: Ptrace附加、内存写入、线程创建、"
	@echo "                    LD_PRELOAD注入、可疑内存权限"
	@echo ""
	@echo "  injector  - 无害注入模拟程序 (用于测试监控工具)"
	@echo "              模式: attach, read, write, reg, all"
	@echo ""
	@echo "  target    - 目标进程测试程序"
	@echo "              一个简单的后台进程，用于注入测试"
	@echo ""
	@echo "配置文件:"
	@echo "  whitelist.txt - 白名单配置"
	@echo "                  支持: 精确进程名、精确路径、路径前缀"
	@echo ""
	@echo "  alert.sh      - 告警脚本"
	@echo "                  参数: 类型、源进程名、源PID、"
	@echo "                        目标进程名、目标PID、详情"
