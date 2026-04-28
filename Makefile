# 安全监控工具 Makefile
# 编译环境要求: Linux, GCC

CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE
LDFLAGS = 

# 目标文件
TARGETS = monitor injector target

.PHONY: all clean test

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
	@echo "========================================"
	@echo "  编译完成，可以进行测试"
	@echo "========================================"
	@echo ""
	@echo "测试步骤:"
	@echo "  1. 终端1: 启动目标进程"
	@echo "     ./target"
	@echo ""
	@echo "  2. 终端2: 启动监控工具 (建议sudo)"
	@echo "     sudo ./monitor -m proc -w whitelist.txt -a alert.sh -l monitor.log"
	@echo ""
	@echo "  3. 终端3: 运行注入模拟程序 (使用目标进程显示的PID)"
	@echo "     sudo ./injector <目标PID>"
	@echo ""
	@echo "  4. 观察终端2的监控输出，确认是否检测到注入行为"
	@echo ""
	@echo "提示: 查看 monitor.log 获取详细日志"

help:
	@echo "可用目标:"
	@echo "  all      - 编译所有程序 (默认)"
	@echo "  clean    - 清理编译产物和日志"
	@echo "  test     - 显示测试说明"
	@echo "  help     - 显示此帮助信息"
	@echo ""
	@echo "各程序说明:"
	@echo "  monitor  - 安全监控工具主程序"
	@echo "  injector - 无害注入模拟程序 (用于测试)"
	@echo "  target   - 目标进程测试程序 (用于被注入测试)"
