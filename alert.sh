#!/bin/bash

# 安全监控工具告警脚本示例
# 此脚本在检测到可疑注入行为时被调用
# 参数说明:
#   $1 - 注入类型 (如: "跨进程内存写入", "LD_PRELOAD注入", "远程线程创建")
#   $2 - 源进程名
#   $3 - 源进程PID
#   $4 - 目标进程名
#   $5 - 目标进程PID

# 配置部分
ALERT_LOG="/tmp/security_alerts.log"
SEND_EMAIL=false
EMAIL_RECIPIENT="admin@example.com"

# 获取时间戳
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

# 注入类型
INJECT_TYPE="$1"
SOURCE_PROC="$2"
SOURCE_PID="$3"
TARGET_PROC="$4"
TARGET_PID="$5"

# 构建告警消息
ALERT_MESSAGE="[${TIMESTAMP}] 安全告警 - 检测到可疑注入行为!
  注入类型: ${INJECT_TYPE}
  源进程:   ${SOURCE_PROC} (PID: ${SOURCE_PID})
  目标进程: ${TARGET_PROC} (PID: ${TARGET_PID})
"

# 输出到控制台
echo "========================================"
echo "         安全告警通知"
echo "========================================"
echo "${ALERT_MESSAGE}"
echo "========================================"

# 记录到告警日志文件
echo "${ALERT_MESSAGE}" >> "${ALERT_LOG}"
echo "----------------------------------------" >> "${ALERT_LOG}"

# 可选: 发送邮件通知 (需要配置邮件服务器)
if [ "${SEND_EMAIL}" = true ]; then
    echo "${ALERT_MESSAGE}" | mail -s "安全告警: 检测到 ${INJECT_TYPE}" "${EMAIL_RECIPIENT}"
fi

# 可选: 执行其他响应动作
# 例如: 暂停可疑进程, 通知 SIEM 系统, 触发取证流程等

# 示例: 获取源进程的更多信息
if [ -n "${SOURCE_PID}" ] && [ "${SOURCE_PID}" != "0" ]; then
    echo "正在收集源进程 ${SOURCE_PID} 的额外信息..."
    if [ -f "/proc/${SOURCE_PID}/cmdline" ]; then
        CMDLINE=$(cat "/proc/${SOURCE_PID}/cmdline" 2>/dev/null | tr '\0' ' ')
        echo "  命令行: ${CMDLINE}"
    fi
    if [ -f "/proc/${SOURCE_PID}/exe" ]; then
        EXE=$(readlink "/proc/${SOURCE_PID}/exe" 2>/dev/null)
        echo "  可执行文件: ${EXE}"
    fi
fi

echo "[告警脚本执行完成]"
