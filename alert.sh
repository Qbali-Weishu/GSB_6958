#!/bin/bash

# 安全监控工具告警脚本示例
# 此脚本在检测到可疑注入行为时被调用
# 参数说明:
#   $1 - 注入类型
#        - "Ptrace附加"
#        - "跨进程内存写入"
#        - "远程线程创建"
#        - "动态库预加载注入"
#        - "可疑内存权限"
#   $2 - 源进程名
#   $3 - 源进程PID (0 表示未知或无)
#   $4 - 目标进程名
#   $5 - 目标进程PID
#   $6 - 详细信息 (可选)

# ============ 配置部分 ============
ALERT_LOG="/tmp/security_alerts.log"
SEND_EMAIL=false
EMAIL_RECIPIENT="admin@example.com"

# 自动响应动作 (谨慎使用)
AUTO_KILL_SUSPICIOUS=false      # 是否自动终止可疑源进程
AUTO_SUSPEND_TARGET=false       # 是否暂停目标进程等待调查

# 严重程度定义
SEVERITY="HIGH"
case "$1" in
    "Ptrace附加")
        SEVERITY="MEDIUM"
        ;;
    "跨进程内存写入")
        SEVERITY="CRITICAL"
        ;;
    "远程线程创建")
        SEVERITY="CRITICAL"
        ;;
    "动态库预加载注入")
        SEVERITY="HIGH"
        ;;
    "可疑内存权限")
        SEVERITY="MEDIUM"
        ;;
esac

# ============ 获取参数 ============
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
INJECT_TYPE="$1"
SOURCE_PROC="$2"
SOURCE_PID="$3"
TARGET_PROC="$4"
TARGET_PID="$5"
DETAILS="$6"

# ============ 构建告警消息 ============
ALERT_MESSAGE="[${TIMESTAMP}] [${SEVERITY}] 安全告警 - 检测到可疑注入行为!

  基本信息:
  ├── 注入类型: ${INJECT_TYPE}
  ├── 严重程度: ${SEVERITY}
  ├── 源进程:   ${SOURCE_PROC} (PID: ${SOURCE_PID})
  └── 目标进程: ${TARGET_PROC} (PID: ${TARGET_PID})"

if [ -n "${DETAILS}" ] && [ "${DETAILS}" != "" ]; then
    ALERT_MESSAGE="${ALERT_MESSAGE}

  详细信息:
  └── ${DETAILS}"
fi

# ============ 输出到控制台 ============
echo "========================================"
echo "         安全告警通知"
echo "========================================"
echo "${ALERT_MESSAGE}"
echo "========================================"

# ============ 记录到告警日志 ============
echo "${ALERT_MESSAGE}" >> "${ALERT_LOG}"
echo "----------------------------------------" >> "${ALERT_LOG}"

# ============ 发送邮件通知 (可选) ============
if [ "${SEND_EMAIL}" = true ]; then
    SUBJECT="[安全告警] ${SEVERITY}: 检测到 ${INJECT_TYPE}"
    echo "${ALERT_MESSAGE}" | mail -s "${SUBJECT}" "${EMAIL_RECIPIENT}"
fi

# ============ 收集取证信息 ============
echo ""
echo "[取证信息收集]"
echo "----------------------------------------"

# 源进程信息
if [ -n "${SOURCE_PID}" ] && [ "${SOURCE_PID}" != "0" ]; then
    echo "源进程 ${SOURCE_PID} 信息:"
    
    if [ -f "/proc/${SOURCE_PID}/cmdline" ]; then
        CMDLINE=$(cat "/proc/${SOURCE_PID}/cmdline" 2>/dev/null | tr '\0' ' ')
        echo "  ├── 命令行: ${CMDLINE}"
    fi
    
    if [ -f "/proc/${SOURCE_PID}/exe" ]; then
        EXE=$(readlink "/proc/${SOURCE_PID}/exe" 2>/dev/null)
        echo "  ├── 可执行文件: ${EXE}"
    fi
    
    if [ -f "/proc/${SOURCE_PID}/status" ]; then
        PPID=$(grep "PPid:" "/proc/${SOURCE_PID}/status" 2>/dev/null | awk '{print $2}')
        echo "  └── 父进程 PID: ${PPID}"
    fi
fi

# 目标进程信息
if [ -n "${TARGET_PID}" ] && [ "${TARGET_PID}" != "0" ]; then
    echo ""
    echo "目标进程 ${TARGET_PID} 信息:"
    
    if [ -f "/proc/${TARGET_PID}/exe" ]; then
        EXE=$(readlink "/proc/${TARGET_PID}/exe" 2>/dev/null)
        echo "  ├── 可执行文件: ${EXE}"
    fi
    
    if [ -f "/proc/${TARGET_PID}/maps" ]; then
        RWX_COUNT=$(grep -c " rwx " "/proc/${TARGET_PID}/maps" 2>/dev/null)
        echo "  └── RWX 内存段数量: ${RWX_COUNT}"
    fi
fi

# ============ 自动响应 (谨慎使用) ============
echo ""
echo "[自动响应]"
echo "----------------------------------------"

if [ "${AUTO_KILL_SUSPICIOUS}" = true ] && [ -n "${SOURCE_PID}" ] && [ "${SOURCE_PID}" != "0" ]; then
    echo "正在终止可疑源进程 ${SOURCE_PID}..."
    kill -9 "${SOURCE_PID}" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo "  └── 已成功终止进程 ${SOURCE_PID}"
    else
        echo "  └── 终止进程失败"
    fi
else
    echo "  └── 未配置自动终止，手动确认后可执行: kill -9 ${SOURCE_PID}"
fi

if [ "${AUTO_SUSPEND_TARGET}" = true ] && [ -n "${TARGET_PID}" ] && [ "${TARGET_PID}" != "0" ]; then
    echo "正在暂停目标进程 ${TARGET_PID} 以便调查..."
    kill -STOP "${TARGET_PID}" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo "  └── 已暂停目标进程，恢复命令: kill -CONT ${TARGET_PID}"
    fi
fi

# ============ 完成 ============
echo ""
echo "========================================"
echo "[告警脚本执行完成]"
echo "  - 日志已保存到: ${ALERT_LOG}"
echo "  - 建议进行安全调查"
echo "========================================"
