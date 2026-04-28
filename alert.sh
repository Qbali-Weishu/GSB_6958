#!/bin/bash

# 安全监控工具告警脚本示例
# 此脚本在检测到可疑注入行为时被调用
#
# 参数:
#   $1 - 告警信息文件路径 (临时文件，格式: KEY=VALUE 每行一个)
#
# 文件格式示例:
#   ALERT_TYPE=Ptrace附加
#   SOURCE_PROC=injector
#   SOURCE_PID=1234
#   TARGET_PROC=target
#   TARGET_PID=5678
#   DETAILS=TracerPID: 1234, TracerName: injector
#   TIMESTAMP=2026-04-28 10:30:00
#
# 严重程度映射:
#   "Ptrace附加"           -> MEDIUM
#   "Ptrace内存写入"       -> CRITICAL
#   "远程线程创建"         -> CRITICAL
#   "动态库预加载注入"     -> HIGH
#   "可疑动态库加载"       -> HIGH
#   "可疑内存权限"         -> MEDIUM

# ============ 配置部分 ============
ALERT_LOG="/tmp/security_alerts.log"
SEND_EMAIL=false
EMAIL_RECIPIENT="admin@example.com"
DELETE_ALERT_FILE=true

# 自动响应动作 (谨慎使用)
AUTO_KILL_SUSPICIOUS=false      # 是否自动终止可疑源进程
AUTO_SUSPEND_TARGET=false       # 是否暂停目标进程等待调查

# ============ 检查参数 ============
if [ -z "$1" ]; then
    echo "错误: 未提供告警文件路径"
    exit 1
fi

ALERT_FILE="$1"

if [ ! -f "${ALERT_FILE}" ]; then
    echo "错误: 告警文件不存在: ${ALERT_FILE}"
    exit 1
fi

# ============ 从文件读取参数 ============
# 使用 source 读取会有安全风险，改用 while read
ALERT_TYPE=""
SOURCE_PROC=""
SOURCE_PID=""
TARGET_PROC=""
TARGET_PID=""
DETAILS=""
TIMESTAMP=""

while IFS='=' read -r key value; do
    # 跳过空行
    [ -z "$key" ] && continue
    # 跳过注释
    [[ "$key" == \#* ]] && continue
    
    case "$key" in
        ALERT_TYPE)
            ALERT_TYPE="$value"
            ;;
        SOURCE_PROC)
            SOURCE_PROC="$value"
            ;;
        SOURCE_PID)
            SOURCE_PID="$value"
            ;;
        TARGET_PROC)
            TARGET_PROC="$value"
            ;;
        TARGET_PID)
            TARGET_PID="$value"
            ;;
        DETAILS)
            DETAILS="$value"
            ;;
        TIMESTAMP)
            TIMESTAMP="$value"
            ;;
    esac
done < "${ALERT_FILE}"

# ============ 确定严重程度 ============
SEVERITY="HIGH"
case "${ALERT_TYPE}" in
    "Ptrace附加")
        SEVERITY="MEDIUM"
        ;;
    "Ptrace内存写入")
        SEVERITY="CRITICAL"
        ;;
    "远程线程创建")
        SEVERITY="CRITICAL"
        ;;
    "动态库预加载注入")
        SEVERITY="HIGH"
        ;;
    "可疑动态库加载")
        SEVERITY="HIGH"
        ;;
    "可疑内存权限")
        SEVERITY="MEDIUM"
        ;;
esac

# ============ 如果没有时间戳，使用当前时间 ============
if [ -z "${TIMESTAMP}" ]; then
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
fi

# ============ 构建告警消息 ============
ALERT_MESSAGE="[${TIMESTAMP}] [${SEVERITY}] 安全告警 - 检测到可疑注入行为!

  基本信息:
  ├── 注入类型: ${ALERT_TYPE}
  ├── 严重程度: ${SEVERITY}
  ├── 源进程:   ${SOURCE_PROC} (PID: ${SOURCE_PID})
  └── 目标进程: ${TARGET_PROC} (PID: ${TARGET_PID})"

if [ -n "${DETAILS}" ]; then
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
    SUBJECT="[安全告警] ${SEVERITY}: 检测到 ${ALERT_TYPE}"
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

# ============ 清理告警文件 ============
if [ "${DELETE_ALERT_FILE}" = true ]; then
    echo ""
    echo "[清理]"
    echo "----------------------------------------"
    rm -f "${ALERT_FILE}"
    if [ $? -eq 0 ]; then
        echo "  └── 已删除临时告警文件: ${ALERT_FILE}"
    else
        echo "  └── 无法删除临时告警文件: ${ALERT_FILE}"
    fi
fi

# ============ 完成 ============
echo ""
echo "========================================"
echo "[告警脚本执行完成]"
echo "  - 日志已保存到: ${ALERT_LOG}"
echo "  - 建议进行安全调查"
echo "========================================"
