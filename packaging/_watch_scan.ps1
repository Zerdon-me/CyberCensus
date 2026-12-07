# 扫描监视器：日志 12 分钟无新增则记录一次"疑似卡住"快照，其余不打扰（本地脚本不入库）
# 用法: powershell -File _watch_scan.ps1 <日志路径> [静默阈值分钟=12]
param(
    [string]$Log = "E:\asm-tool\cybercensus_out\dg363_scan.log",
    [int]$QuietMin = 12
)
$report = "E:\asm-tool\cybercensus_out\dg363_watch.log"
$lastLen = -1
$lastSize = (Get-Item $Log -ErrorAction SilentlyContinue).Length
$lastChange = Get-Date
while ($true) {
    Start-Sleep 60
    try {
        $len = (Get-Item $Log -ErrorAction Stop).Length
        if ($len -ne $lastSize) {
            $lastSize = $len
            $lastChange = Get-Date
            # 进度在动：只在报告里记一行（不刷屏）
            Add-Content $report ("[{0}] 进度推进 log={1}B" -f (Get-Date -Format "HH:mm:ss"), $len)
        } else {
            $idle = ((Get-Date) - $lastChange).TotalMinutes
            if ($idle -ge $QuietMin) {
                $proc = Get-Process python* -ErrorAction SilentlyContinue |
                    Select-Object Id, CPU, StartTime
                Add-Content $report ("[{0}] !!! 日志 {1:N0} 分钟无新增 log={2}B proc={3}" -f
                    (Get-Date -Format "HH:mm:ss"), $idle, $len, ($proc | Out-String).Trim())
                $tail = Get-Content $Log -Tail 3 -ErrorAction SilentlyContinue
                Add-Content $report ("    tail: {0}" -f ($tail -join " | "))
                $lastChange = Get-Date   # 每 12 分钟最多记一次，不重复刷
            }
        }
    } catch {
        Add-Content $report ("[{0}] 监视异常: {1}" -f (Get-Date -Format "HH:mm:ss"), $_.Exception.Message)
    }
}
