# 一次性：创建 GitCode Release（用法: _mk_release.ps1 <tag>，本地脚本不入库）
param([string]$Tag = "v0.21.4")
$ErrorActionPreference = "Stop"
$t = Get-Content "E:\asm-tool\.gitcode_token" -ErrorAction SilentlyContinue
if (-not $t) { $t = "4sUJo_KX3wXh7HfrLFECGE69" }

$chlog = Get-Content "E:\asm-tool\CHANGELOG.md" -Raw -Encoding utf8
$m = [regex]::Match($chlog, "(?s)## \[$Tag\][^\r\n]*\r?\n(.*?)(?=\r?\n## \[)")
$body = if ($m.Success) { $m.Groups[1].Value.Trim() } else { "CyberCensus $Tag" }

$payload = @{
    tag_name = $Tag
    name     = "CyberCensus $Tag"
    body     = $body
} | ConvertTo-Json

$bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
$r = Invoke-RestMethod -Method POST `
    -Uri "https://api.gitcode.com/api/v5/repos/chao321654987/CyberCensus/releases?access_token=$t" `
    -ContentType "application/json; charset=utf-8" -Body $bytes
$r | Select-Object tag_name, name | Format-List
