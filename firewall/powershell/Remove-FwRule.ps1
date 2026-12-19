<#
.SYNOPSIS
    删除一条 AUTO-ITOPS- 前缀的防火墙规则（安全红线：非本系统规则拒绝删除）。
.DESCRIPTION
    非 AUTO-ITOPS- 前缀规则拒绝删除：removed=false reason=not_managed。
    规则不存在：removed=false reason=not_found。
    输出单行 JSON: {"ok":true,"data":{"name":"...","removed":true,"reason":"removed"}}
.PARAMETER ParamsFile
    含 {"Name": "规则名"} 的 JSON 文件绝对路径（由 playbook win_copy 写入）。
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File Remove-FwRule.ps1 -ParamsFile C:\Windows\Temp\AUTO-ITOPS\remove_rule_params.json
    => {"ok":true,"data":{"name":"AUTO-ITOPS-O-TCP-188-8878-a1b2c3","removed":true,"reason":"removed"}}
.AUTHOR
    AUTO-GENERATED (Agent B - firewall automation module)
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ParamsFile
)

$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8

# 规则名从 JSON 文件读取，不经命令行拼接：目标机上被采集进来的规则名可能含空格/引号
try {
    $spec = Get-Content -LiteralPath $ParamsFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $Name = [string]$spec.Name
}
catch {
    $err = @{ ok = $false; error = ('ParamsFile 读取失败: ' + [string]$_.Exception.Message) }
    Write-Output ($err | ConvertTo-Json -Compress -Depth 6)
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Name)) {
    $err = @{ ok = $false; error = 'Name is required' }
    Write-Output ($err | ConvertTo-Json -Compress -Depth 6)
    exit 0
}

try {
    if (-not $Name.StartsWith('AUTO-ITOPS-')) {
        $out = @{ ok = $true; data = @{ name = $Name; removed = $false; reason = 'not_managed' } }
        Write-Output ($out | ConvertTo-Json -Compress -Depth 6)
        exit 0
    }

    $existing = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        $out = @{ ok = $true; data = @{ name = $Name; removed = $false; reason = 'not_found' } }
        Write-Output ($out | ConvertTo-Json -Compress -Depth 6)
        exit 0
    }

    Remove-NetFirewallRule -Name $Name -ErrorAction Stop

    $out = @{ ok = $true; data = @{ name = $Name; removed = $true; reason = 'removed' } }
    Write-Output ($out | ConvertTo-Json -Compress -Depth 6)
}
catch {
    $err = @{ ok = $false; error = [string]$_.Exception.Message }
    Write-Output ($err | ConvertTo-Json -Compress -Depth 6)
}
