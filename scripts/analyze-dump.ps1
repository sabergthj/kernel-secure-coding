param(
    [Parameter(Mandatory=$true)]
    [string]$DumpPath,
    [string]$WinDBGPath = "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64",
    [string]$SymbolPath = "srv*https://msdl.microsoft.com/download/symbols"
)

if (-not (Test-Path $DumpPath)) {
    Write-Error "Dump file not found: $DumpPath"
    exit 1
}

if (-not (Test-Path "$WinDBGPath\windbg.exe")) {
    Write-Error "WinDBG not found at $WinDBGPath"
    exit 1
}

$scriptContent = @"
.sympath $SymbolPath
.reload
!analyze -v
lm lm vm
!process 0 0
q
"@

$scriptFile = [System.IO.Path]::GetTempFileName() + ".txt"
Set-Content -Path $scriptFile -Value $scriptContent

try {
    $outputFile = [System.IO.Path]::GetTempFileName() + ".log"
    
    $proc = Start-Process -FilePath "$WinDBGPath\windbg.exe" -ArgumentList `
        "-y `"$SymbolPath`"", "-z `"$DumpPath`"", "-c `"`$\<`"`$scriptFile`\"`"", "-logo `"$outputFile`"" `
        -NoNewWindow -Wait -PassThru

    Write-Host "Analysis saved to: $outputFile"
    
    if ((Get-Content $outputFile | Select-String "Probably caused by" -Quiet)) {
        $cause = Get-Content $outputFile | Select-String "Probably caused by" | Select-Object -First 1
        Write-Host "`n=== CRASH CAUSE ===" -ForegroundColor Red
        Write-Host $cause.Line -ForegroundColor Yellow
    }
}
finally {
    Remove-Item $scriptFile -Force -ErrorAction SilentlyContinue
}
