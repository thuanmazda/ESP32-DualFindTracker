param(
    [ValidateSet("esp32", "esp32c2", "esp32c3", "esp32c6", "esp32h2", "esp32s3")]
    [string]$Target = "esp32",
    [string]$Action = "build",
    [string]$Port = "",
    [string]$IdfPath = "C:\esp\v5.2.7\esp-idf"
)

$ErrorActionPreference = "Stop"

$ExportBat = Join-Path $IdfPath "export.bat"
if (-not (Test-Path $ExportBat)) {
    throw "ESP-IDF export.bat not found at $ExportBat"
}

$Cmd = "call `"$ExportBat`" && idf.py set-target $Target && idf.py build"
if ($Action -eq "flash") {
    $PortArg = if ($Port) { "-p $Port" } else { "" }
    $Cmd += " && idf.py $PortArg flash"
} elseif ($Action -eq "flash-monitor") {
    $PortArg = if ($Port) { "-p $Port" } else { "" }
    $Cmd += " && idf.py $PortArg flash monitor"
} elseif ($Action -eq "monitor") {
    $PortArg = if ($Port) { "-p $Port" } else { "" }
    $Cmd = "call `"$ExportBat`" && idf.py $PortArg monitor"
} elseif ($Action -ne "build") {
    throw "Unknown Action '$Action'. Use build, flash, monitor, or flash-monitor."
}

Push-Location $PSScriptRoot
try {
    cmd.exe /c $Cmd
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}
