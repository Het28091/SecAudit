$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'SecAudit'
$old = Join-Path $base 'Launcher'
$dest = Join-Path $base ('Dispatch-' + [guid]::NewGuid().ToString('N'))
$desktop = [Environment]::GetFolderPath('Desktop')
$shell = New-Object -ComObject WScript.Shell
$modes = @{'Start SecAudit'='';'Start SecAudit Offline'='--offline';'Test SecAudit Branch'='--preview';'Stop SecAudit'='--stop'}
foreach ($name in $modes.Keys) {
    $path = Join-Path $desktop "$name.lnk"
    if ($shell.CreateShortcut($path).TargetPath -ne (Join-Path $old "$name.cmd")) {
        throw "Unexpected shortcut for $name. Stopped."
    }
}
New-Item -ItemType Directory -Path "$dest\original-links" | Out-Null
foreach ($file in 'launcher.py','launcher_backup.py','launcher_preview.py','Stop-SecAudit.ps1','compose.yaml') {
    Copy-Item -LiteralPath (Join-Path $old $file) -Destination $dest
}
Copy-Item -LiteralPath "$PSScriptRoot\bootstrap.py" -Destination $dest
foreach ($name in $modes.Keys) {
    $path = Join-Path $desktop "$name.lnk"
    Copy-Item -LiteralPath $path -Destination "$dest\original-links"
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = Join-Path $dest "$name.cmd"
    $link.WorkingDirectory = $dest
    Set-Content -LiteralPath $link.TargetPath -Encoding ASCII -Value @('@echo off', ('pyw -3.14 -I "%~dp0bootstrap.py" ' + $modes[$name]), 'if errorlevel 1 pause')
    $link.Save()
}
Write-Output $dest
