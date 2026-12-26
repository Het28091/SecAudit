$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$config = Join-Path $HOME '.secaudit-private\dojo.env'
$env:Path += ";$env:ProgramFiles\Docker\Docker\resources\bin;$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
if ($env:DOCKER_HOST -or (docker context show) -ne 'desktop-linux') { throw 'Select the local desktop-linux context first.' }
function Assert-OnlyDockerWSL {
    $distros = wsl.exe --list --running --quiet
    if ($LASTEXITCODE) { throw 'Could not check running WSL distributions.' }
    foreach ($line in $distros) {
        $name = ($line -replace "\x00",'').Trim()
        if ($name -and $name -notin 'docker-desktop','docker-desktop-data') {
            throw 'Other WSL work is running. Save it and close that distribution first.'
        }
    }
}
Assert-OnlyDockerWSL
$running = docker ps --format '{{.Names}}'
if ($LASTEXITCODE) { throw 'Docker Desktop is unavailable. No shutdown attempted.' }
if ($running -match '^secaudit-initializer-1$' -or
    ($running | Where-Object { $_ -notmatch '^secaudit-(app|nginx|celerybeat|celeryworker|uwsgi|postgres|valkey)-1$' })) {
    throw 'Another container or initialization is running. Finish it first.'
}
docker compose --env-file $config stop app nginx celerybeat celeryworker uwsgi postgres valkey
if ($LASTEXITCODE) { throw 'SecAudit did not stop cleanly. Docker Desktop left running.' }
$left = docker ps --quiet
if ($LASTEXITCODE -or $left) { throw 'Cannot verify an idle Docker engine. Desktop left running.' }
docker desktop stop --timeout 180
if ($LASTEXITCODE) { throw 'Docker Desktop did not stop. WSL left running.' }
Assert-OnlyDockerWSL
wsl.exe --shutdown
if ($LASTEXITCODE) { throw 'WSL shutdown failed.' }
Write-Host 'SecAudit, Docker Desktop and WSL stopped. Containers and volumes retained.'
