$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$config = Join-Path $HOME '.secaudit-private\dojo.env'
if (!(Test-Path -LiteralPath $config)) { throw 'Finish first-time setup in README.md first.' }
$env:Path += ";$env:ProgramFiles\Docker\Docker\resources\bin;$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
if ($env:DOCKER_HOST -or (docker context show) -ne 'desktop-linux') { throw 'Select the local desktop-linux context first.' }
docker desktop start --timeout 180
if ($LASTEXITCODE) { throw 'Docker Desktop did not start. Check WSL 2.' }
foreach ($port in 8080,8090) {
    $owner = docker ps --filter "publish=$port" --format '{{.Names}}'
    if ($LASTEXITCODE) { throw 'Cannot check Docker ports.' }
    if (($port -eq 8080 -and $owner -eq 'secaudit-nginx-1') -or
        ($port -eq 8090 -and $owner -eq 'secaudit-app-1')) { continue }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$port)
    try { $listener.ExclusiveAddressUse = $true; $listener.Start() }
    catch { throw "Port $port on 127.0.0.1 is blocked or in use. Free it and run Start-SecAudit.ps1 again. DefectDojo uses 8080 and SecAudit uses 8090." }
    finally { $listener.Stop() }
}
docker compose --env-file $config up -d --no-recreate --wait --wait-timeout 240 app celeryworker celerybeat
if ($LASTEXITCODE) { throw 'Startup failed. Check Docker services and local ports 8080 and 8090.' }
foreach ($uri in 'http://127.0.0.1:8080/login','http://127.0.0.1:8090/') {
    $ready = $false
    for ($i=0; $i -lt 45; $i++) {
        try {
            $reply = Invoke-WebRequest -UseBasicParsing -Uri $uri -TimeoutSec 3 -MaximumRedirection 0
            if ($reply.StatusCode -eq 200) { $ready = $true; break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (!$ready) { throw "No ready response at $uri. Check Docker Desktop." }
}
Write-Host 'Ready. Open http://127.0.0.1:8090/'
