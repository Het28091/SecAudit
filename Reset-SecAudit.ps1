$ErrorActionPreference = 'Stop'
if ($env:DOCKER_HOST -or $env:DOCKER_CONTEXT -or (docker context show) -ne 'desktop-linux' -or
    (docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}') -ne 'npipe:////./pipe/dockerDesktopLinuxEngine') {
    throw 'Reset requires this computer and the local Docker Desktop Linux engine.'
}
$state = Get-Content -Raw -LiteralPath "$env:LOCALAPPDATA\SecAudit\installed.json" | ConvertFrom-Json
if ($state.name -cnotmatch '^secaudit-release-[0-9a-f]{12}-[0-9a-f]{8}$') { throw 'Start the installed main version first.' }
docker --context desktop-linux exec -it $state.name python -B /app/preferences.py
if ($LASTEXITCODE) { throw 'Reset did not complete. Check the installed version and console.' }
