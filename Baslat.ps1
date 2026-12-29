param(
    [switch]$SkipJenkins,
    [switch]$SkipDocker,
    [int]$Port = 18080
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function New-RandomSecret {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]','A')
}

function Protect-SecretPath([string]$Path) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $scope = if (Test-Path -LiteralPath $Path -PathType Container) { '(OI)(CI)' } else { '' }
    icacls $Path /inheritance:r /grant:r "*${sid}:${scope}F" "*S-1-5-32-544:${scope}F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot protect secret path.' }
}

function Start-DockerIfNeeded {
    # cmd /c: Windows PowerShell 5.1 treats redirected native stderr as a terminating error.
    cmd /c "docker info >nul 2>&1"
    if ($LASTEXITCODE -eq 0) { return }
    $exe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw 'Docker Desktop is not running and was not found. Install or start it, or use: Baslat.bat -SkipDocker' }
    Write-Host 'Docker Desktop is not running. Starting it...'
    Start-Process -FilePath $exe
    $deadline = (Get-Date).AddMinutes(4)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        cmd /c "docker info >nul 2>&1"
        if ($LASTEXITCODE -eq 0) { Write-Host 'Docker is ready.'; return }
    }
    throw 'Docker Desktop did not become ready within 4 minutes. Open Docker Desktop and check for errors.'
}

if (-not ($SkipJenkins -or $SkipDocker)) {
    Start-DockerIfNeeded
    $secDir = Join-Path $PSScriptRoot '.secrets'
    New-Item -ItemType Directory -Path $secDir -Force | Out-Null
    Protect-SecretPath $secDir

    $labTokenFile = Join-Path $secDir 'lab.token'
    if (-not (Test-Path $labTokenFile)) {
        Set-Content -Path $labTokenFile -Encoding Ascii -NoNewline -Value (New-RandomSecret)
        Write-Host 'Generated local .secrets/lab.token for router/client agent authentication.'
    }

    $probe = Join-Path $secDir 'probe.token'
    if (!(Test-Path $probe)) { Set-Content -Path $probe -Encoding Ascii -NoNewline -Value (New-RandomSecret) }
    $existing = docker volume ls --format '{{.Name}}'
    if ($LASTEXITCODE -ne 0) { throw 'Docker volume inventory failed.' }
    $envFile = Join-Path $PSScriptRoot '.env'
    if (-not (Test-Path $envFile)) {
        if ($existing -contains 'netgraph_mysql_data') {
            throw 'Existing MySQL volume (netgraph_mysql_data) detected, but .env is missing! Restore the original .env to avoid password mismatch with the existing database.'
        }
        $dbPass = New-RandomSecret
        $rootPass = New-RandomSecret
        Set-Content -Path $envFile -Encoding Ascii -Value "DB_PASSWORD=$dbPass`nROOT_PASSWORD=$rootPass"
        Protect-SecretPath $envFile
        Write-Host 'Created local .env with random MySQL credentials.'
    }

    Protect-SecretPath $envFile
    if (Test-Path 'connections.local.json') { Protect-SecretPath 'connections.local.json' }
    foreach ($v in @('netgraph-jenkins_jenkins_home', 'netgraph_mysql_data', 'netgraph_glpi_data')) {
        if ($existing -notcontains $v) {
            Write-Host "Creating Docker volume $v..."
            docker volume create $v | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Volume creation failed.' }
        }
    }

    Write-Host 'Starting unified NetGraph platform (GLPI + MySQL + Jenkins + iperf3/tc Lab)...'
    docker compose up --build -d
    if ($LASTEXITCODE -ne 0) { throw 'Docker compose build/start failed.' }
    Write-Host 'GLPI:     http://127.0.0.1:18081'
    Write-Host 'Jenkins:  http://127.0.0.1:18082/job/NetGraph-Policy/'
    Write-Host 'Ag Lab:   http://127.0.0.1:18090/health'
}

$env:NETGRAPH_PORT = "$Port"
Write-Host "NetGraph Control Panel: http://127.0.0.1:$Port"
python "$PSScriptRoot\netgraph_app.py"
