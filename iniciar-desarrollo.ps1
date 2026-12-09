$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$backend = Join-Path $root "backend"
$frontend = Join-Path $root "frontend"

$backendUrl = "http://127.0.0.1:8080"
$frontendUrl = "http://127.0.0.1:5173"

$apiPath = "/api/core/installation/state"

function Test-Port {
    param([int]$Port)

    $connections = Get-NetTCPConnection `
        -LocalPort $Port `
        -State Listen `
        -ErrorAction SilentlyContinue

    return ($null -ne $connections)
}

function Test-AppPoliApi {
    param([string]$Url)

    try {
        $response = & curl.exe -q `
            --noproxy "*" `
            --silent `
            --fail `
            --max-time 3 `
            $Url

        if ($LASTEXITCODE -ne 0) {
            return $false
        }

        $data = ($response -join "`n") | ConvertFrom-Json

        return (
            $data.application -eq "APP_POLI V2" -and
            $null -ne $data.state
        )
    }
    catch {
        return $false
    }
}

function Wait-AppPoliApi {
    param(
        [string]$Url,
        [string]$Name
    )

    $deadline = [DateTime]::UtcNow.AddSeconds(90)

    do {
        if (Test-AppPoliApi $Url) {
            Write-Host "$Name disponible" -ForegroundColor Green
            return
        }

        Start-Sleep -Seconds 1

    } while ([DateTime]::UtcNow -lt $deadline)

    throw "$Name no responde. Revisa su terminal."
}

Clear-Host

Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "       APP_POLI V2 - DESARROLLO" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""

if (-not (Test-Path "$backend\mvnw.cmd" -PathType Leaf)) {
    throw "No se encontro el backend"
}

if (-not (Test-Path "$frontend\package.json" -PathType Leaf)) {
    throw "No se encontro el frontend"
}

if (-not (Test-Path "$frontend\node_modules" -PathType Container)) {
    throw "Ejecuta npm.cmd install dentro de frontend"
}

Get-Command java.exe, npm.cmd, curl.exe -ErrorAction Stop |
    Out-Null

# BACKEND

Write-Host "[1/3] Comprobando backend..." -ForegroundColor Yellow

if (Test-Port 8080) {

    Write-Host "Puerto 8080 ocupado. Verificando servicio..."

}
else {

    Write-Host "Iniciando Spring Boot..."

    $backendArguments = '/d /k .\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=local-dev" "-Dspring-boot.run.jvmArguments=--enable-native-access=ALL-UNNAMED"'

    Start-Process `
        -FilePath "cmd.exe" `
        -ArgumentList $backendArguments `
        -WorkingDirectory $backend
}

Wait-AppPoliApi "$backendUrl$apiPath" "Backend"

# FRONTEND

Write-Host "[2/3] Comprobando frontend..." -ForegroundColor Yellow

if (Test-Port 5173) {

    Write-Host "Puerto 5173 ocupado. Verificando servicio..."

}
else {

    Write-Host "Iniciando React + Vite..."

    Start-Process `
        -FilePath "cmd.exe" `
        -ArgumentList "/d /k npm.cmd run dev" `
        -WorkingDirectory $frontend
}

Wait-AppPoliApi "$frontendUrl$apiPath" "Frontend"

# NAVEGADOR

Write-Host "[3/3] Abriendo APP_POLI..." -ForegroundColor Yellow

Start-Process $frontendUrl

Write-Host ""
Write-Host "=====================================" -ForegroundColor Green
Write-Host "     APP_POLI V2 INICIADO" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green
Write-Host ""
Write-Host "Backend:  $backendUrl"
Write-Host "Frontend: $frontendUrl"
Write-Host ""
Write-Host "Mantener abiertas las ventanas de los servicios."