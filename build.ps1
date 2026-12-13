param(
    [Parameter(Position=0)]
    [ValidateSet("dev", "build", "build-linux", "test", "quality", "clean")]
    [string]$Task = "dev"
)

$ErrorActionPreference = "Stop"

function Get-GoExe {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\Program Files\Go\bin\go.exe",
        "$env:USERPROFILE\tools\go\bin\go.exe",
        "$env:LOCALAPPDATA\Programs\Go\bin\go.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "Go executable not found. Install Go >= 1.23."
}

$GoExe = Get-GoExe
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

switch ($Task) {
    "test" {
        & $GoExe test -v ./internal/...
    }
    "quality" {
        Write-Host "Running Go vet & coverage..." -ForegroundColor Cyan
        & $GoExe vet ./...
        if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
        & $GoExe test -covermode=atomic -coverprofile="$Root\coverage.out" ./internal/... ./cmd/...
        if ($LASTEXITCODE -ne 0) { throw "go test coverage failed" }
        & $GoExe tool cover -func="$Root\coverage.out" | Select-Object -Last 1

        Write-Host "Running Frontend typecheck..." -ForegroundColor Cyan
        Push-Location "$Root\web"
        if (-not (Test-Path "node_modules")) { & npm.cmd install }
        & npm.cmd run typecheck
        $tsExit = $LASTEXITCODE
        Pop-Location
        if ($tsExit -ne 0) { throw "frontend typecheck failed" }

        $scanner = Get-Command sonar-scanner -ErrorAction SilentlyContinue
        if ($scanner) {
            Write-Host "Running sonar-scanner Quality Gate..." -ForegroundColor Cyan
            & $scanner.Source -Dsonar.qualitygate.wait=true
            if ($LASTEXITCODE -ne 0) { throw "SonarQube Quality Gate failed" }
        } else {
            $sonarExe = $null
            $sonarCmd = Get-Command sonar -ErrorAction SilentlyContinue
            if ($sonarCmd) {
                $sonarExe = $sonarCmd.Source
            } elseif (Test-Path "$env:LOCALAPPDATA\sonarqube-cli\bin\sonar.exe") {
                $sonarExe = "$env:LOCALAPPDATA\sonarqube-cli\bin\sonar.exe"
            }
            if ($sonarExe) {
                Write-Host "sonar-scanner not found in PATH; checking sonarqube-cli auth & Quality Gate status..." -ForegroundColor Yellow
                & $sonarExe auth status
                & $sonarExe quality-gate status -p greatxof_gatecontrol --format json
            } else {
                Write-Host "sonar-scanner not installed locally; full Quality Gate runs in .github/workflows/sonar.yml" -ForegroundColor Yellow
            }
        }
    }
    "build" {
        Push-Location "$Root\web"
        & npm.cmd run build
        Pop-Location
        New-Item -ItemType Directory -Force -Path "$Root\bin" | Out-Null
        & $GoExe build -o "$Root\bin\gatecontrold.exe" ./cmd/gatecontrold
    }
    "build-linux" {
        Push-Location "$Root\web"
        & npm.cmd run build
        Pop-Location
        New-Item -ItemType Directory -Force -Path "$Root\bin" | Out-Null
        $env:GOOS = "linux"
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"
        & $GoExe build -ldflags="-s -w" -o "$Root\bin\gatecontrold-linux-amd64" ./cmd/gatecontrold
        Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    }
    "dev" {
        if (-not (Test-Path "$Root\web\dist\index.html")) {
            Push-Location "$Root\web"
            if (-not (Test-Path "node_modules")) { & npm.cmd install }
            & npm.cmd run build
            Pop-Location
        }
        Write-Host "Starting gatecontrold in Mock/Dry-Run mode on http://127.0.0.1:27520/admin ..." -ForegroundColor Cyan
        & $GoExe run ./cmd/gatecontrold --driver=mock --sandbox="$Root\dev-sandbox" --http-dev
    }
    "clean" {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$Root\bin", "$Root\dev-sandbox", "$Root\web\dist"
    }
}
