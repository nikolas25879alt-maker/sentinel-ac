# deploy.ps1 — One-click Cloudflare Worker + D1 + GitHub Pages deploy helper
$ErrorActionPreference = "Stop"

Write-Host "=== SentinelAC Deploy Helper ===" -ForegroundColor Green

# 1. Authenticate Wrangler if needed
Push-Location "$PSScriptRoot\worker"
Write-Host "`n[1/5] Checking Cloudflare Wrangler login..." -ForegroundColor Cyan
$whoami = npx wrangler whoami 2>&1 | Out-String
if ($whoami -match "not authenticated") {
    Write-Host "Opening browser for Cloudflare login..." -ForegroundColor Yellow
    npx wrangler login
}

# 2. Create D1 database if placeholder still exists
$wranglerPath = "$PSScriptRoot\worker\wrangler.jsonc"
$wranglerText = Get-Content $wranglerPath -Raw
if ($wranglerText -match "REPLACE_WITH_YOUR_D1_DATABASE_ID") {
    Write-Host "`n[2/5] Creating Cloudflare D1 database 'sentinel-ac-db'..." -ForegroundColor Cyan
    $d1Out = npx wrangler d1 create sentinel-ac-db 2>&1 | Out-String
    Write-Host $d1Out
    if ($d1Out -match '"database_id"\s*:\s*"([a-f0-9-]+)"') {
        $dbId = $Matches[1]
        $wranglerText = $wranglerText -replace "REPLACE_WITH_YOUR_D1_DATABASE_ID", $dbId
        Set-Content -Path $wranglerPath -Value $wranglerText -Encoding UTF8
        Write-Host "Updated wrangler.jsonc with database_id: $dbId" -ForegroundColor Green
    } else {
        Write-Warning "Could not auto-parse database_id. Paste it manually into worker/wrangler.jsonc and re-run."
        Pop-Location; exit 1
    }
}

# 3. Apply D1 schema remotely
Write-Host "`n[3/5] Applying D1 schema remotely..." -ForegroundColor Cyan
npx wrangler d1 execute sentinel-ac-db --remote --file=./schema.sql

# 4. Set ADMIN_TOKEN secret
Write-Host "`n[4/5] Setting ADMIN_TOKEN secret (paste a strong password for your Staff Dashboard)..." -ForegroundColor Cyan
npx wrangler secret put ADMIN_TOKEN

# 5. Deploy Worker
Write-Host "`n[5/5] Deploying Cloudflare Worker..." -ForegroundColor Cyan
$deployOut = npx wrangler deploy 2>&1 | Out-String
Write-Host $deployOut
Pop-Location

if ($deployOut -match "(https://[a-zA-Z0-9-]+\.[a-zA-Z0-9-]+\.workers\.dev)") {
    $workerUrl = $Matches[1]
    Write-Host "`nLIVE WORKER URL: $workerUrl" -ForegroundColor Green

    # Auto-write into site/js/config.js and next to the built EXE
    $cfgJs = "$PSScriptRoot\site\js\config.js"
    (Get-Content $cfgJs -Raw) -replace "DEFAULT_API_BASE:\s*'[^']*'", "DEFAULT_API_BASE: '$workerUrl'" | Set-Content $cfgJs -Encoding UTF8

    $exeDir = "C:\Users\nikol.PRACKA\Desktop\testos\Ocean-ac-WORKING\bin\x64\Release"
    if (Test-Path $exeDir) {
        Set-Content -Path "$exeDir\sentinel.cfg" -Value $workerUrl -Encoding ASCII
        Write-Host "Wrote $exeDir\sentinel.cfg -> $workerUrl" -ForegroundColor Green
    }
}

Write-Host "`nDone! Now push this repo to GitHub and enable GitHub Pages -> Source: GitHub Actions." -ForegroundColor Green
