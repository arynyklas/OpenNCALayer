<#
Clears stale PNGs from target/screenshots, runs the OpenNCALayer offscreen UI screenshot
suites (all 5 tests matching `screenshots`, including `dark_and_popup_screenshots`), and
verifies that the curated critical PNG set was freshly written and is non-empty (> 1 KB).
With -Live, also builds openncalayer, starts an isolated temporary instance if the target
port is not already listening, and verifies HTTPS GET /openncalayer/selftest returns HTTP
200 with a non-empty OpenNCALayer selftest page.

Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-smoke.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-smoke.ps1 -Live
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-smoke.ps1 -Live -Port 13589 -TimeoutSeconds 25
#>
param(
    [switch]$Live,
    [int]$Port = 13579,
    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [Parameter(Mandatory)] [string]$Description
    )
    Write-Host "==> $Description"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FilePath @Arguments
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        throw "$Description failed with exit code $exitCode"
    }
}

function Invoke-CargoBuildOpenncalayer {
    Write-Host '==> Build openncalayer binary'
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $jsonLines = @(& cargo build -p openncalayer --message-format=json-render-diagnostics)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        throw "Build openncalayer binary failed with exit code $exitCode"
    }

    $exePath = $null
    foreach ($rawLine in $jsonLines) {
        $line = [string]$rawLine
        if (-not $line.TrimStart().StartsWith('{')) {
            continue
        }
        try {
            $msg = $line | ConvertFrom-Json
        }
        catch {
            continue
        }
        $reasonProp = $msg.PSObject.Properties['reason']
        $targetProp = $msg.PSObject.Properties['target']
        $exeProp = $msg.PSObject.Properties['executable']
        if ($null -eq $reasonProp -or $null -eq $targetProp -or $null -eq $exeProp) {
            continue
        }
        if ($reasonProp.Value -ne 'compiler-artifact') {
            continue
        }
        $target = $targetProp.Value
        if ($null -eq $target) {
            continue
        }
        $nameProp = $target.PSObject.Properties['name']
        $kindProp = $target.PSObject.Properties['kind']
        if ($null -eq $nameProp -or $nameProp.Value -ne 'openncalayer') {
            continue
        }
        if ($null -ne $kindProp -and -not (@($kindProp.Value) -contains 'bin')) {
            continue
        }
        if ($null -ne $exeProp.Value -and -not [string]::IsNullOrWhiteSpace([string]$exeProp.Value)) {
            $exePath = [string]$exeProp.Value
        }
    }

    if ([string]::IsNullOrWhiteSpace($exePath) -or -not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        throw "Could not resolve built openncalayer binary from cargo build JSON output (got: '$exePath')"
    }
    return $exePath
}

function Test-TcpPortListening {
    param(
        [Parameter(Mandatory)] [int]$TargetPort,
        [int]$ConnectTimeoutMs = 500
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect('127.0.0.1', $TargetPort, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($ConnectTimeoutMs, $false)) {
            return $false
        }
        $client.EndConnect($async)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Invoke-LoopbackHttpsGet {
    param(
        [Parameter(Mandatory)] [int]$TargetPort,
        [Parameter(Mandatory)] [string]$RequestPath,
        [int]$IoTimeoutMs = 5000
    )
    $client = New-Object System.Net.Sockets.TcpClient
    $ssl = $null
    $reader = $null
    try {
        $async = $client.BeginConnect('127.0.0.1', $TargetPort, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($IoTimeoutMs, $false)) {
            throw "TCP connect timed out on 127.0.0.1:$TargetPort"
        }
        $client.EndConnect($async)
        $client.ReceiveTimeout = $IoTimeoutMs
        $client.SendTimeout = $IoTimeoutMs

        # Scoped strictly to this single loopback SslStream; never mutates ServicePointManager.
        $acceptLocalCert = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($sender, $certificate, $chain, $sslPolicyErrors)
            return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $acceptLocalCert)
        $ssl.ReadTimeout = $IoTimeoutMs
        $ssl.WriteTimeout = $IoTimeoutMs
        $ssl.AuthenticateAsClient(
            '127.0.0.1',
            $null,
            [System.Security.Authentication.SslProtocols]::Tls12,
            $false
        )

        $requestText = "GET $RequestPath HTTP/1.1`r`nHost: 127.0.0.1:$TargetPort`r`nConnection: close`r`n`r`n"
        $requestBytes = [System.Text.Encoding]::ASCII.GetBytes($requestText)
        $ssl.Write($requestBytes, 0, $requestBytes.Length)
        $ssl.Flush()

        $reader = New-Object System.IO.StreamReader($ssl, [System.Text.Encoding]::UTF8)
        $rawResponse = $reader.ReadToEnd()
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $ssl) { $ssl.Dispose() }
        $client.Close()
    }

    $sepIndex = $rawResponse.IndexOf("`r`n`r`n")
    if ($sepIndex -lt 0) {
        throw "Malformed HTTP response from https://127.0.0.1:$TargetPort$RequestPath"
    }
    $headerBlock = $rawResponse.Substring(0, $sepIndex)
    $body = $rawResponse.Substring($sepIndex + 4)
    $statusLine = ($headerBlock -split "`r`n")[0]
    if ($statusLine -notmatch '^HTTP/1\.[01]\s+(\d{3})') {
        throw "Unexpected HTTP status line: $statusLine"
    }
    return [pscustomobject]@{
        StatusCode = [int]$Matches[1]
        StatusLine = $statusLine
        Body       = $body
    }
}

function Assert-SelftestResponse {
    param(
        [Parameter(Mandatory)] [pscustomobject]$Response,
        [Parameter(Mandatory)] [string]$Context
    )
    if ($Response.StatusCode -ne 200) {
        throw "${Context}: expected HTTP 200 from /openncalayer/selftest, got $($Response.StatusLine)"
    }
    if ([string]::IsNullOrWhiteSpace($Response.Body)) {
        throw "${Context}: expected non-empty body from /openncalayer/selftest"
    }
    if ($Response.Body -notmatch 'OpenNCALayer') {
        throw "${Context}: response body from /openncalayer/selftest did not contain 'OpenNCALayer'"
    }
}

function Start-ProcessWithEnv {
    param(
        [Parameter(Mandatory)] [string]$ExePath,
        [Parameter(Mandatory)] [string]$Arguments,
        [Parameter(Mandatory)] [hashtable]$EnvironmentOverrides,
        [Parameter(Mandatory)] [string]$WorkingDirectory
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    foreach ($key in $EnvironmentOverrides.Keys) {
        $psi.EnvironmentVariables[$key] = [string]$EnvironmentOverrides[$key]
    }
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        throw "Failed to start $ExePath $Arguments"
    }
    return $proc
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $gitOut = @(& git -C $PSScriptRoot rev-parse --show-toplevel)
    $gitExit = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $prevEap
}
$repoRootLine = if ($gitOut.Count -gt 0) { [string]$gitOut[0] } else { '' }
if ($gitExit -ne 0 -or [string]::IsNullOrWhiteSpace($repoRootLine)) {
    throw 'Failed to resolve repository root via git -C $PSScriptRoot rev-parse --show-toplevel'
}
$repoRoot = [System.IO.Path]::GetFullPath($repoRootLine.Trim())

Push-Location $repoRoot
try {
    $screenshotsDir = Join-Path (Join-Path $repoRoot 'target') 'screenshots'
    if (Test-Path -LiteralPath $screenshotsDir -PathType Container) {
        $stalePngs = @(Get-ChildItem -LiteralPath $screenshotsDir -File | Where-Object { $_.Extension -ieq '.png' })
        if ($stalePngs.Count -gt 0) {
            Write-Host "==> Removing $($stalePngs.Count) stale PNG(s) in $screenshotsDir"
            foreach ($stale in $stalePngs) {
                Remove-Item -LiteralPath $stale.FullName -Force
            }
        }
    }

    # Substring filter `screenshots` executes all 5 ignored screenshot tests in screenshots.rs
    # (screenshots, key_dialog_screenshots, publisher_screenshots, workspace_screenshots, and
    # dark_and_popup_screenshots).
    Invoke-CheckedCommand `
        -FilePath 'cargo' `
        -Arguments @('test', '-p', 'oncl-ui', '--lib', 'screenshots', '--', '--ignored', '--test-threads=1') `
        -Description 'Offscreen UI screenshots suites (all 5 tests)'

    if (-not (Test-Path -LiteralPath $screenshotsDir -PathType Container)) {
        throw "Screenshots directory was not created: $screenshotsDir"
    }

    # Curated critical PNG set covering settings, about, TLS wizard, dark mode, popups,
    # and long recent-store overflow regressions (total freshly rendered PNG count is also reported).
    $expectedPngs = @(
        'settings-ru.png',
        'settings-kk.png',
        'settings-en.png',
        'about-program.png',
        'about-modules.png',
        'about-licences.png',
        'tls-status-ru.png',
        'tls-source-ru.png',
        'tls-install-ru.png',
        'tls-check-ru.png',
        'tls-mkcert-ru.png',
        'tls-confirm-ru.png',
        'tls-status-en.png',
        'tls-source-en.png',
        'tls-install-en.png',
        'tls-check-en.png',
        'tls-mkcert-en.png',
        'tls-confirm-en.png',
        'dark-storage-sign.png',
        'dark-storage-about-popup.png',
        'light-storage-auth-about-popup.png',
        'storage-recent-long-light.png',
        'dark-storage-recent-long.png',
        'dark-keys-revoked.png',
        'dark-workspace-overview.png',
        'dark-workspace-busy.png',
        'dark-tls-mkcert.png',
        'dark-settings-expanded.png',
        'dark-about-program.png'
    )

    $failures = @()
    foreach ($fileName in $expectedPngs) {
        $fullPath = Join-Path $screenshotsDir $fileName
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            $failures += "missing: $fileName"
            continue
        }
        $item = Get-Item -LiteralPath $fullPath
        if ($item.Length -le 1024) {
            $failures += "too small ($($item.Length) bytes): $fileName"
        }
    }

    if (@($failures).Count -gt 0) {
        throw ("Screenshot verification failed in ${screenshotsDir}:`n  " + ($failures -join "`n  "))
    }

    $totalPngCount = @(Get-ChildItem -LiteralPath $screenshotsDir -File | Where-Object { $_.Extension -ieq '.png' }).Count
    Write-Host "Screenshots verified: $($expectedPngs.Count) expected PNGs (> 1 KB), $totalPngCount total fresh PNGs in $screenshotsDir"

    if ($Live) {
        $exePath = Invoke-CargoBuildOpenncalayer

        $startedProc = $null
        $tempDataDir = $null
        try {
            $alreadyListening = Test-TcpPortListening -TargetPort $Port
            if ($alreadyListening) {
                Write-Host "==> Port $Port is already listening; probing existing service"
                $response = $null
                $lastError = $null
                for ($attempt = 1; $attempt -le 2; $attempt++) {
                    try {
                        $response = Invoke-LoopbackHttpsGet -TargetPort $Port -RequestPath '/openncalayer/selftest'
                        break
                    }
                    catch {
                        $lastError = $_.Exception.Message
                        if ($attempt -lt 2) {
                            Start-Sleep -Milliseconds 250
                        }
                    }
                }
                if ($null -eq $response) {
                    throw "Existing process listening on 127.0.0.1:$Port failed OpenNCALayer selftest: $lastError"
                }
                Assert-SelftestResponse -Response $response -Context "Existing process listening on 127.0.0.1:$Port"
            }
            else {
                if ($Port -lt 13579 -or $Port -gt 13679) {
                    throw "Port $Port is outside NCALAYERPORT range (13579..13679) supported by openncalayer"
                }
                $tempDataDir = Join-Path ([System.IO.Path]::GetTempPath()) ('oncl-ui-smoke-' + [System.Guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $tempDataDir -Force | Out-Null

                $childEnv = @{
                    'ONCL_DATA_DIR' = $tempDataDir
                    'NCALAYERPORT'  = [string]$Port
                }

                Write-Host "==> Initializing temporary TLS material in $tempDataDir"
                $initProc = Start-ProcessWithEnv `
                    -ExePath $exePath `
                    -Arguments 'tls init' `
                    -EnvironmentOverrides $childEnv `
                    -WorkingDirectory $repoRoot
                try {
                    if (-not $initProc.WaitForExit($TimeoutSeconds * 1000)) {
                        try {
                            $initProc.Kill()
                            [void]$initProc.WaitForExit(5000)
                        }
                        catch {
                            Write-Warning "Failed to kill timed-out tls init process: $($_.Exception.Message)"
                        }
                        throw "openncalayer tls init timed out after ${TimeoutSeconds}s"
                    }
                    if ($initProc.ExitCode -ne 0) {
                        throw "openncalayer tls init failed with exit code $($initProc.ExitCode)"
                    }
                }
                finally {
                    $initProc.Dispose()
                }

                Write-Host "==> Starting temporary openncalayer on 127.0.0.1:$Port (run --no-tray)"
                $startedProc = Start-ProcessWithEnv `
                    -ExePath $exePath `
                    -Arguments 'run --no-tray' `
                    -EnvironmentOverrides $childEnv `
                    -WorkingDirectory $repoRoot

                $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
                $response = $null
                $lastError = $null
                while ((Get-Date) -lt $deadline) {
                    if ($startedProc.HasExited) {
                        throw "Temporary openncalayer exited unexpectedly with code $($startedProc.ExitCode)"
                    }
                    try {
                        $response = Invoke-LoopbackHttpsGet -TargetPort $Port -RequestPath '/openncalayer/selftest'
                        break
                    }
                    catch {
                        $lastError = $_.Exception.Message
                        Start-Sleep -Milliseconds 300
                    }
                }

                if ($null -eq $response) {
                    throw "Timed out after ${TimeoutSeconds}s polling https://127.0.0.1:$Port/openncalayer/selftest (last error: $lastError)"
                }
                Assert-SelftestResponse -Response $response -Context "Temporary openncalayer on 127.0.0.1:$Port"
            }

            Write-Host "Live selftest OK: $($response.StatusLine) ($($response.Body.Length) chars) on https://127.0.0.1:$Port/openncalayer/selftest"
        }
        finally {
            if ($null -ne $startedProc) {
                try {
                    if (-not $startedProc.HasExited) {
                        $startedProc.Kill()
                        [void]$startedProc.WaitForExit(5000)
                    }
                }
                catch {
                    Write-Warning "Failed to terminate temporary openncalayer process: $($_.Exception.Message)"
                }
                finally {
                    $startedProc.Dispose()
                }
            }
            if ($null -ne $tempDataDir -and (Test-Path -LiteralPath $tempDataDir)) {
                $removed = $false
                for ($attempt = 0; $attempt -lt 5; $attempt++) {
                    try {
                        Remove-Item -LiteralPath $tempDataDir -Recurse -Force
                        $removed = $true
                        break
                    }
                    catch {
                        Start-Sleep -Milliseconds 200
                    }
                }
                if (-not $removed) {
                    Write-Warning "Could not fully remove temporary data directory: $tempDataDir"
                }
            }
        }
    }
}
finally {
    Pop-Location
}
