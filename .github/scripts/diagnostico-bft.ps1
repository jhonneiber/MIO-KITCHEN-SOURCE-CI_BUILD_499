$ErrorActionPreference = 'Stop'
trap { Write-Output ('::error::Diagnóstico detenido: ' + ($_.Exception.Message -replace '[\r\n]+', ' ')); exit 1 }
$report = Join-Path $env:GITHUB_WORKSPACE 'diagnostico-bft.txt'
$work = Join-Path $env:RUNNER_TEMP 'bft-diagnostico'
$raw = Join-Path $work 'extraido'
$app = Join-Path $work 'app'
New-Item -ItemType Directory -Path $raw, $app -Force | Out-Null
$installer = Join-Path $env:GITHUB_WORKSPACE 'Bft 1.7 Setup.exe'
$expected = '5f5cd5c3f88a17190a227178b4a07bce5f5cd6288ec7b3257568908a81164b37'
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'El hash del instalador no coincide; análisis cancelado.' }
"Instalador SHA256: $actual" | Set-Content -Path $report -Encoding utf8
$sevenzip = (Get-Command 7z.exe -ErrorAction Stop).Source
& $sevenzip x -y "-o$raw" $installer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "No se pudo extraer el instalador (7z: $LASTEXITCODE)." }

# Installer payload names are Base64-encoded UTF-16LE. Only copy decoded,
# ordinary filenames and directory names, not paths or executables from scripts.
Get-ChildItem -LiteralPath $raw -File -Recurse | ForEach-Object {
    # 7-Zip may map the dummy empty-directory marker to a special character on Windows.
    if ($_.Length -eq 0 -and $_.Name.EndsWith('empty.empty')) { return }
    $relative = $_.FullName.Substring($raw.Length).TrimStart('\', '/')
    $parts = $relative -split '[\\/]'
    $decoded = @()
    foreach ($part in $parts) {
        try { $name = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($part)).TrimEnd([char]0) }
        catch { $name = $part }
        if ($name -notmatch '^[A-Za-z0-9_. -]+$' -or $name -in @('.', '..')) {
            throw "Nombre extraído no admitido: $part"
        }
        $decoded += $name
    }
    $destination = $app
    foreach ($part in $decoded) { $destination = Join-Path $destination $part }
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    Copy-Item -LiteralPath $_.FullName -Destination $destination
}
$exe = Join-Path $app 'BestFlashTool.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'No se encontró BestFlashTool.exe en el paquete.' }
$exeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
if ($exeHash -ne '7766489bd85d793d00c94cfbb74d916d6d4c09b86185bbe9f037972a3e09af03') {
    throw 'El hash de BestFlashTool.exe no coincide; análisis cancelado.'
}
"Aplicación SHA256: $exeHash" | Add-Content $report
# BFT is 32-bit and imports the Visual C++ 2010 runtime. Use the official
# Microsoft installer and check both the package hash and its Authenticode signature.
$redist = Join-Path $work 'vcredist_x86.exe'
Invoke-WebRequest -Uri 'https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x86.exe' -OutFile $redist
$redistHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $redist).Hash.ToUpperInvariant()
if ($redistHash -ne '99DCE3C841CC6028560830F7866C9CE2928C98CF3256892EF8E6CF755147B0D8') { throw 'Hash de Visual C++ 2010 incorrecto.' }
$signature = Get-AuthenticodeSignature -LiteralPath $redist
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'Firma de Visual C++ no válida.' }
$install = Start-Process -FilePath $redist -ArgumentList '/quiet', '/norestart' -Wait -PassThru
if ($install.ExitCode -notin @(0, 1638, 3010)) { throw "Instalación de Visual C++ falló: $($install.ExitCode)" }
"Visual C++ 2010 x86: instalador verificado; código $($install.ExitCode)." | Add-Content $report
'Observación: ejecución sin dispositivos conectados; los resultados no prueban flasheo ni seguridad.' | Add-Content $report
& py -3 -m pip install --disable-pip-version-check 'frida==17.2.17' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'No se pudo instalar la herramienta de traza.' }

# The target is untrusted. It is run only on GitHub's disposable hosted runner;
# strip CI-specific environment variables before starting it. No secrets are used.
$start = [System.Diagnostics.ProcessStartInfo]::new()
$start.FileName = $exe
$start.WorkingDirectory = $app
$start.UseShellExecute = $false
foreach ($key in @($start.EnvironmentVariables.Keys)) {
    if ($key -match '^(GITHUB_|RUNNER_|ACTIONS_|CI$|GH_)') { $start.EnvironmentVariables.Remove($key) }
}
$process = [System.Diagnostics.Process]::new()
$process.StartInfo = $start
$connections = [Collections.Generic.HashSet[string]]::new()
Add-Type -Path (Join-Path $env:GITHUB_WORKSPACE '.github/scripts/MemoryProbe.cs')
Add-Type -Path (Join-Path $env:GITHUB_WORKSPACE '.github/scripts/WindowProbe.cs')
$traceReported = $false
$traceReportAt = [DateTime]::UtcNow.AddSeconds(50)
$windowProbeDone = $false
$observeAfter = [DateTime]::UtcNow.AddSeconds(55)
$afterDismiss = $false
$observeResultAt = [DateTime]::MaxValue
$memoryScanDone = $false
$scanAfter = [DateTime]::UtcNow.AddSeconds(15)
try {
    if (-not $process.Start()) { throw 'No se pudo iniciar el proceso.' }
    "PID de diagnóstico: $($process.Id)" | Add-Content $report
    $traceOutput = Join-Path $work 'trace.txt'
    $traceError = Join-Path $work 'trace-error.txt'
    $traceScript = Join-Path $env:GITHUB_WORKSPACE '.github/scripts/trace-dialog.py'
    $tracer = Start-Process -FilePath 'py' -ArgumentList @('-3', ('"' + $traceScript + '"'), "$($process.Id)") -PassThru -RedirectStandardOutput $traceOutput -RedirectStandardError $traceError -WindowStyle Hidden
    $deadline = [DateTime]::UtcNow.AddSeconds(80)
    while ([DateTime]::UtcNow -lt $deadline -and -not $process.HasExited) {
        $pidText = [string]$process.Id
        foreach ($line in (& netstat.exe -ano -p tcp)) {
            $columns = ($line.Trim() -split '\s+')
            if ($columns.Count -ge 5 -and $columns[0] -eq 'TCP' -and $columns[-1] -eq $pidText -and $columns[3] -ne 'LISTENING') {
                [void]$connections.Add("$($columns[2]) $($columns[3])")
            }
        }
        if (-not $memoryScanDone -and [DateTime]::UtcNow -ge $scanAfter) {
            $memoryScanDone = $true
            $hits = @([MemoryProbe]::Find($process.Id))
            Write-Output ('::notice::Coincidencias del mensaje en memoria: ' + $hits.Count)
            foreach ($hit in $hits) { Write-Output ('::notice::' + $hit); $hit | Add-Content $report }
            # Read only short instruction windows at previously observed network stack frames.
            foreach ($offset in @(0xcf62c, 0x9016a6, 0x913a02, 0x56398e, 0x563875)) {
                $code = [MemoryProbe]::ReadCode($process.Id, [uint32](0x400000 + $offset))
                Write-Output ('::notice::Código red +0x{0:X}: {1}' -f $offset, $code)
            }

            $imageHit = $hits | Where-Object { $_ -match 'UTF16: dirección 0x([0-9A-F]+), región 0x[0-9A-F]+, tipo 0x1000000' } | Select-Object -First 1
            if ($imageHit -and $imageHit -match 'dirección 0x([0-9A-F]+)') {
                $target = [Convert]::ToUInt32($Matches[1], 16)
                $refs = @([MemoryProbe]::FindReferences($process.Id, $target))
                Write-Output ('::notice::Referencias a la cadena en el código: ' + $refs.Count)
                foreach ($reference in $refs) { Write-Output ('::notice::' + $reference); $reference | Add-Content $report }
            }
        }
        if (-not $traceReported -and [DateTime]::UtcNow -ge $traceReportAt) {
            $traceReported = $true
            if (Test-Path $traceOutput) {
                $lines = @(Get-Content $traceOutput)
                if ($lines.Count -eq 0) { Write-Output '::notice::La traza todavía no produjo resultados.' }
                foreach ($traceLine in $lines) {
                    if ($traceLine -match '^(Traza instalada|Traza no disponible:|Falló la instrumentación|Pila al crear diálogo:|Pila de red |Estado HTTP recibido:|Prueba temporal:|Prueba candidato |Prueba función de red:|Excepción Delphi:)') {
                        Write-Output ('::notice::' + $traceLine)
                    }
                }
            }
        }
        if (-not $windowProbeDone -and [DateTime]::UtcNow -ge $observeAfter) {
            $windowProbeDone = $true
            $windowFindings = @([WindowProbe]::Inspect($process.Id, $true))
            foreach ($finding in $windowFindings) { Write-Output ('::notice::Antes de cerrar el error: ' + $finding); $finding | Add-Content $report }
            if ($windowFindings -contains 'Pulsación OK enviada.') { $observeResultAt = [DateTime]::UtcNow.AddSeconds(5) }
        }
        if ($windowProbeDone -and -not $afterDismiss -and [DateTime]::UtcNow -ge $observeResultAt) {
            $afterDismiss = $true
            foreach ($finding in @([WindowProbe]::Inspect($process.Id, $false))) { Write-Output ('::notice::Después de cerrar el error: ' + $finding); $finding | Add-Content $report }
        }
        Start-Sleep -Milliseconds 500
        $process.Refresh()
    }
    if ($process.HasExited) {
        "El proceso terminó con código: $($process.ExitCode)" | Add-Content $report
        Write-Output ("::notice::BFT terminó con código: $($process.ExitCode)")
    } else {
        'El proceso seguía abierto al finalizar el periodo de observación.' | Add-Content $report
        Write-Output '::notice::BFT seguía abierto al finalizar la observación.'
    }
    if ($tracer -and -not $tracer.HasExited) { Stop-Process -Id $tracer.Id -Force -ErrorAction SilentlyContinue }
    if (Test-Path $traceOutput) {
        foreach ($traceLine in Get-Content $traceOutput) {
            if ($traceLine -match '^(Traza instalada|Traza no disponible:|Falló la instrumentación|Pila al crear diálogo:|Pila de red |Estado HTTP recibido:|Prueba temporal:|Prueba candidato |Prueba función de red:|Excepción Delphi:)') {
                Write-Output ('::notice::' + $traceLine)
                $traceLine | Add-Content $report
            }
        }
    }
    'Conexiones TCP remotas observadas (dirección:puerto y estado):' | Add-Content $report
    if ($connections.Count -eq 0) { 'Ninguna observada; esto no demuestra que no haya intentos o tráfico UDP.' | Add-Content $report }
    else { $connections | Sort-Object | Add-Content $report }
    Write-Output ('::notice::Diagnóstico completado. Conexiones TCP remotas observadas: ' + $connections.Count)
    foreach ($remote in $connections) {
        if ($remote -notmatch '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.|\[::1\])') {
            Write-Output ('::notice::Conexión remota de BFT: ' + $remote)
        }
    }
} finally {
    if ($process.Id -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    $process.Dispose()
}
