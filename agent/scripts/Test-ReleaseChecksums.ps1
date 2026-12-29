# Tests Assert-ReleaseChecksum, as each Windows install script defines it,
# against a local file server: a good MSI passes, and a tampered one, a missing
# or incomplete SHA256SUMS and a bad or missing release signature are refused.
# cosign is a stand-in script; nothing is installed. CI runs it on Windows.
$ErrorActionPreference = 'Stop'

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('openidx-test-' + [guid]::NewGuid())
$www = Join-Path $tmp 'www'
New-Item -ItemType Directory -Path $www, "$tmp\ok", "$tmp\bad" | Out-Null
'exit 0' | Set-Content "$tmp\ok\cosign.ps1"
'exit 1' | Set-Content "$tmp\bad\cosign.ps1"

$probe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
$server = Start-Process python -PassThru -NoNewWindow -ArgumentList `
  '-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', "`"$www`""
$url = "http://127.0.0.1:$port/OpenIDX-1.2.3.msi"

function Publish-Release {
  Remove-Item "$www\*" -Force -ErrorAction SilentlyContinue
  'the msi' | Set-Content "$www\OpenIDX-1.2.3.msi"
  Copy-Item "$www\OpenIDX-1.2.3.msi" "$tmp\downloaded.msi" -Force
  $sha = (Get-FileHash "$tmp\downloaded.msi" -Algorithm SHA256).Hash.ToLower()
  "$sha  OpenIDX-1.2.3.msi" | Set-Content "$www\SHA256SUMS"
  'sig' | Set-Content "$www\SHA256SUMS.sig"
  'pem' | Set-Content "$www\SHA256SUMS.pem"
}

$failed = 0
# $want is '' for a pass, else text the refusal must hold. $cosign is the
# directory of the stand-in, or '' for a machine without cosign.
function Test-Case($name, $want, $cosign, [switch]$Unsigned) {
  $saved = $env:PATH
  $env:PATH = "$env:SystemRoot\System32"
  if ($cosign) { $env:PATH = "$tmp\$cosign;$env:PATH" }
  $got = ''
  try {
    Assert-ReleaseChecksum -File "$tmp\downloaded.msi" -Url $url -Web @{ UseBasicParsing = $true } -UnsignedChecksums:$Unsigned
  } catch { $got = [string]$_ }
  finally { $env:PATH = $saved }
  if (($want -eq '' -and $got -eq '') -or ($want -ne '' -and $got.Contains($want))) {
    Write-Host "  ok   $name"
  } else {
    Write-Host "  FAIL ${name}: got '$got', wanted '$want'"
    $script:failed++
  }
}

try {
  for ($i = 0; $i -lt 50; $i++) {
    try { Invoke-WebRequest "http://127.0.0.1:$port/" -UseBasicParsing | Out-Null; break } catch { Start-Sleep -Milliseconds 200 }
  }
  foreach ($script in 'Install-OpenIDXAgent.ps1', 'trust-and-install-openidx-agent.ps1') {
    Write-Host $script
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $script), [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-ReleaseChecksum' }, $true)
    if (-not $fn) { throw "$script defines no Assert-ReleaseChecksum" }
    . ([scriptblock]::Create($fn.Extent.Text))

    Publish-Release
    Test-Case 'good MSI, no cosign' '' ''
    Test-Case 'good MSI, good signature' '' 'ok'
    Test-Case 'bad signature' 'does not verify' 'bad'
    Test-Case 'own checksums, said so' '' 'bad' -Unsigned

    Publish-Release; Add-Content "$tmp\downloaded.msi" 'changed'
    Test-Case 'tampered MSI' 'does not match SHA256SUMS' ''

    Publish-Release; Remove-Item "$www\SHA256SUMS"
    Test-Case 'no SHA256SUMS' 'Cannot fetch' ''

    Publish-Release; "$('0' * 64)  other.msi" | Set-Content "$www\SHA256SUMS"
    Test-Case 'SHA256SUMS does not list the MSI' 'does not list' ''

    Publish-Release; Remove-Item "$www\SHA256SUMS.sig"
    Test-Case 'no signature, cosign present' 'cannot be fetched' 'ok'
  }
} finally {
  Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
if ($failed) { throw "$failed case(s) failed" }
Write-Host 'Test-ReleaseChecksums: ok'
# The stand-in's last exit code (1, for the bad signature) is not this test's.
exit 0
