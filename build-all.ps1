# Full build matrix for the PR verification — mirrors .github/workflows/build.yml
# 6 images (net2/net4 x i386/x86_64/aarch64) x 4 passes (release dll/exe + debug dll/exe)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$msbuild = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe | Select-Object -First 1
if (!$msbuild) { throw "MSBuild not found via vswhere" }
Write-Host "MSBuild: $msbuild"

New-Item -ItemType Directory -Force dist, dist-debug | Out-Null
$sides  = @(@('net2','v2.0'), @('net4','v4.0'))
$arches = @(@('i386','x86'), @('x86_64','x64'), @('aarch64','ARM64'))
foreach ($s in $sides) {
    $pkg = Get-ChildItem refasms -Directory -Filter "Microsoft.NetFramework.ReferenceAssemblies.$($s[0])0*" | Select-Object -First 1
    if (!$pkg) { throw "refasm package not found for $($s[0])" }
    $targets = (Get-ChildItem "$($pkg.FullName)\build" -Filter '*.targets' | Select-Object -First 1).FullName
    foreach ($a in $arches) {
        & $msbuild csharp-agent.csproj -restore -p:Configuration=Release -p:Platform=$($a[1]) -p:TargetFrameworkVersion=$($s[1]) -nologo -verbosity:minimal "-p:CustomAfterMicrosoftCommonTargets=$targets"
        if ($LASTEXITCODE -ne 0) { throw "plain dll failed: $($s[0]) $($a[0])" }
        Copy-Item "bin\$($a[1])\Release\csharp-agent.dll" "dist\csharp-agent-$($s[0])-$($a[0]).dll" -Force

        & $msbuild csharp-agent.csproj -p:Configuration=Release -p:Platform=$($a[1]) -p:TargetFrameworkVersion=$($s[1]) -p:OutputType=exe "-p:OutputPath=bin\$($a[1])\Release-exe\" -nologo -verbosity:minimal "-p:CustomAfterMicrosoftCommonTargets=$targets"
        if ($LASTEXITCODE -ne 0) { throw "exe failed: $($s[0]) $($a[0])" }
        Copy-Item "bin\$($a[1])\Release-exe\csharp-agent.exe" "dist\csharp-agent-$($s[0])-$($a[0]).exe" -Force

        & $msbuild csharp-agent.csproj -p:Configuration=Debug -p:Platform=$($a[1]) -p:TargetFrameworkVersion=$($s[1]) "-p:OutputPath=bin\$($a[1])\Debug-dist\" -nologo -verbosity:minimal "-p:CustomAfterMicrosoftCommonTargets=$targets"
        if ($LASTEXITCODE -ne 0) { throw "debug dll failed: $($s[0]) $($a[0])" }
        Copy-Item "bin\$($a[1])\Debug-dist\csharp-agent.dll" "dist-debug\csharp-agent-$($s[0])-$($a[0]).dll" -Force

        & $msbuild csharp-agent.csproj -p:Configuration=Debug -p:Platform=$($a[1]) -p:TargetFrameworkVersion=$($s[1]) -p:OutputType=exe "-p:OutputPath=bin\$($a[1])\Debug-dist-exe\" -nologo -verbosity:minimal "-p:CustomAfterMicrosoftCommonTargets=$targets"
        if ($LASTEXITCODE -ne 0) { throw "debug exe failed: $($s[0]) $($a[0])" }
        Copy-Item "bin\$($a[1])\Debug-dist-exe\csharp-agent.exe" "dist-debug\csharp-agent-$($s[0])-$($a[0]).exe" -Force

        Write-Host "=== done image $($s[0])-$($a[0])"
    }
}
Write-Host "=== ALL 6 IMAGES x 4 PASSES DONE ==="
Get-ChildItem dist, dist-debug | Format-Table Name, Length
