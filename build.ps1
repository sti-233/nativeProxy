# 构建 release 版本，产物复制到 build\。
#
# 关掉构建脚本的调试信息：本机 MSVC 编译 ring 的 C 代码时，
# cc-rs 传的 -Z7 -Brepro 会让 cl.exe 报 D8050（c1.dll 读不到命令行）。
# 这是环境问题，关掉 debuginfo 就绕过去了。
#
# 用法：
#   .\build.ps1             默认：CA 从 cert/ 编进 exe（单文件）
#   .\build.ps1 -NoEmbedCa  不内嵌，运行时从 cert/ 读
#
# 产物：build\proxy.exe、build\dns.exe
param(
    [switch]$NoEmbedCa
)

$ErrorActionPreference = "Stop"
$env:CARGO_PROFILE_DEV_DEBUG = "0"
$env:CARGO_PROFILE_TEST_DEBUG = "0"

Push-Location $PSScriptRoot
try {
    $cargoArgs = @("build", "--release")
    if ($NoEmbedCa) {
        $cargoArgs += "--no-default-features"
        Write-Host "运行时读 cert/ 模式（不内嵌）" -ForegroundColor Cyan
    }

    # cargo 会往 stderr 写 warning（比如「CA 已内嵌」），
    # 而 $ErrorActionPreference="Stop" 会把 native 命令的 stderr 当成
    # NativeCommandError 直接中断脚本。这里只对 cargo 调用临时放宽，
    # 成败靠 $LASTEXITCODE 判断。
    $ErrorActionPreference = "Continue"
    & cargo @cargoArgs
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -ne 0) { throw "构建失败（cargo 退出码 $code）" }

    # cargo 的产物固定在 target\release\，这里复制到 build\ 作为交付目录
    $outDir = Join-Path $PSScriptRoot "build"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $exes = Get-ChildItem "target\release\*.exe"
    if (-not $exes) { throw "target\release 下没有 exe" }

    $copied = foreach ($exe in $exes) {
        $dest = Join-Path $outDir $exe.Name
        Copy-Item $exe.FullName $dest -Force
        # 复制后再读大小，确认真的落盘了
        Get-Item $dest
    }

    Write-Host ""
    Write-Host "产物已复制到 build\：" -ForegroundColor Green
    $copied | ForEach-Object {
        "  {0,-14} {1,8:N2} MB" -f $_.Name, ($_.Length / 1MB)
    }

    if (-not $NoEmbedCa) {
        Write-Host ""
        Write-Host "CA 已内嵌：exe 可单独拷走运行，不需要 cert/ 目录。" -ForegroundColor Green
        Write-Host "注意：这个 exe 自带 CA 私钥，拿到它的人可以伪造任意网站证书。" -ForegroundColor Yellow
    }
}
finally {
    Pop-Location
}
