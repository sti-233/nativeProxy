# 跑全部测试。
#
# 和 build.ps1 一样需要关掉构建脚本的 debuginfo，否则 ring 的 C 代码编译失败。
#
# 用法：
#   .\test.ps1              跑全部
#   .\test.ps1 cert         只跑名字里带 cert 的
param(
    [string]$Filter
)

$ErrorActionPreference = "Stop"
$env:CARGO_PROFILE_DEV_DEBUG = "0"
$env:CARGO_PROFILE_TEST_DEBUG = "0"

Push-Location $PSScriptRoot
try {
    $cargoArgs = @("test", "--", "--nocapture")
    if ($Filter) { $cargoArgs += $Filter }

    # cargo 会往 stderr 写 warning（比如「CA 已内嵌」），
    # 而 $ErrorActionPreference="Stop" 会把 native 命令的 stderr 当成
    # NativeCommandError 直接中断脚本。这里只对 cargo 调用临时放宽，
    # 成败靠 $LASTEXITCODE 判断。
    $ErrorActionPreference = "Continue"
    & cargo @cargoArgs
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -ne 0) { throw "测试失败（cargo 退出码 $code）" }
}
finally {
    Pop-Location
}
