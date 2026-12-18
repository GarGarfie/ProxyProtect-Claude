# Microsoft Store 版 Claude Desktop 保护补丁

本地源码修改基于 [ProxyProtect-Claude v1.2.1](https://github.com/GarGarfie/ProxyProtect-Claude/tree/b81211c)。上游已发布的 v1.2.1 安装程序不含此补丁。请在测试环境中用补丁源码同时构建服务和客户端。

## 规则行为

- 服务处于保护状态时，官网包族 `Claude_pzs8sxrjxfjjc` 和商店包族 `AnthropicPBC.Claude_fnn82j28hfe8t` 各自生成 IPv4、IPv6 出站连接和入站接收阻断规则。即使暂未发现主程序，也会生成这两组包 SID 规则。
- 完全信任的桌面进程未必携带可匹配的包 SID。服务还会为识别到的主程序及包内辅助程序添加路径阻断。开启开机保护时，开机规则仅使用已识别的可执行文件路径。
- 自动选择优先官网 MSIX，同一渠道内按版本排序。默认签名模式下，仅当前通过核验的主程序在代理探测成功后可连接指定的本地 TCP 代理端口。未选中的版本、旧版本以及包内辅助程序不获得桌面放行规则。Claude Code 仍按独立策略管理。
- 商店版启动时从对应 AppxManifest.xml 中读取与主程序匹配的唯一 Application Id。注册信息改变、匹配不唯一或清单不符合预期时停止启动。保留上游的签名核验和手动核验模式。

## 适用范围

仅针对 Windows x64，预期路径为系统 Program Files 下的
`WindowsApps\AnthropicPBC.Claude_<四段版本>_x64__fnn82j28hfe8t\app\Claude.exe`。
其他磁盘、不同目录结构、不同应用入口或签名未经验证。多用户环境中服务扫描到的目录可能与当前用户注册的包不一致，此时客户端应暂停，需核对安装状态。识别到 Cowork 服务不代表虚拟机、云端任务或外部进程的流量受保护。

## 编译和测试

完整源码包已含改动。若要单独应用补丁，请将补丁放在干净的 b81211c 检出目录的上级目录，在检出目录中执行以下命令。

```powershell
git apply --check ..\StoreDesktop.patch
git apply ..\StoreDesktop.patch
```

在 Windows x64、.NET 10 SDK 环境中，从源码根目录运行以下命令。安装脚本测试使用模拟包信息，不安装服务。

```powershell
dotnet build ProxyProtect-Claude.slnx -c Release
dotnet run --project tests/Tests.csproj -c Release --no-build
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\tests\StoreInstaller.ps1
```

打包可使用上游 Build.ps1 的 -SkipInstaller 参数。该脚本会下载并核对指定版本的 sing-box。不要用单个修改过的 DLL 覆盖运行中的服务。

## 验证边界

测试使用 Windows API 生成包 SID、读取临时文件的 WFP 应用标识，使用模拟目录和清单验证渠道选择、版本更新、辅助程序识别以及规则内容。未安装商店版，未向本机 WFP 写入规则，未验证实际商店版签名、启动和网络行为。

在隔离的 Windows 测试机上，应分别验证仅官网版、仅商店版、双版本共存三种安装状态。核对当前用户注册的包名、安装路径、清单入口及签名。确认保护服务实际加载两组包规则及主辅程序路径规则。用受控的本地测试流量核对正常代理、代理不可用、版本更新和开启开机保护后重启的情况。核对应用连接记录与 Windows 过滤日志，确认未选中版本保持阻断。不要仅凭界面状态判断实际流量。
