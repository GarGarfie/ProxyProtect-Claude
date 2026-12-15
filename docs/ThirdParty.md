# Third-party components

This Windows release includes software from independent projects. The package contains the third-party notices in app/licenses and the engine license in engine/LICENSE. ProxyProtect-Claude is independent of Anthropic and the proxy client projects.

| Component | Role | Upstream source and notices |
| --- | --- | --- |
| sing-box 1.14.9 | Separate unmodified Windows AMD64 executable, read through stdin | [Release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9), [source at the pinned tag](https://github.com/SagerNet/sing-box/tree/v1.14.9), [license](https://github.com/SagerNet/sing-box/blob/v1.14.9/LICENSE). The archive notice is retained as engine/LICENSE |
| .NET 10 and Windows Desktop | Self-contained Windows runtime | [Runtime](https://github.com/dotnet/runtime), [WPF](https://github.com/dotnet/wpf), [Windows Forms](https://github.com/dotnet/winforms). Runtime notices accompany the binaries |
| Microsoft.Data.Sqlite | Local event history | [Source](https://github.com/dotnet/efcore), [SQLite](https://www.sqlite.org/copyright.html) |
| SQLitePCLRaw | Native SQLite provider | [Source and notices](https://github.com/ericsink/SQLitePCL.raw) |
| YamlDotNet 18.1.1 | Reading YAML configurations | [Source and notices](https://github.com/aaubry/YamlDotNet) |

The upstream engine runs as a separate process. Build.ps1 verifies the archive and executable SHA-256 digests before packaging. The executable is not stored in the source tree. [Download the sing-box 1.14.9 source archive](https://github.com/SagerNet/sing-box/archive/45705f2fd5aaece9b64ee55802b5ec04e658c6a0.zip) or [browse the pinned revision](https://github.com/SagerNet/sing-box/tree/45705f2fd5aaece9b64ee55802b5ec04e658c6a0).
