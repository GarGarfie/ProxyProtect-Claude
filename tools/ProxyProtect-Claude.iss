#ifndef AppVersion
  #define AppVersion "1.3.1"
#endif
#ifndef SourceDir
  #define SourceDir "..\artifacts\ProxyProtect-Claude-" + AppVersion + "-win-x64"
#endif
#ifndef OutputDir
  #define OutputDir "..\artifacts"
#endif
#ifndef OutputBase
  #define OutputBase "ProxyProtect-Claude-Setup-" + AppVersion + "-win-x64"
#endif

[Setup]
AppId={{7E8B64A1-5F2C-4E19-9D7A-4A9E2B6C10F3}
AppName=ProxyProtect-Claude
AppVersion={#AppVersion}
AppVerName=ProxyProtect-Claude {#AppVersion}
AppPublisher=GarGarfie
AppPublisherURL=https://github.com/GarGarfie/ProxyProtect-Claude
AppSupportURL=https://github.com/GarGarfie/ProxyProtect-Claude/issues
AppUpdatesURL=https://github.com/GarGarfie/ProxyProtect-Claude/releases
DefaultDirName={code:DefaultInstallDir}
UsePreviousAppDir=no
CreateAppDir=yes
DisableDirPage=no
AllowRootDirectory=no
AllowUNCPath=no
AllowNetworkDrive=no
DirExistsWarning=no
DisableProgramGroupPage=yes
DisableReadyMemo=no
LicenseFile=..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBase}
SetupIconFile=..\src\Desktop\RouteProtect.ico
UninstallDisplayName=ProxyProtect-Claude
UninstallDisplayIcon={app}\app\ProxyProtect-Claude.exe
UninstallFilesDir={commonappdata}\ProxyProtect-Claude\Setup
CreateUninstallRegKey=not IsInstallFailed
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.18362
PrivilegesRequired=admin
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimplified"; MessagesFile: "Languages\ChineseSimplified.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.InstallingGuard=Installing ProxyProtect-Claude guard service and WFP rules...
chinesesimplified.InstallingGuard=正在安装 ProxyProtect-Claude 保护服务与 WFP 规则...
russian.InstallingGuard=Установка службы защиты ProxyProtect-Claude и правил WFP...

english.InstallFailedPrefix=ProxyProtect-Claude installation failed:
chinesesimplified.InstallFailedPrefix=ProxyProtect-Claude 安装失败：
russian.InstallFailedPrefix=Ошибка установки ProxyProtect-Claude:

english.InstallFailedHeading=ProxyProtect-Claude Setup Did Not Complete
chinesesimplified.InstallFailedHeading=ProxyProtect-Claude 安装未完成
russian.InstallFailedHeading=Установка ProxyProtect-Claude не завершена

english.ClaudeRunningError=Claude Desktop (or Claude Code) is currently running. Please quit Claude completely and run Setup again.
chinesesimplified.ClaudeRunningError=检测到 Claude 正在运行。请先完全退出 Claude Desktop / Claude Code 后，再重新运行安装程序。
russian.ClaudeRunningError=Обнаружен запущенный процесс Claude. Полностью закройте Claude Desktop / Claude Code и запустите установщик снова.

english.UninstallFailedPrefix=ProxyProtect-Claude uninstallation could not complete:
chinesesimplified.UninstallFailedPrefix=ProxyProtect-Claude 卸载未能完成：
russian.UninstallFailedPrefix=Не удалось завершить удаление ProxyProtect-Claude:

english.DirectoryError=Choose a new, dedicated folder on a local fixed drive, such as D:\ProxyProtect-Claude. Only administrators and SYSTEM may modify the installed files.
chinesesimplified.DirectoryError=请在本地固定磁盘上选择新的专用目录，例如 D:\ProxyProtect-Claude。安装文件应仅允许管理员和系统修改。
russian.DirectoryError=Выберите отдельную новую папку на локальном диске, например D:\ProxyProtect-Claude. Изменять файлы программы должны только администраторы и система.

[Dirs]
Name: "{commonappdata}\ProxyProtect-Claude"; Permissions: admins-full system-full users-readexec
Name: "{commonappdata}\ProxyProtect-Claude\Setup"; Permissions: admins-full system-full users-readexec

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "ProxyProtect-Claude.Common.ps1"; DestName: "CheckDestination.ps1"; Flags: dontcopy
Source: "{#SourceDir}\*"; DestDir: "{tmp}\payload"; Flags: ignoreversion recursesubdirs createallsubdirs deleteafterinstall
Source: "Setup-Invoke.ps1"; DestDir: "{tmp}\payload"; Flags: ignoreversion deleteafterinstall; AfterInstall: RunSetupInvoke

[Icons]
Name: "{autodesktop}\ProxyProtect-Claude"; Filename: "{app}\app\ProxyProtect-Claude.exe"; WorkingDir: "{app}\app"; Tasks: desktopicon; Check: not IsInstallFailed

[Run]
Filename: "{app}\app\ProxyProtect-Claude.exe"; Description: "{cm:LaunchProgram,ProxyProtect-Claude}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: not IsInstallFailed

[UninstallDelete]
Type: dirifempty; Name: "{commonappdata}\ProxyProtect-Claude\Setup"
Type: dirifempty; Name: "{commonappdata}\ProxyProtect-Claude"

[Code]
var
  InstallFailed: Boolean;
  InstallError: string;
  FreshSetupDirectory, FreshDataDirectory: Boolean;

const
  ProductUninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7E8B64A1-5F2C-4E19-9D7A-4A9E2B6C10F3}_is1';

function SetupFileAttributes(const FileName: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function RegisteredInstallDir: string;
var
  ImagePath, Suffix: string;
begin
  Result := '';
  if not RegQueryStringValue(HKLM64, 'SYSTEM\CurrentControlSet\Services\ProxyProtectClaude',
      'ImagePath', ImagePath) then Exit;
  Suffix := '\service\ProxyProtect.Service.exe"';
  if (Copy(ImagePath, 1, 1) = '"') and (Length(ImagePath) > Length(Suffix) + 4) and
     (CompareText(Copy(ImagePath, Length(ImagePath) - Length(Suffix) + 1, MaxInt), Suffix) = 0) then
    Result := Copy(ImagePath, 2, Length(ImagePath) - Length(Suffix) - 1);
end;

function DefaultInstallDir(Param: string): string;
begin
  Result := RegisteredInstallDir;
  if Result = '' then
    Result := ExpandConstant('{autopf}\ProxyProtect-Claude');
end;

function IsInstallFailed: Boolean;
begin
  Result := InstallFailed;
end;

function CleanErrorLine(const RawLine: string): string;
var
  S: string;
  P: Integer;
begin
  S := Trim(RawLine);
  P := Pos('] ERROR: ', S);
  if (P > 0) and (Copy(S, 1, 1) = '[') then
    S := Trim(Copy(S, P + Length('] ERROR: '), MaxInt))
  else if (Copy(S, 1, 1) = '[') then
  begin
    P := Pos('] ', S);
    if (P > 0) and (P <= 24) then
      S := Trim(Copy(S, P + 2, MaxInt));
  end;
  Result := S;
end;

function ReadErrorTail(const FileName: string): string;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  if not FileExists(FileName) then Exit;
  if LoadStringsFromFile(FileName, Lines) then
  begin
    for I := GetArrayLength(Lines) - 1 downto 0 do
    begin
      if Trim(Lines[I]) <> '' then
      begin
        Result := CleanErrorLine(Lines[I]);
        Exit;
      end;
    end;
  end;
end;

function IsClaudeRunning: Boolean;
var
  PsExe, Params: string;
  ResultCode: Integer;
begin
  Result := False;
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Params := '-NoProfile -ExecutionPolicy Bypass -Command "if (Get-Process -Name ''Claude'' -ErrorAction SilentlyContinue) { exit 42 }"';
  if Exec(PsExe, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := (ResultCode = 42);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  ScriptPath, LogPath, Params: string;
  ResultCode: Integer;
begin
  Result := '';
  { An incomplete swap may temporarily have no install.json. Never infer
    ownership of an existing uninstaller from a later missing marker. }
  FreshDataDirectory := not DirExists(ExpandConstant('{commonappdata}\ProxyProtect-Claude'));
  FreshSetupDirectory :=
    (not RegKeyExists(HKLM64, ProductUninstallKey)) and
    (not RegKeyExists(HKLM32, ProductUninstallKey)) and
    (not RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\ProxyProtectClaude')) and
    (not DirExists(ExpandConstant('{commonappdata}\ProxyProtect-Claude\Setup'))) and
    (not FileExists(ExpandConstant('{app}\install.json'))) and
    (not FileExists(DefaultInstallDir('') + '\install.json'));
  if IsClaudeRunning then
  begin
    Result := ExpandConstant('{cm:ClaudeRunningError}');
    Exit;
  end;

  { Validate and secure the destination before Inno creates directories or removes old files. }
  ScriptPath := ExpandConstant('{tmp}\CheckDestination.ps1');
  LogPath := ExpandConstant('{tmp}\destination.log');
  if not FileExists(ScriptPath) then ExtractTemporaryFile('CheckDestination.ps1');
  DeleteFile(LogPath);
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
    '" -PrepareDirectory "' + ExpandConstant('{app}') + '" -ValidationLog "' + LogPath + '"';
  if (not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Params,
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    Result := ExpandConstant('{cm:DirectoryError}') + #13#10 + ReadErrorTail(LogPath);
end;

procedure RunSetupInvoke;
var
  PsExe, ScriptPath, LogPath, Params, ErrDetail: string;
  ResultCode: Integer;
begin
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  ScriptPath := ExpandConstant('{tmp}\payload\Setup-Invoke.ps1');
  LogPath := ExpandConstant('{tmp}\setup-install.log');
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath +
    '" -LogPath "' + LogPath + '" -InstallDir "' + ExpandConstant('{app}') + '"';

  WizardForm.StatusLabel.Caption := ExpandConstant('{cm:InstallingGuard}');
  if not Exec(PsExe, Params, ExpandConstant('{tmp}\payload'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    InstallFailed := True;
    InstallError := 'Failed to launch Windows PowerShell 5.1 (' + SysErrorMessage(ResultCode) + ').';
  end
  else if ResultCode <> 0 then
  begin
    ErrDetail := ReadErrorTail(LogPath);
    if ErrDetail = '' then
      ErrDetail := 'Install script exited with code ' + IntToStr(ResultCode) + '.';
    InstallFailed := True;
    InstallError := ErrDetail;
  end;

  if InstallFailed and (not WizardSilent) then
    MsgBox(ExpandConstant('{cm:InstallFailedPrefix}') + #13#10 + #13#10 + InstallError, mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  SetupDir, ParentDir, Uninstaller: string;
begin
  if (CurStep <> ssDone) or (not InstallFailed) or (not FreshSetupDirectory) then Exit;
  if RegKeyExists(HKLM64, ProductUninstallKey) or RegKeyExists(HKLM32, ProductUninstallKey) or
     RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\ProxyProtectClaude') or
     FileExists(ExpandConstant('{app}\install.json')) or
     FileExists(DefaultInstallDir('') + '\install.json') then Exit;
  ParentDir := ExpandConstant('{commonappdata}\ProxyProtect-Claude');
  SetupDir := ParentDir + '\Setup';
  { Fail closed for a missing folder or reparse point. No wildcard cleanup. }
  if ((SetupFileAttributes(ParentDir) and $400) <> 0) or
     ((SetupFileAttributes(SetupDir) and $400) <> 0) then Exit;
  Uninstaller := ExpandConstant('{uninstallexe}');
  if CompareText(Uninstaller, SetupDir + '\unins000.exe') <> 0 then Exit;
  DeleteFile(Uninstaller);
  DeleteFile(ChangeFileExt(Uninstaller, '.dat'));
  DeleteFile(ChangeFileExt(Uninstaller, '.msg'));
  RemoveDir(SetupDir);
  if FreshDataDirectory then RemoveDir(ParentDir);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and InstallFailed then
  begin
    WizardForm.FinishedHeadingLabel.Caption := ExpandConstant('{cm:InstallFailedHeading}');
    WizardForm.FinishedLabel.Caption := ExpandConstant('{cm:InstallFailedPrefix}') + #13#10 + #13#10 + InstallError;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if InstallFailed then
    Result := 1
  else
    Result := 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  PsExe, Params, LogPath, ErrDetail: string;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
    LogPath := ExpandConstant('{tmp}\setup-uninstall.log');
    { Ignore a stale uninstall entry after manual removal. Never run a script from a reused folder. }
    if RegisteredInstallDir = '' then
    begin
      if not FileExists(ExpandConstant('{app}\install.json')) then Exit;
      if not UninstallSilent then
        MsgBox(ExpandConstant('{cm:UninstallFailedPrefix}') + #13#10 +
          'Cannot verify the installed service path.', mbError, MB_OK);
      Abort;
    end;
    Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + RegisteredInstallDir +
      '\Uninstall.ps1" -FromSetup -LogPath "' + LogPath + '"';

    if (not Exec(PsExe, Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    begin
      ErrDetail := ReadErrorTail(LogPath);
      if ErrDetail = '' then
        ErrDetail := 'Uninstall script failed with exit code ' + IntToStr(ResultCode) + '.';
      if not UninstallSilent then
        MsgBox(ExpandConstant('{cm:UninstallFailedPrefix}') + #13#10 + ErrDetail, mbError, MB_OK);
      Abort;
    end;
  end;
end;
