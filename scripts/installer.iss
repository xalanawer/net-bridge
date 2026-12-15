; NetBridge Windows Installer Script (Inno Setup 6)
; Bundles NetBridge along with SHA-256-verified official wintun.dll and
; LICENSE-wintun.txt staged at build time (sing-box is downloaded on demand).

#ifndef AppVersion
  #define AppVersion "0.2.7"
#endif
#ifndef AppFileVersion
  #define AppFileVersion "0.2.7.0"
#endif
#ifndef DistDir
  #define DistDir "..\dist"
#endif
#ifndef AnyUIDir
  #error "AnyUIDir must be defined via /DAnyUIDir=<path> so Apache-2.0 LICENSE and NOTICE are bundled."
#endif
#if AnyUIDir == ""
  #error "AnyUIDir must not be empty."
#endif
#ifndef WintunDir
  #error "WintunDir must be defined via /DWintunDir=<path> so official wintun.dll and LICENSE-wintun.txt are bundled."
#endif
#if WintunDir == ""
  #error "WintunDir must not be empty."
#endif

[Setup]
AppId={{8E9D5B2A-6C1F-4F4E-9A3B-2C7D1E8F4A62}
AppName=NetBridge
AppVersion={#AppVersion}
AppVerName=NetBridge {#AppVersion}
VersionInfoVersion={#AppFileVersion}
VersionInfoProductVersion={#AppFileVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoCompany=NetBridge Contributors
VersionInfoDescription=NetBridge Setup
AppPublisher=NetBridge Contributors
AppPublisherURL=https://github.com/xalanawer/net-bridge
AppSupportURL=https://github.com/xalanawer/net-bridge/issues
AppMutex=Local\NetBridge.Desktop
DefaultDirName={autopf}\NetBridge
DefaultGroupName=NetBridge
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\ui\utils\icon.ico
UninstallDisplayIcon={app}\NetBridge.exe
OutputDir={#DistDir}
OutputBaseFilename=NetBridge-{#AppVersion}-win-x64-setup
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.RemoveUserDataPrompt=Do you also want to delete saved NetBridge profiles, access keys, and downloaded components in %LOCALAPPDATA%\NetBridge?
russian.RemoveUserDataPrompt=Удалить также сохранённые профили NetBridge, ключи доступа и загруженные компоненты из %LOCALAPPDATA%\NetBridge?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#DistDir}\NetBridge.exe"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "..\UpdateNetBridgeDomains.bat"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "..\client.example.json"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "..\docs\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "{#AnyUIDir}\LICENSE"; DestDir: "{app}\licenses\anyui"; Flags: ignoreversion notimestamp
Source: "{#AnyUIDir}\NOTICE"; DestDir: "{app}\licenses\anyui"; Flags: ignoreversion notimestamp
Source: "{#WintunDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "{#WintunDir}\LICENSE-wintun.txt"; DestDir: "{app}"; Flags: ignoreversion notimestamp

[Icons]
Name: "{autoprograms}\NetBridge"; Filename: "{app}\NetBridge.exe"
Name: "{autodesktop}\NetBridge"; Filename: "{app}\NetBridge.exe"; Tasks: desktopicon

[Registry]
; Clean up per-user Windows startup entry and preferences on uninstall without creating keys during install.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "NetBridge"; Flags: uninsdeletevalue dontcreatekey
Root: HKCU; Subkey: "Software\NetBridge"; Flags: uninsdeletekey dontcreatekey

[UninstallRun]
; Restore WinINet proxy, NRPT legacy DNS rules (if any), and clean ProgramData runtime state before files are removed.
Filename: "{app}\NetBridge.exe"; Parameters: "--uninstall-cleanup --quiet"; Flags: runhidden waituntilterminated; RunOnceId: "NetBridgeUninstallCleanup"

[Run]
Filename: "{app}\NetBridge.exe"; Description: "{cm:LaunchProgram,NetBridge}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
function RegisterWindowMessageW(lpString: string): UINT;
  external 'RegisterWindowMessageW@user32.dll stdcall';
function FindWindowW(lpClassName, lpWindowName: string): HWND;
  external 'FindWindowW@user32.dll stdcall';
function PostMessageW(hWnd: HWND; Msg: UINT; wParam, lParam: Longint): BOOL;
  external 'PostMessageW@user32.dll stdcall';
function OpenMutexW(dwDesiredAccess: DWORD; bInheritHandle: BOOL; lpName: string): THandle;
  external 'OpenMutexW@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

function IsDesktopMutexAlive: Boolean;
var
  H: THandle;
begin
  { SYNCHRONIZE = $00100000 }
  H := OpenMutexW($00100000, False, 'Local\NetBridge.Desktop');
  if H <> 0 then
  begin
    CloseHandle(H);
    Result := True;
  end
  else
    Result := False;
end;

procedure SignalRunningNetBridgeToQuit;
var
  MsgID: UINT;
  Wnd: HWND;
  Retries: Integer;
begin
  MsgID := RegisterWindowMessageW('NetBridge.Quit');
  if MsgID <> 0 then
  begin
    Wnd := FindWindowW('AnyUIMainWindowClass', 'NetBridge');
    if Wnd <> 0 then
      PostMessageW(Wnd, MsgID, 0, 0);
  end;
  { Wait for the process to release its single-instance mutex after controller.close() completes. }
  for Retries := 0 to 100 do
  begin
    if (FindWindowW('AnyUIMainWindowClass', 'NetBridge') = 0) and (not IsDesktopMutexAlive) then
      Break;
    Sleep(200);
  end;
end;

function InitializeSetup: Boolean;
begin
  SignalRunningNetBridgeToQuit;
  Result := True;
end;

function InitializeUninstall: Boolean;
begin
  SignalRunningNetBridgeToQuit;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{localappdata}\NetBridge');
    if DirExists(DataDir) and not UninstallSilent then
    begin
      if MsgBox(CustomMessage('RemoveUserDataPrompt'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
