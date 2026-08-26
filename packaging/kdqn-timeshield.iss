; Inno Setup Script for KDQN TimeShield
; Generated for Windows deployment

#define AppName "KDQN TimeShield"
#define AppVersion "1.0.0"
#define AppPublisher "KDQN Security"
#define AppExeName "KDQN-TimeShield-Admin.exe"
#define AdminDir "Admin"
#define GuardDir "Guard"

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonappdata}\KDQN-TimeShield
DefaultGroupName={#AppName}
OutputDir=..\build_output\dist
OutputBaseFilename=KDQN-TimeShield-Setup
Compression=lzma
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
ArchitecturesAllowed=x64
DisableDirPage=yes
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\app\{#AdminDir}\{#AppExeName}
UninstallDisplayName={#AppName}
CreateAppDir=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
; Relative paths here resolve against THIS script's directory (packaging/),
; while build.ps1 emits PyInstaller output to <repo>\build_output\dist —
; hence the leading "..\".
; Admin application (PyInstaller onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Admin\*"; DestDir: "{app}\app\{#AdminDir}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Guard application (PyInstaller onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Guard\*"; DestDir: "{app}\app\{#GuardDir}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Installer executable (frozen bootstrap, onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Installer\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs

; Uninstaller executable (frozen bootstrap, onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Uninstaller\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\app\{#AdminDir}\{#AppExeName}"; WorkingDir: "{app}\app\{#AdminDir}"
Name: "{commondesktop}\{#AppName}"; Filename: "{app}\app\{#AdminDir}\{#AppExeName}"; WorkingDir: "{app}\app\{#AdminDir}"; Tasks: desktopicon

[Run]
; Run the frozen Installer bootstrap after file copy, wait for completion.
; Inno waits for the authority to finish; a nonzero exit code aborts installation.
; The frozen installer handles all security mutations (key, config, ACLs, firewall, hosts, registry, shortcut).
Filename: "{app}\app\KDQN-TimeShield-Installer.exe"; Parameters: "--frozen"; WorkingDir: "{app}\app"; Flags: runhidden waituntilterminated; StatusMsg: "Running KDQN TimeShield Installer..."

[UninstallRun]
; Run the frozen Uninstaller before payload deletion; it retains its own files until exit.
; Inno waits for process exit, then removes the app payload.
Filename: "{app}\app\KDQN-TimeShield-Uninstaller.exe"; Parameters: "--keep-app"; WorkingDir: "{app}\app"; Flags: runhidden waituntilterminated

[UninstallDelete]
Type: filesandordirs; Name: "{app}\app"
Type: dirifempty; Name: "{app}"

[Code]
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  { No additional security mutations here - the frozen Installer/Uninstaller handle all security changes }
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
end;

procedure DeinitializeSetup();
begin
  { Cleanup if needed }
end;
