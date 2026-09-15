; Inno Setup Script for KDQN TimeShield
; Generated for Windows deployment

#define AppName "KDQN TimeShield"
#define AppVersion "1.0.13"
#define AppPublisher "KDQN Security"
#define AppExeName "KDQN-TimeShield-Admin.exe"
#define AdminDir "Admin"
#define GuardDir "Guard"
#define OverlayDir "Overlay"

[Setup]
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonappdata}\KDQN-TimeShield
DefaultGroupName={#AppName}
OutputDir=..\build_output\dist
OutputBaseFilename=KDQN-TimeShield-Setup-{#AppVersion}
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

; Overlay application (PyInstaller onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Overlay\*"; DestDir: "{app}\app\{#OverlayDir}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Installer executable (frozen bootstrap, onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Installer\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs

; Uninstaller executable (frozen bootstrap, onedir bundle)
Source: "..\build_output\dist\KDQN-TimeShield-Uninstaller\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs

; One-file recovery authority. It is embedded in Setup and extracted only when
; a previous/partial install must be removed before the protected payload is copied.
Source: "..\build_output\dist\KDQN-TimeShield-Recovery.exe"; DestDir: "{tmp}"; Flags: dontcopy

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\app\{#AdminDir}\{#AppExeName}"; WorkingDir: "{app}\app\{#AdminDir}"
Name: "{commondesktop}\{#AppName}"; Filename: "{app}\app\{#AdminDir}\{#AppExeName}"; WorkingDir: "{app}\app\{#AdminDir}"; Tasks: desktopicon

[UninstallDelete]
Type: filesandordirs; Name: "{app}\app"
Type: dirifempty; Name: "{app}"

[Code]
const
  WM_COPY = $0301;
  KDQN_FILE_ATTRIBUTE_DIRECTORY = $00000010;
  KDQN_FILE_ATTRIBUTE_REPARSE_POINT = $00000400;

var
  RecoveryFailureDetail: String;
  RecoveryFailureMessage: String;
  SetupErrorMemo: TNewMemo;

procedure CopySetupErrorClick(Sender: TObject);
begin
  if SetupErrorMemo <> nil then
  begin
    SetupErrorMemo.SelectAll;
    SendMessage(SetupErrorMemo.Handle, WM_COPY, 0, 0);
  end;
end;

procedure ShowErrorWithCopy(const Caption, Details: String);
var
  Dialog: TSetupForm;
  CopyButton: TNewButton;
  OkButton: TNewButton;
begin
  Dialog := CreateCustomForm(ScaleX(760), ScaleY(440), False, False);
  try
    Dialog.Caption := Caption;
    Dialog.BorderStyle := bsDialog;
    Dialog.Position := poScreenCenter;

    SetupErrorMemo := TNewMemo.Create(Dialog);
    SetupErrorMemo.Parent := Dialog;
    SetupErrorMemo.Left := ScaleX(12);
    SetupErrorMemo.Top := ScaleY(12);
    SetupErrorMemo.Width := Dialog.ClientWidth - ScaleX(24);
    SetupErrorMemo.Height := Dialog.ClientHeight - ScaleY(64);
    SetupErrorMemo.Anchors := [akLeft, akTop, akRight, akBottom];
    SetupErrorMemo.ReadOnly := True;
    SetupErrorMemo.ScrollBars := ssBoth;
    SetupErrorMemo.WordWrap := False;
    SetupErrorMemo.Lines.Text := Details;
    SetupErrorMemo.TabOrder := 0;

    CopyButton := TNewButton.Create(Dialog);
    CopyButton.Parent := Dialog;
    CopyButton.Caption := 'Copy lỗi';
    CopyButton.Left := Dialog.ClientWidth - ScaleX(190);
    CopyButton.Top := Dialog.ClientHeight - ScaleY(42);
    CopyButton.Width := ScaleX(82);
    CopyButton.Height := ScaleY(27);
    CopyButton.Anchors := [akRight, akBottom];
    CopyButton.OnClick := @CopySetupErrorClick;
    CopyButton.TabOrder := 1;

    OkButton := TNewButton.Create(Dialog);
    OkButton.Parent := Dialog;
    OkButton.Caption := 'OK';
    OkButton.Left := Dialog.ClientWidth - ScaleX(96);
    OkButton.Top := Dialog.ClientHeight - ScaleY(42);
    OkButton.Width := ScaleX(72);
    OkButton.Height := ScaleY(27);
    OkButton.Anchors := [akRight, akBottom];
    OkButton.ModalResult := mrOk;
    OkButton.Default := True;
    OkButton.TabOrder := 2;

    Dialog.ShowModal;
  finally
    SetupErrorMemo := nil;
    Dialog.Free;
  end;
end;

function SetupLogPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\KDQN-TimeShield-setup.log');
end;

function UninstallLogPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\KDQN-TimeShield-uninstall.log');
end;

function RecoveryResultPath(): String;
begin
  Result := ExpandConstant('{tmp}\KDQN-TimeShield-recovery-result.txt');
end;

function RecoveryResultDetails(): String;
var
  Content: AnsiString;
begin
  Result := '';
  if not LoadStringFromFile(RecoveryResultPath(), Content) then
    Exit;
  Content := Trim(Content);
  if Content = '' then
    Exit;
  Result := Content;
end;

procedure WriteSetupDiagnostic(const Message: String); forward;

function IsDataCleanupSharingFailure(const Details: String): Boolean;
var
  LowerDetails: String;
begin
  LowerDetails := Lowercase(Details);
  Result :=
    (Pos('stage=data-cleanup', LowerDetails) > 0) and
    (
      (Pos('winerror=32', LowerDetails) > 0) or
      (Pos('winerror=33', LowerDetails) > 0) or
      (Pos('winerror 32', LowerDetails) > 0) or
      (Pos('winerror 33', LowerDetails) > 0) or
      (Pos('sharing violation', LowerDetails) > 0) or
      (Pos('lock violation', LowerDetails) > 0)
    );
end;

function RunDeferredCleanupForPath(const RecoveryExe, CleanupPath: String; var Details: String): Boolean;
var
  ResultCode: Integer;
  Arguments: String;
begin
  Result := True;
  Details := '';
  if not DirExists(CleanupPath) then
    Exit;
  Arguments :=
    '--deferred-cleanup --cleanup-path "' + CleanupPath +
    '" --result-file "' + RecoveryResultPath() + '"';
  WriteSetupDiagnostic('starting deferred log cleanup: ' + CleanupPath);
  if not Exec(
    RecoveryExe,
    Arguments,
    ExpandConstant('{tmp}'),
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode
  ) then
  begin
    Details := 'could not start deferred cleanup for ' + CleanupPath;
    WriteSetupDiagnostic(Details);
    Result := False;
    Exit;
  end;
  Details := RecoveryResultDetails();
  if ResultCode <> 0 then
  begin
    if Details = '' then
      Details := Format('deferred cleanup exited with code %d', [ResultCode]);
    WriteSetupDiagnostic('deferred cleanup failed: ' + Details);
    Result := False;
    Exit;
  end;
  WriteSetupDiagnostic('deferred cleanup completed: ' + CleanupPath);
end;

procedure WriteSetupDiagnostic(const Message: String);
var
  Line: String;
begin
  Line := Format('[%s] SETUP %s' + #13#10, [GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':'), Message]);
  SaveStringToFile(SetupLogPath(), Line, True);
  SaveStringToFile(ExpandConstant('{tmp}\KDQN-TimeShield-setup.log'), Line, True);
  Log('SETUP ' + Message);
end;

function BoolText(Value: Boolean): String;
begin
  if Value then
    Result := 'true'
  else
    Result := 'false';
end;

procedure AppendResidue(var Summary: String; const Item: String);
begin
  if Summary <> '' then
    Summary := Summary + ', ';
  Summary := Summary + Item;
end;

function DirectoryHasPayload(const Path: String): Boolean;
var
  FindRec: TFindRec;
  ChildPath: String;
begin
  Result := False;
  if not DirExists(Path) then
    Exit;
  if not FindFirst(AddBackslash(Path) + '*', FindRec) then
  begin
    Result := False;
    Exit;
  end;
  try
    repeat
      if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
      begin
        ChildPath := AddBackslash(Path) + FindRec.Name;
        if (FindRec.Attributes and KDQN_FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
        begin
          Result := True;
          Exit;
        end;
        if (FindRec.Attributes and KDQN_FILE_ATTRIBUTE_DIRECTORY) <> 0 then
        begin
          if DirectoryHasPayload(ChildPath) then
          begin
            Result := True;
            Exit;
          end;
        end
        else
        begin
          Result := True;
          Exit;
        end;
      end;
    until not FindNext(FindRec);
  finally
    FindClose(FindRec);
  end;
end;

function PreviousInstallResidue(): String;
var
  OldAppDir: String;
  LegacyDir: String;
begin
  Result := '';
  OldAppDir := ExpandConstant('{app}');
  LegacyDir := ExpandConstant('{commonappdata}\KDQN');
  if FileExists(AddBackslash(OldAppDir) + 'config.json') then AppendResidue(Result, OldAppDir + '\config.json');
  if FileExists(AddBackslash(OldAppDir) + 'secret.key') then AppendResidue(Result, OldAppDir + '\secret.key');
  if FileExists(AddBackslash(OldAppDir) + 'admin.hash') then AppendResidue(Result, OldAppDir + '\admin.hash');
  if FileExists(AddBackslash(OldAppDir) + 'guard.pid') then AppendResidue(Result, OldAppDir + '\guard.pid');
  if FileExists(AddBackslash(OldAppDir) + 'unins000.exe') then AppendResidue(Result, OldAppDir + '\unins000.exe');
  if DirectoryHasPayload(AddBackslash(OldAppDir) + 'app') then AppendResidue(Result, OldAppDir + '\app');
  if DirectoryHasPayload(AddBackslash(OldAppDir) + 'logs') then AppendResidue(Result, OldAppDir + '\logs');
  if FileExists(AddBackslash(LegacyDir) + 'config.json') then AppendResidue(Result, LegacyDir + '\config.json');
  if FileExists(AddBackslash(LegacyDir) + 'secret.key') then AppendResidue(Result, LegacyDir + '\secret.key');
  if FileExists(AddBackslash(LegacyDir) + 'admin.hash') then AppendResidue(Result, LegacyDir + '\admin.hash');
  if FileExists(AddBackslash(LegacyDir) + 'guard.pid') then AppendResidue(Result, LegacyDir + '\guard.pid');
  if DirectoryHasPayload(AddBackslash(LegacyDir) + 'app') then AppendResidue(Result, LegacyDir + '\app');
  if DirectoryHasPayload(AddBackslash(LegacyDir) + 'logs') then AppendResidue(Result, LegacyDir + '\logs');
end;

function RunInternalInstaller(): Boolean;
var
  ResultCode: Integer;
begin
  WriteSetupDiagnostic('starting internal installer');
  Result := Exec(
    ExpandConstant('{app}\app\KDQN-TimeShield-Installer.exe'),
    '--frozen',
    ExpandConstant('{app}\app'),
    SW_SHOW,
    ewWaitUntilTerminated,
    ResultCode
  );
  if not Result then
  begin
    WriteSetupDiagnostic('internal installer could not be started');
    ShowErrorWithCopy(
      'KDQN TimeShield - installer error',
      'KDQN TimeShield installer could not be started.' + #13#10 +
      'Executable: ' + ExpandConstant('{app}\app\KDQN-TimeShield-Installer.exe') + #13#10 +
      'See ' + SetupLogPath() + ' for details.'
    );
    Exit;
  end;
  if ResultCode <> 0 then
  begin
    WriteSetupDiagnostic(Format('internal installer exited with code %d', [ResultCode]));
    ShowErrorWithCopy(
      'KDQN TimeShield - installer error',
      Format('KDQN TimeShield installation failed (exit code %d). The installation is not ready.', [ResultCode]) + #13#10 +
      'See ' + SetupLogPath() + ' for details.'
    );
    Result := False;
  end;
  WriteSetupDiagnostic(Format('internal installer exited with code %d', [ResultCode]));
end;

function RunInternalUninstaller(): Boolean;
var
  ResultCode: Integer;
begin
  WriteSetupDiagnostic('starting internal uninstaller');
  Result := Exec(
    ExpandConstant('{app}\app\KDQN-TimeShield-Uninstaller.exe'),
    '--keep-app',
    ExpandConstant('{app}\app'),
    SW_SHOW,
    ewWaitUntilTerminated,
    ResultCode
  );
  if not Result then
  begin
    WriteSetupDiagnostic('internal uninstaller could not be started');
    ShowErrorWithCopy(
      'KDQN TimeShield - uninstaller error',
      'KDQN TimeShield uninstaller could not be started.' + #13#10 +
      'Executable: ' + ExpandConstant('{app}\app\KDQN-TimeShield-Uninstaller.exe') + #13#10 +
      'See ' + UninstallLogPath() + ' for details.'
    );
    Exit;
  end;
  if ResultCode <> 0 then
  begin
    WriteSetupDiagnostic(Format('internal uninstaller exited with code %d', [ResultCode]));
    ShowErrorWithCopy(
      'KDQN TimeShield - uninstaller error',
      Format('KDQN TimeShield uninstall was cancelled or failed (exit code %d).', [ResultCode]) + #13#10 +
      'See ' + UninstallLogPath() + ' for details.'
    );
    Result := False;
  end;
  WriteSetupDiagnostic(Format('internal uninstaller exited with code %d', [ResultCode]));
end;

function PreviousInstallPresent(): Boolean;
var
  OldAppDir: string;
  LegacyDir: string;
begin
  OldAppDir := ExpandConstant('{app}');
  LegacyDir := ExpandConstant('{commonappdata}\KDQN');
  Result :=
    FileExists(AddBackslash(OldAppDir) + 'config.json') or
    FileExists(AddBackslash(OldAppDir) + 'secret.key') or
    FileExists(AddBackslash(OldAppDir) + 'admin.hash') or
    FileExists(AddBackslash(OldAppDir) + 'guard.pid') or
    FileExists(AddBackslash(OldAppDir) + 'unins000.exe') or
    FileExists(AddBackslash(OldAppDir) + 'app\guard.py') or
    FileExists(AddBackslash(OldAppDir) + 'app\Admin\KDQN-TimeShield-Admin.exe') or
    FileExists(AddBackslash(OldAppDir) + 'app\KDQN-TimeShield-Installer.exe') or
    FileExists(AddBackslash(OldAppDir) + 'app\KDQN-TimeShield-Uninstaller.exe') or
    FileExists(AddBackslash(OldAppDir) + 'app\Guard\KDQN-TimeShield-Guard.exe') or
    FileExists(AddBackslash(OldAppDir) + 'app\Overlay\KDQN-TimeShield-Overlay.exe') or
    DirectoryHasPayload(AddBackslash(OldAppDir) + 'app') or
    DirectoryHasPayload(AddBackslash(OldAppDir) + 'logs') or
    FileExists(AddBackslash(LegacyDir) + 'config.json') or
    FileExists(AddBackslash(LegacyDir) + 'secret.key') or
    FileExists(AddBackslash(LegacyDir) + 'admin.hash') or
    FileExists(AddBackslash(LegacyDir) + 'guard.pid') or
    FileExists(AddBackslash(LegacyDir) + 'app\guard.py') or
    FileExists(AddBackslash(LegacyDir) + 'app\guard_admin.py') or
    FileExists(AddBackslash(LegacyDir) + 'app\uninstall.py') or
    DirectoryHasPayload(AddBackslash(LegacyDir) + 'app') or
    DirectoryHasPayload(AddBackslash(LegacyDir) + 'logs');
  WriteSetupDiagnostic('previous installation present: ' + BoolText(Result));
end;

function RunPreviousInstallCleanup(): Boolean;
var
  ResultCode: Integer;
  RecoveryExe: string;
  Residue: string;
  FailureMessage: string;
  RecoveryDetails: string;
  InitialRecoveryDetails: string;
  DeferredDetails: string;
  DeferredFailureDetail: string;
  CurrentDeferredDetails: string;
  LegacyDeferredDetails: string;
  CurrentDeferredOk: Boolean;
  LegacyDeferredOk: Boolean;
  Stage: string;
begin
  Result := False;
  RecoveryFailureDetail := '';
  RecoveryFailureMessage := '';
  DeferredFailureDetail := '';
  Stage := 'initialization';
  try
    WriteSetupDiagnostic('previous-install cleanup started');
    Stage := 'detecting previous installation';
    if not PreviousInstallPresent() then
    begin
      Result := True;
      Exit;
    end;

    RecoveryExe := ExpandConstant('{tmp}\KDQN-TimeShield-Recovery.exe');
    MsgBox(
      'An existing KDQN TimeShield installation was found. Enter the admin password to remove it before installing the new version.',
      mbInformation,
      MB_OK
    );
    Stage := 'deleting stale recovery result';
    DeleteFile(RecoveryResultPath());
    Stage := 'extracting recovery executable';
    ExtractTemporaryFile('KDQN-TimeShield-Recovery.exe');
    WriteSetupDiagnostic('recovery executable extraction requested');
    if not FileExists(RecoveryExe) then
    begin
      RecoveryFailureDetail := 'stage=extracting recovery executable; file missing: ' + RecoveryExe;
      WriteSetupDiagnostic(RecoveryFailureDetail);
      RecoveryFailureMessage :=
        'The recovery component could not be extracted. The new installation was cancelled.' + #13#10 +
        RecoveryFailureDetail + #13#10 +
        'See ' + SetupLogPath() + ' for details.';
      Exit;
    end;
    Stage := 'starting recovery executable';
    if not Exec(
      RecoveryExe,
      '--recovery --result-file "' + RecoveryResultPath() + '"',
      ExpandConstant('{tmp}'),
      SW_SHOW,
      ewWaitUntilTerminated,
      ResultCode
    ) then
    begin
      RecoveryFailureDetail :=
        'stage=starting recovery executable; result_code=' + IntToStr(ResultCode) +
        '; system_message=' + SysErrorMessage(ResultCode) +
        '; path=' + RecoveryExe;
      WriteSetupDiagnostic(RecoveryFailureDetail);
      RecoveryFailureMessage :=
        'The previous installation recovery program could not be started.' + #13#10 +
        RecoveryFailureDetail + #13#10 +
        'See ' + SetupLogPath() + ' and ' + UninstallLogPath() + ' for details.';
      Exit;
    end;
    Stage := 'reading recovery result';
    RecoveryDetails := RecoveryResultDetails();
    InitialRecoveryDetails := RecoveryDetails;
    if RecoveryDetails <> '' then
      WriteSetupDiagnostic('recovery result: ' + RecoveryDetails);
    if (ResultCode <> 0) and IsDataCleanupSharingFailure(RecoveryDetails) then
    begin
      Stage := 'deferred log cleanup';
      DeferredDetails := '';
      CurrentDeferredDetails := '';
      LegacyDeferredDetails := '';
      CurrentDeferredOk := RunDeferredCleanupForPath(
        RecoveryExe,
        ExpandConstant('{commonappdata}\KDQN-TimeShield\logs'),
        CurrentDeferredDetails
      );
      LegacyDeferredOk := RunDeferredCleanupForPath(
        RecoveryExe,
        ExpandConstant('{commonappdata}\KDQN\logs'),
        LegacyDeferredDetails
      );
      DeferredDetails :=
        'current=' + CurrentDeferredDetails +
        '; legacy=' + LegacyDeferredDetails;
      if CurrentDeferredOk and LegacyDeferredOk then
      begin
        ResultCode := 0;
        RecoveryDetails := DeferredDetails;
        WriteSetupDiagnostic('deferred log cleanup completed; retrying residue check');
      end
      else
      begin
        DeferredFailureDetail :=
          'stage=deferred log cleanup; initial=' + InitialRecoveryDetails +
          '; deferred=' + DeferredDetails;
        RecoveryFailureDetail := DeferredFailureDetail;
        WriteSetupDiagnostic(DeferredFailureDetail);
      end;
    end;
    if ResultCode <> 0 then
    begin
      RecoveryFailureDetail := Format('stage=recovery executable; exit_code=%d', [ResultCode]);
      if RecoveryDetails <> '' then
        RecoveryFailureDetail := RecoveryFailureDetail + '; ' + RecoveryDetails;
      if DeferredFailureDetail <> '' then
        RecoveryFailureDetail := RecoveryFailureDetail + '; ' + DeferredFailureDetail;
      if (RecoveryDetails = '') and (DeferredFailureDetail = '') then
        RecoveryFailureDetail := RecoveryFailureDetail + '; result_file=missing_or_unreadable';
      WriteSetupDiagnostic(RecoveryFailureDetail);
      FailureMessage := Format('The previous installation was not removed (exit code %d).', [ResultCode]);
      FailureMessage := FailureMessage + #13#10 + RecoveryFailureDetail;
      FailureMessage := FailureMessage + #13#10 + 'See ' + SetupLogPath() + ' and ' + UninstallLogPath() + ' for the exact recovery stage.';
      FailureMessage := FailureMessage + #13#10 + 'The new installation was cancelled.';
      RecoveryFailureMessage := FailureMessage;
      Exit;
    end;
    WriteSetupDiagnostic('recovery executable exited with code 0');
    Stage := 'checking recovery residue';
    Residue := PreviousInstallResidue();
    if Residue <> '' then
    begin
      RecoveryFailureDetail := 'stage=checking recovery residue; remaining=' + Residue;
      WriteSetupDiagnostic(RecoveryFailureDetail);
      if RecoveryDetails <> '' then
        Residue := Residue + #13#10 + 'Recovery result: ' + RecoveryDetails;
      RecoveryFailureMessage :=
        'The previous installation still exists after recovery.' + #13#10 +
        'Remaining: ' + Residue + #13#10 +
        'See ' + SetupLogPath() + ' and ' + UninstallLogPath() + ' for details.' + #13#10 +
        'The new installation was cancelled.';
      Exit;
    end;
    RecoveryFailureDetail := '';
    Result := True;
  except
    RecoveryFailureDetail := 'stage=' + Stage + '; exception=' + GetExceptionMessage;
    WriteSetupDiagnostic('recovery exception: ' + RecoveryFailureDetail);
    RecoveryFailureMessage :=
      'Recovery failed at ' + Stage + '.' + #13#10 +
      GetExceptionMessage + #13#10 +
      RecoveryFailureDetail + #13#10 +
      'See ' + SetupLogPath() + ' and ' + UninstallLogPath() + ' for details.';
    Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Separator: String;
begin
  NeedsRestart := False;
  Result := '';
  Separator := #13#10;
  WriteSetupDiagnostic('PrepareToInstall called');
  if not RunPreviousInstallCleanup() then
  begin
    if RecoveryFailureMessage = '' then
      RecoveryFailureMessage :=
        'The previous KDQN TimeShield installation could not be removed. No new files were installed.' +
        Separator + RecoveryFailureDetail +
        Separator + 'Check ' + SetupLogPath() + ' and ' + UninstallLogPath() + ' for details.';
    ShowErrorWithCopy('KDQN TimeShield - recovery error', RecoveryFailureMessage);
    Abort;
  end;
end;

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
  if CurStep = ssPostInstall then
  begin
    WriteSetupDiagnostic('post-install step started');
    { Run visibly so the authority can collect the initial admin password. }
    if not RunInternalInstaller() then
      Abort;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    WriteSetupDiagnostic('uninstall step started');
    { Run visibly so the authority can collect the admin password. }
    if not RunInternalUninstaller() then
      Abort;
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  WriteSetupDiagnostic('setup initialization');
end;

procedure DeinitializeSetup();
begin
  WriteSetupDiagnostic('setup deinitialized');
end;
