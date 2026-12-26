; DEFENDER Windows 11 Per-User Installer (Phase 4.2)
; Preserves %LOCALAPPDATA%\DEFENDER\Quarantine across upgrades, rollbacks, and uninstalls.

#define MyAppName "DEFENDER"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "DEFENDER"
#define MyExtensionId "eigojejgianmfgapcgpjjjdihmpomjia"
#define MyNativeHostName "com.defender.native_host"

[Setup]
AppId={{8E7B2F4A-5C1D-4B9E-9A3F-2D8C1E7F4A10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\DEFENDER
DisableDirPage=no
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist\installer
OutputBaseFilename=DEFENDER-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no
UninstallDisplayName=DEFENDER Local Security Agent
WizardStyle=modern

[Files]
Source: "..\dist\defender_agent\*"; DestDir: "{app}\bin"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "verify_agent.ps1"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Dirs]
Name: "{app}\native_host"
Name: "{app}\logs"
Name: "{app}\Quarantine"

[UninstallDelete]
; Never delete {app}, {app}\Quarantine, {app}\logs, or {app}\config.json
Type: filesandordirs; Name: "{app}\bin"
Type: filesandordirs; Name: "{app}\native_host"

[Code]
var
  InstallStarted: Boolean;
  InstallCompleted: Boolean;
  RollbackAttempted: Boolean;
  HadPriorRegValue: Boolean;
  PriorRegValue: String;
  HadPriorManifest: Boolean;
  VerifiedDefenderStatus: String;

function InitializeSetup(): Boolean;
begin
  InstallStarted := False;
  InstallCompleted := False;
  RollbackAttempted := False;
  HadPriorRegValue := False;
  PriorRegValue := '';
  HadPriorManifest := False;
  Result := True;
end;

function EscapeJsonString(const S: String): String;
var
  I: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if Ch = '\' then
      Result := Result + '\\'
    else if Ch = '"' then
      Result := Result + '\"'
    else
      Result := Result + Ch;
  end;
end;

function IsAgentRunning(): Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if Exec('cmd.exe', '/c tasklist /FI "IMAGENAME eq defender_agent.exe" | find /I "defender_agent.exe" >nul',
          '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Result := (ResultCode = 0);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  WaitIdx: Integer;
  Choice: Integer;
begin
  Result := '';
  while IsAgentRunning() do
  begin
    for WaitIdx := 1 to 5 do
    begin
      Sleep(1000);
      if not IsAgentRunning() then
        Exit;
    end;
    if WizardSilent() then
    begin
      Result := 'defender_agent.exe is currently running. Close Chrome and retry the upgrade.';
      Exit;
    end;
    Choice := MsgBox(
      'DEFENDER Native Messaging agent (defender_agent.exe) is currently running.' + #13#10 +
      'Please close Google Chrome so the upgrade can proceed safely, then click Retry.',
      mbConfirmation, MB_RETRYCANCEL);
    if Choice = IDCANCEL then
    begin
      Result := 'Installation cancelled because defender_agent.exe is still running.';
      Exit;
    end;
  end;
end;

procedure RestoreBackupState();
var
  AppDir, BinDir, BakDir, ManifestPath, ManifestBakPath, RegSubKey: String;
begin
  if RollbackAttempted or InstallCompleted then
    Exit;
  RollbackAttempted := True;

  AppDir := ExpandConstant('{app}');
  BinDir := AppDir + '\bin';
  BakDir := AppDir + '\bin_bak';
  ManifestPath := AppDir + '\native_host\defender_native_host.json';
  ManifestBakPath := AppDir + '\native_host\defender_native_host.json.bak';
  RegSubKey := 'Software\Google\Chrome\NativeMessagingHosts\{#MyNativeHostName}';

  if InstallStarted and DirExists(BakDir) then
  begin
    if DirExists(BinDir) then
    begin
      if not DelTree(BinDir, True, True, True) then
        Exit;
    end;
    RenameFile(BakDir, BinDir);
  end;

  if HadPriorManifest and FileExists(ManifestBakPath) then
  begin
    if FileExists(ManifestPath) then
      DeleteFile(ManifestPath);
    RenameFile(ManifestBakPath, ManifestPath);
  end
  else if InstallStarted and (not HadPriorManifest) and FileExists(ManifestPath) then
  begin
    DeleteFile(ManifestPath);
  end;

  if HadPriorRegValue then
    RegWriteStringValue(HKCU, RegSubKey, '', PriorRegValue)
  else if InstallStarted then
    RegDeleteKeyIncludingSubkeys(HKCU, RegSubKey);
end;

procedure RollbackInstallation(const Reason: String);
begin
  RestoreBackupState();
  RaiseException(Reason + #13#10 + 'Previous installation and Quarantine data were preserved.');
end;

procedure DeinitializeSetup();
begin
  if InstallStarted and (not InstallCompleted) and (not RollbackAttempted) then
    RestoreBackupState();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, BinDir, BakDir, ExePath, ManifestPath, ManifestBakPath, RegSubKey, JsonText: String;
  StatusOutPath, PsArgs: String;
  StatusBytes: AnsiString;
  ResultCode: Integer;
begin
  AppDir := ExpandConstant('{app}');
  BinDir := AppDir + '\bin';
  BakDir := AppDir + '\bin_bak';
  ManifestPath := AppDir + '\native_host\defender_native_host.json';
  ManifestBakPath := AppDir + '\native_host\defender_native_host.json.bak';
  RegSubKey := 'Software\Google\Chrome\NativeMessagingHosts\{#MyNativeHostName}';

  if CurStep = ssInstall then
  begin
    InstallStarted := True;
    HadPriorRegValue := RegQueryStringValue(HKCU, RegSubKey, '', PriorRegValue);

    HadPriorManifest := FileExists(ManifestPath);
    if FileExists(ManifestBakPath) then
      DeleteFile(ManifestBakPath);
    if HadPriorManifest then
    begin
      if not CopyFile(ManifestPath, ManifestBakPath, False) then
        RaiseException('Could not back up existing Native Messaging manifest before upgrade.');
    end;

    if DirExists(BakDir) then
      DelTree(BakDir, True, True, True);
    if DirExists(BinDir) then
    begin
      if not RenameFile(BinDir, BakDir) then
        RaiseException('Could not back up existing DEFENDER binaries before upgrade.');
    end;
  end
  else if CurStep = ssPostInstall then
  begin
    ExePath := BinDir + '\defender_agent.exe';

    JsonText :=
      '{' + #13#10 +
      '  "name": "{#MyNativeHostName}",' + #13#10 +
      '  "description": "DEFENDER Local Security Native Messaging Host",' + #13#10 +
      '  "path": "' + EscapeJsonString(ExePath) + '",' + #13#10 +
      '  "type": "stdio",' + #13#10 +
      '  "allowed_origins": [' + #13#10 +
      '    "chrome-extension://{#MyExtensionId}/"' + #13#10 +
      '  ]' + #13#10 +
      '}' + #13#10;

    if not SaveStringToFile(ManifestPath, JsonText, False) then
    begin
      RollbackInstallation('Failed to write Native Messaging host manifest.');
      Exit;
    end;

    if not RegWriteStringValue(HKCU, RegSubKey, '', ManifestPath) then
    begin
      RollbackInstallation('Failed to register DEFENDER Native Messaging host in HKCU.');
      Exit;
    end;

    StatusOutPath := ExpandConstant('{tmp}\defender_status.txt');
    PsArgs :=
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
      ExpandConstant('{tmp}\verify_agent.ps1') + '" -ExePath "' + ExePath +
      '" -StatusOutPath "' + StatusOutPath + '"';

    if (not Exec('powershell.exe', PsArgs, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)) or
       (ResultCode <> 0) then
    begin
      RollbackInstallation('Post-install PING and GET_DEFENDER_STATUS verification failed.');
      Exit;
    end;

    if LoadStringFromFile(StatusOutPath, StatusBytes) then
      VerifiedDefenderStatus := Trim(String(StatusBytes))
    else
      VerifiedDefenderStatus := 'UNKNOWN';

    if DirExists(BakDir) then
      DelTree(BakDir, True, True, True);
    if FileExists(ManifestBakPath) then
      DeleteFile(ManifestBakPath);

    InstallCompleted := True;

    if not WizardSilent() then
    begin
      WizardForm.FinishedLabel.Caption :=
        WizardForm.FinishedLabel.Caption + #13#10 + #13#10 +
        'Agent verification: PASSED (PING OK)' + #13#10 +
        'Microsoft Defender status: ' + VerifiedDefenderStatus + #13#10 +
        'Extension ID allowlisted: {#MyExtensionId}';
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  RegSubKey, CurrentRegVal, ExpectedManifest, QuarantineDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RegSubKey := 'Software\Google\Chrome\NativeMessagingHosts\{#MyNativeHostName}';
    ExpectedManifest := ExpandConstant('{app}\native_host\defender_native_host.json');
    if RegQueryStringValue(HKCU, RegSubKey, '', CurrentRegVal) then
    begin
      if CompareText(CurrentRegVal, ExpectedManifest) = 0 then
        RegDeleteKeyIncludingSubkeys(HKCU, RegSubKey);
    end;

    QuarantineDir := ExpandConstant('{app}\Quarantine');
    if (not UninstallSilent()) and DirExists(QuarantineDir) then
    begin
      if MsgBox(
        'Do you want to remove quarantined files in:' + #13#10 +
        QuarantineDir + #13#10 + #13#10 +
        'Choose NO (Recommended) to preserve quarantined files and metadata.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(QuarantineDir, True, True, True);
      end;
    end;
  end;
end;
