; KeysGateway Windows installer (Inno Setup 6.3 or later).
; Compiled by setup/Windows/make-setup-windows.ps1, which defines the values below; see setup/README.md.
; All user-visible texts are in setup/Localization/SetupMessages*.arb (Win* and Common* keys).
; Service, permission and configuration steps are in kg-setup.ps1 (Windows PowerShell 5.1), installed to {app}\setup;
; setup runs a copy of it from its own temporary folder, the uninstaller the installed one.

#ifndef AppVersion
  #error Define AppVersion, NumericVersion, InnoArch, StageDir, OutputDir, OutputBaseFilename, LicenseDir, LanguagesFile, GuideUrl and RepositoryUrl (make-setup-windows.ps1 does).
#endif

; The AppId identifies the product for upgrades and is shared by both architectures. It must never change.
#define AppId "417C87F4-638C-4458-B86E-992471C0FF15"
#define AppIdSetup "{{" + AppId + "}"
#define UninstallKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\{" + AppId + "}_is1"

[Setup]
AppId={#AppIdSetup}
AppName=KeysGateway
AppVersion={#AppVersion}
AppVerName=KeysGateway {#AppVersion}
AppPublisher=Allied Bits Ltd.
AppPublisherURL=https://github.com/Allied-Bits-Ltd
; The online user guide of this version; the guide itself is installed to {app}\docs.
AppSupportURL={#GuideUrl}
AppReadmeFile={app}\docs\README.md
VersionInfoVersion={#NumericVersion}
VersionInfoProductName=KeysGateway
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={autopf}\KeysGateway
DisableDirPage=auto
DisableProgramGroupPage=yes
; The license page shows the license that the user chose on the "License type" page: the text of the selected type
; replaces the one given here (see ShowChosenLicense). Without a LicenseFile Setup has no license page.
LicenseFile={#LicenseDir}\noncommercial.txt
PrivilegesRequired=admin
ArchitecturesAllowed={#InnoArch}
ArchitecturesInstallIn64BitMode={#InnoArch}
MinVersion=10.0.17763
SetupLogging=yes
UninstallLogging=yes
CloseApplications=no
RestartApplications=no
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
UninstallDisplayName=KeysGateway
UninstallDisplayIcon={app}\KeysGateway.Server.exe
#ifdef Sign
SignTool=kgsign
SignedUninstaller=yes
#endif

#include LanguagesFile

[InstallDelete]
; The binaries of an earlier version, on an upgrade or repair only (the folder holds nothing else of ours: configuration,
; data and logs are elsewhere). A fresh installation deletes nothing; kg-setup.ps1 -Fresh refuses a folder that is not
; empty and holds no KeysGateway.Server.exe.
Type: files; Name: "{app}\*.dll"; Check: IsUpgradeOrRepair
Type: files; Name: "{app}\*.json"; Check: IsUpgradeOrRepair
Type: files; Name: "{app}\*.md"; Check: IsUpgradeOrRepair
; The user guide: a page that a newer version no longer has must not stay behind.
Type: filesandordirs; Name: "{app}\docs"; Check: IsUpgradeOrRepair
Type: files; Name: "{app}\KeysGateway.Server.exe"; Check: IsUpgradeOrRepair
Type: files; Name: "{app}\createdump.exe"; Check: IsUpgradeOrRepair

[UninstallDelete]
; The helper protects {app} before Inno Setup copies files, so Inno Setup does not record the folder as its own.
Type: dirifempty; Name: "{app}\setup"
Type: dirifempty; Name: "{app}"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Excludes: "build-manifest.env"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "kg-setup.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
; The helper is also extracted to {tmp} to stop the service before files are replaced.
Source: "kg-setup.ps1"; Flags: dontcopy
; The four license texts (noncommercial, trial, internal, public); the one that was chosen is extracted and shown.
Source: "{#LicenseDir}\*.txt"; Flags: dontcopy

[Code]
const
  BackendAws = 0;
  BackendAzure = 1;
  BackendSqliteAws = 2;
  BackendSqliteAzure = 3;
  BackendDevelopment = 4;
  LicenseNoncommercial = 0;
  LicenseTrial = 1;
  LicenseInternal = 2;
  LicensePublic = 3;
  NotStartedExitCode = 10;   { installed, service not started: no or invalid configuration, or the start failed }
  ConfigureFailedExitCode = 11;   { files installed, but configuring failed (service, permissions, ...) }

var
  IsUpdate: Boolean;
  PreviousVersion: String;
  LicenseTypePage: TInputOptionWizardPage;
  ShownLicense: Integer;
  DataDirPage: TInputDirWizardPage;
  EndpointsPage: TWizardPage;
  KmipCheck, VaultCheck, HealthCheck, FirewallCheck: TNewCheckBox;
  KmipEdit, VaultEdit, HealthEdit: TNewEdit;
  BackendPage: TInputOptionWizardPage;
  SingleCopyCheck: TNewCheckBox;
  SingleCopyLabel: TNewStaticText;
  DevelopmentWarning: TNewStaticText;
  AwsPage: TInputQueryWizardPage;
  AzurePage: TInputQueryWizardPage;
  AzureManagedRadio, AzureCertificateRadio: TNewRadioButton;
  AzureCredentialPage: TInputQueryWizardPage;
  CertificatePage: TInputFileWizardPage;
  CertChoicePage: TWizardPage;
  CertHaveRadio, CertGenerateRadio: TNewRadioButton;
  CertHostsLabel, CertNote: TNewStaticText;
  CertHostsEdit: TNewEdit;
  CertificateNote: String;
  CopyCertificatesCheck: TNewCheckBox;
  HelperMessages: TArrayOfString;
  WasRunning, StoppedBySetup, FilesTouched, NotStarted, ConfigureFailed: Boolean;
  ResultText: String;
  UninstallDataDir: String;

{ ------------------------------------------------------------------ command line and paths }

function HasSwitch(const Name: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Name) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

{ The value of /NAME=value (Name includes the '='), or '' }
function GetSwitchValue(const Name: String): String;
var
  I: Integer;
  P: String;
begin
  Result := '';
  for I := 1 to ParamCount do
  begin
    P := ParamStr(I);
    if CompareText(Copy(P, 1, Length(Name)), Name) = 0 then
    begin
      Result := Trim(RemoveQuotes(Copy(P, Length(Name) + 1, MaxInt)));
      Exit;
    end;
  end;
end;

{ An absolute path from a command-line value (relative values are relative to the current folder) }
function GetSwitchPath(const Name: String): String;
begin
  Result := GetSwitchValue(Name);
  if Result <> '' then
    Result := ExpandFileName(Result);
end;

function ConfigDir: String;
begin
  Result := ExpandConstant('{commonappdata}\KeysGateway\config');
end;

function LogDir: String;
begin
  Result := ExpandConstant('{commonappdata}\KeysGateway\logs');
end;

function DefaultDataDir: String;
begin
  Result := ExpandConstant('{commonappdata}\KeysGateway\data');
end;

function DataDir: String;
begin
  Result := RemoveBackslashUnlessRoot(Trim(DataDirPage.Values[0]));
end;

function SetupLogFile: String;
begin
  Result := LogDir + '\setup.log';
end;

{ ------------------------------------------------------------------ license type }

{ The identifier of a license type: also the value of /LICENSE= and the name of its text (<id>.txt) }
function LicenseTypeId(Index: Integer): String;
begin
  case Index of
    LicenseNoncommercial: Result := 'noncommercial';
    LicenseTrial: Result := 'trial';
    LicenseInternal: Result := 'internal';
    LicensePublic: Result := 'public';
  else
    Result := '';
  end;
end;

{ The index of a license type identifier, or -1 }
function LicenseTypeIndex(const Id: String): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := LicenseNoncommercial to LicensePublic do
    if CompareText(Id, LicenseTypeId(I)) = 0 then
    begin
      Result := I;
      Exit;
    end;
end;

{ The chosen license type, or -1 when none is chosen }
function SelectedLicense: Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := LicenseNoncommercial to LicensePublic do
    if LicenseTypePage.Values[I] then
    begin
      Result := I;
      Exit;
    end;
end;

{ Puts the text of the chosen license on the license page; a changed choice also withdraws an acceptance. }
procedure ShowChosenLicense;
var
  Name: String;
begin
  if (SelectedLicense < 0) or (SelectedLicense = ShownLicense) then
    Exit;
  Name := LicenseTypeId(SelectedLicense) + '.txt';
  ExtractTemporaryFile(Name);
  WizardForm.LicenseMemo.Lines.LoadFromFile(AddBackslash(ExpandConstant('{tmp}')) + Name);
  if ShownLicense >= 0 then
    WizardForm.LicenseNotAcceptedRadio.Checked := True;
  ShownLicense := SelectedLicense;
  Log('The license page shows the text of the license type ' + LicenseTypeId(ShownLicense) + '.');
end;

{ Quotes a path for a command line; a trailing backslash is doubled so that it does not escape the quote }
function Q(const S: String): String;
begin
  Result := S;
  if (Length(Result) > 0) and (Result[Length(Result)] = '\') then
    Result := Result + '\';
  Result := '"' + Result + '"';
end;

{ ------------------------------------------------------------------ messages }

{ %1..%9 are replaced by the arguments, %% by %, %n by a line break (FmtMessage cannot take a dynamic array) }
function FormatText(const S: String; const Args: TArrayOfString): String;
var
  I, N: Integer;
  C: String;
begin
  Result := '';
  I := 1;
  while I <= Length(S) do
  begin
    C := Copy(S, I, 1);
    if (C = '%') and (I < Length(S)) then
    begin
      C := Copy(S, I + 1, 1);
      N := Ord(C[1]) - Ord('0');
      if C = '%' then
        Result := Result + '%'
      else if (C = 'n') or (C = 'N') then
        Result := Result + #13#10
      else if (N >= 1) and (N <= 9) and (N <= GetArrayLength(Args)) then
        Result := Result + Args[N - 1]
      else
        Result := Result + '%' + C;
      I := I + 2;
    end
    else
    begin
      Result := Result + C;
      I := I + 1;
    end;
  end;
end;

{ The translated text of a custom message with its arguments; the key itself when it is missing }
function Msg(const Id: String; const Args: TArrayOfString): String;
begin
  try
    Result := FormatText(CustomMessage(Id), Args);
  except
    Result := Id;
  end;
end;

{ Maps a helper message line "Id|arg|..." to its translated text (WinHelper<Id>) }
function HelperText(const Line: String): String;
var
  Parts, Args: TArrayOfString;
  I: Integer;
  Text: String;
begin
  Text := Line;
  if (Length(Text) > 0) and (Ord(Text[1]) = $FEFF) then
    Delete(Text, 1, 1);
  Parts := StringSplit(Text, ['|'], stAll);
  SetArrayLength(Args, GetArrayLength(Parts) - 1);
  for I := 1 to GetArrayLength(Parts) - 1 do
    Args[I - 1] := Parts[I];
  try
    Result := FormatText(CustomMessage('WinHelper' + Parts[0]), Args);
  except
    Result := Text;
  end;
end;

function HasHelperMessage(const Id: String): Boolean;
var
  I: Integer;
  Line: String;
begin
  Result := False;
  for I := 0 to GetArrayLength(HelperMessages) - 1 do
  begin
    Line := HelperMessages[I];
    if (Length(Line) > 0) and (Ord(Line[1]) = $FEFF) then
      Delete(Line, 1, 1);
    if (Line = Id) or (Copy(Line, 1, Length(Id) + 1) = Id + '|') then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

{ The translated text of the first helper message with this Id, or '' }
function HelperMessageText(const Id: String): String;
var
  I: Integer;
  Line: String;
begin
  Result := '';
  for I := 0 to GetArrayLength(HelperMessages) - 1 do
  begin
    Line := HelperMessages[I];
    if (Length(Line) > 0) and (Ord(Line[1]) = $FEFF) then
      Delete(Line, 1, 1);
    if (Line = Id) or (Copy(Line, 1, Length(Id) + 1) = Id + '|') then
    begin
      Result := HelperText(Line);
      Exit;
    end;
  end;
end;

{ The translated texts of every helper message with this Id, each followed by a line break, or '' }
function HelperMessageTexts(const Id: String): String;
var
  I: Integer;
  Line: String;
begin
  Result := '';
  for I := 0 to GetArrayLength(HelperMessages) - 1 do
  begin
    Line := HelperMessages[I];
    if (Length(Line) > 0) and (Ord(Line[1]) = $FEFF) then
      Delete(Line, 1, 1);
    if (Line = Id) or (Copy(Line, 1, Length(Id) + 1) = Id + '|') then
      Result := Result + HelperText(Line) + #13#10;
  end;
end;

function HelperSummary: String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(HelperMessages) - 1 do
    if Trim(HelperMessages[I]) <> '' then
      Result := Result + HelperText(HelperMessages[I]) + #13#10;
end;

{ ------------------------------------------------------------------ the helper script }

{ Runs kg-setup.ps1 -Action <Action>; the messages it returns are in HelperMessages (and in the setup log) }
function RunHelper(const Script, Action, Params: String): Integer;
var
  PowerShell, MessageFile, Command: String;
  I: Integer;
begin
  SetArrayLength(HelperMessages, 0);
  { In Setup's (or Uninstall's) own temporary folder, which other accounts cannot write to: a name in the shared
    temporary folder could be created first by another account, and its contents shown as the helper's results. }
  MessageFile := AddBackslash(ExpandConstant('{tmp}')) + 'kg-setup-' + Action + '-' + GetDateTimeString('yyyymmddhhnnsszzz', #0, #0) + '.txt';
  if FileExists(MessageFile) then
    DeleteFile(MessageFile);
  PowerShell := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe');
  Command := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + Q(Script) + ' -Action ' + Action +
    ' -InstallDir ' + Q(ExpandConstant('{app}')) + ' -ConfigDir ' + Q(ConfigDir) + ' -LogDir ' + Q(LogDir) +
    ' -MessageFile ' + Q(MessageFile) + Params;
  Log('Running ' + PowerShell + ' ' + Command);
  { An explicit working folder: with '' the child inherits setup's current folder, which CreateProcess may reject
    (ERROR_DIRECTORY), and then every program the helper starts fails. }
  if not Exec(PowerShell, Command, ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Result) then
  begin
    Log('kg-setup.ps1 could not be started: ' + SysErrorMessage(Result));
    Result := 2;
  end;
  if FileExists(MessageFile) then
  begin
    LoadStringsFromFile(MessageFile, HelperMessages);
    DeleteFile(MessageFile);
  end;
  Log('kg-setup.ps1 -Action ' + Action + ' exit code ' + IntToStr(Result));
  for I := 0 to GetArrayLength(HelperMessages) - 1 do
    if Trim(HelperMessages[I]) <> '' then
      Log('  ' + HelperText(HelperMessages[I]));
end;

{ ------------------------------------------------------------------ pages }

function SelectedBackend: Integer;
begin
  Result := BackendPage.SelectedValueIndex;
end;

function BackendUsesAws: Boolean;
begin
  Result := (SelectedBackend = BackendAws) or (SelectedBackend = BackendSqliteAws);
end;

function BackendUsesAzure: Boolean;
begin
  Result := (SelectedBackend = BackendAzure) or (SelectedBackend = BackendSqliteAzure);
end;

function BackendIsLocal: Boolean;
begin
  Result := (SelectedBackend = BackendSqliteAws) or (SelectedBackend = BackendSqliteAzure) or (SelectedBackend = BackendDevelopment);
end;

procedure UpdateBackendControls(Sender: TObject);
begin
  SingleCopyCheck.Enabled := BackendIsLocal;
  SingleCopyLabel.Enabled := BackendIsLocal;
  DevelopmentWarning.Visible := SelectedBackend = BackendDevelopment;
end;

procedure ToggleSingleCopy(Sender: TObject);
begin
  if SingleCopyCheck.Enabled then
    SingleCopyCheck.Checked := not SingleCopyCheck.Checked;
end;

procedure UpdateEndpointControls(Sender: TObject);
begin
  KmipEdit.Enabled := KmipCheck.Checked;
  VaultEdit.Enabled := VaultCheck.Checked;
  HealthEdit.Enabled := HealthCheck.Checked;
end;

function AddEndpointRow(Top: Integer; const Caption, Port: String; var Edit: TNewEdit): TNewCheckBox;
begin
  Result := TNewCheckBox.Create(EndpointsPage);
  Result.Parent := EndpointsPage.Surface;
  Result.Caption := Caption;
  Result.Top := Top;
  Result.Width := EndpointsPage.SurfaceWidth - ScaleX(100);
  Result.Height := ScaleY(21);
  Result.Checked := True;
  Result.OnClick := @UpdateEndpointControls;
  Edit := TNewEdit.Create(EndpointsPage);
  Edit.Parent := EndpointsPage.Surface;
  Edit.Left := EndpointsPage.SurfaceWidth - ScaleX(80);
  Edit.Top := Top;
  Edit.Width := ScaleX(80);
  Edit.Text := Port;
end;

procedure CreateEndpointsPage(AfterID: Integer);
var
  Note: TNewStaticText;
begin
  EndpointsPage := CreateCustomPage(AfterID, CustomMessage('WinEndpointsPageTitle'), CustomMessage('WinEndpointsPageDescription'));
  KmipCheck := AddEndpointRow(0, CustomMessage('WinEndpointKmip'), '5696', KmipEdit);
  VaultCheck := AddEndpointRow(ScaleY(32), CustomMessage('WinEndpointVault'), '8200', VaultEdit);
  HealthCheck := AddEndpointRow(ScaleY(64), CustomMessage('WinEndpointHealth'), '8201', HealthEdit);
  FirewallCheck := TNewCheckBox.Create(EndpointsPage);
  FirewallCheck.Parent := EndpointsPage.Surface;
  FirewallCheck.Caption := CustomMessage('WinFirewallCheckbox');
  FirewallCheck.Top := ScaleY(108);
  FirewallCheck.Width := EndpointsPage.SurfaceWidth;
  FirewallCheck.Height := ScaleY(21);
  FirewallCheck.Checked := not HasSwitch('/NOFIREWALL');
  Note := TNewStaticText.Create(EndpointsPage);
  Note.Parent := EndpointsPage.Surface;
  Note.Top := ScaleY(140);
  Note.Width := EndpointsPage.SurfaceWidth;
  Note.AutoSize := False;
  Note.WordWrap := True;
  Note.Height := ScaleY(60);
  Note.Caption := CustomMessage('WinEndpointsNote');
end;

procedure CreateBackendPage(AfterID: Integer);
begin
  BackendPage := CreateInputOptionPage(AfterID, CustomMessage('WinBackendPageTitle'), CustomMessage('WinBackendPageDescription'),
    CustomMessage('CommonBackendPrompt'), True, False);
  BackendPage.Add(CustomMessage('CommonBackendAws'));
  BackendPage.Add(CustomMessage('CommonBackendAzure'));
  BackendPage.Add(CustomMessage('CommonBackendLocalAws'));
  BackendPage.Add(CustomMessage('CommonBackendLocalAzure'));
  BackendPage.Add(CustomMessage('CommonBackendDevelopment'));
  BackendPage.SelectedValueIndex := BackendAws;
  BackendPage.CheckListBox.Height := ScaleY(100);
  BackendPage.CheckListBox.OnClickCheck := @UpdateBackendControls;

  { A check box has no word wrap: the long text is a label next to an empty check box (clicking it toggles the box). }
  SingleCopyCheck := TNewCheckBox.Create(BackendPage);
  SingleCopyCheck.Parent := BackendPage.Surface;
  SingleCopyCheck.Caption := '';
  SingleCopyCheck.Top := BackendPage.CheckListBox.Top + BackendPage.CheckListBox.Height + ScaleY(6);
  SingleCopyCheck.Width := ScaleX(18);
  SingleCopyCheck.Height := ScaleY(17);
  SingleCopyLabel := TNewStaticText.Create(BackendPage);
  SingleCopyLabel.Parent := BackendPage.Surface;
  SingleCopyLabel.Left := ScaleX(20);
  SingleCopyLabel.Top := SingleCopyCheck.Top + ScaleY(1);
  SingleCopyLabel.Width := BackendPage.SurfaceWidth - ScaleX(20);
  SingleCopyLabel.AutoSize := False;
  SingleCopyLabel.WordWrap := True;
  SingleCopyLabel.Height := ScaleY(30);
  SingleCopyLabel.Caption := CustomMessage('WinBackendSingleCopy');
  SingleCopyLabel.OnClick := @ToggleSingleCopy;

  DevelopmentWarning := TNewStaticText.Create(BackendPage);
  DevelopmentWarning.Parent := BackendPage.Surface;
  DevelopmentWarning.Top := SingleCopyLabel.Top + SingleCopyLabel.Height + ScaleY(4);
  DevelopmentWarning.Width := BackendPage.SurfaceWidth;
  DevelopmentWarning.AutoSize := False;
  DevelopmentWarning.WordWrap := True;
  DevelopmentWarning.Height := ScaleY(56);
  DevelopmentWarning.Font.Style := [fsBold];
  DevelopmentWarning.Caption := CustomMessage('WinDevelopmentWarning');
  UpdateBackendControls(nil);
end;

procedure CreateAzurePages(AfterID: Integer);
var
  Label1: TNewStaticText;
begin
  AzurePage := CreateInputQueryPage(AfterID, CustomMessage('WinAzurePageTitle'), CustomMessage('WinAzurePageDescription'), '');
  AzurePage.Add(CustomMessage('WinAzureKeyId'), False);
  AzurePage.Add(CustomMessage('WinAzureSecretsVault'), False);
  Label1 := TNewStaticText.Create(AzurePage);
  Label1.Parent := AzurePage.Surface;
  Label1.Top := AzurePage.Edits[1].Top + AzurePage.Edits[1].Height + ScaleY(12);
  Label1.Caption := CustomMessage('WinAzureCredential');
  AzureManagedRadio := TNewRadioButton.Create(AzurePage);
  AzureManagedRadio.Parent := AzurePage.Surface;
  AzureManagedRadio.Top := Label1.Top + Label1.Height + ScaleY(4);
  AzureManagedRadio.Width := AzurePage.SurfaceWidth;
  AzureManagedRadio.Caption := CustomMessage('WinAzureManagedIdentity');
  AzureManagedRadio.Checked := True;
  AzureCertificateRadio := TNewRadioButton.Create(AzurePage);
  AzureCertificateRadio.Parent := AzurePage.Surface;
  AzureCertificateRadio.Top := AzureManagedRadio.Top + AzureManagedRadio.Height + ScaleY(4);
  AzureCertificateRadio.Width := AzurePage.SurfaceWidth;
  AzureCertificateRadio.Caption := CustomMessage('WinAzureClientCertificate');

  AzureCredentialPage := CreateInputQueryPage(AzurePage.ID, CustomMessage('WinAzurePageTitle'), CustomMessage('WinAzureCredentialPageDescription'), '');
  AzureCredentialPage.Add(CustomMessage('WinAzureTenant'), False);
  AzureCredentialPage.Add(CustomMessage('WinAzureClient'), False);
  AzureCredentialPage.Add(CustomMessage('WinAzureCertificate'), False);
end;

procedure CreateCertificatePage(AfterID: Integer);
var
  Filter: String;
begin
  Filter := CustomMessage('WinCertificateFilter');
  CertificatePage := CreateInputFilePage(AfterID, CustomMessage('WinCertificatesPageTitle'), CustomMessage('WinCertificatesPageDescription'),
    CustomMessage('WinCertificatesSubCaption'));
  CertificatePage.Add(CustomMessage('WinServerCertificate'), Filter, '.pem');
  CertificatePage.Add(CustomMessage('WinServerKey'), Filter, '.pem');
  CertificatePage.Add(CustomMessage('WinClientCa'), Filter, '.pem');
  CopyCertificatesCheck := TNewCheckBox.Create(CertificatePage);
  CopyCertificatesCheck.Parent := CertificatePage.Surface;
  CopyCertificatesCheck.Caption := CustomMessage('WinCopyCertificates');
  CopyCertificatesCheck.Top := CertificatePage.Edits[2].Top + CertificatePage.Edits[2].Height + ScaleY(10);
  CopyCertificatesCheck.Width := CertificatePage.SurfaceWidth;
  CopyCertificatesCheck.Height := ScaleY(21);
  CopyCertificatesCheck.Checked := True;
end;

{ Only characters that are safe on the command line of the helper (the server checks the names again) }
function HostNamesValid(const Value: String): Boolean;
var
  I: Integer;
  C: String;
begin
  Result := Trim(Value) <> '';
  for I := 1 to Length(Value) do
  begin
    C := Copy(Value, I, 1);
    if (Pos(C, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-,; ') = 0) then
      Result := False;
  end;
end;

procedure UpdateCertChoiceControls(Sender: TObject);
begin
  CertHostsEdit.Enabled := CertGenerateRadio.Checked;
  CertHostsLabel.Enabled := CertGenerateRadio.Checked;
end;

{ Own certificates, or certificates generated for a trial (a certificate authority, a server certificate and a client certificate) }
procedure CreateCertChoicePage(AfterID: Integer);
begin
  CertChoicePage := CreateCustomPage(AfterID, CustomMessage('WinCertChoicePageTitle'), CustomMessage('WinCertChoicePageDescription'));
  CertHaveRadio := TNewRadioButton.Create(CertChoicePage);
  CertHaveRadio.Parent := CertChoicePage.Surface;
  CertHaveRadio.Top := 0;
  CertHaveRadio.Width := CertChoicePage.SurfaceWidth;
  CertHaveRadio.Caption := CustomMessage('WinCertHave');
  CertHaveRadio.Checked := True;
  CertHaveRadio.OnClick := @UpdateCertChoiceControls;
  CertGenerateRadio := TNewRadioButton.Create(CertChoicePage);
  CertGenerateRadio.Parent := CertChoicePage.Surface;
  CertGenerateRadio.Top := CertHaveRadio.Top + CertHaveRadio.Height + ScaleY(8);
  CertGenerateRadio.Width := CertChoicePage.SurfaceWidth;
  CertGenerateRadio.Caption := CustomMessage('WinCertGenerate');
  CertGenerateRadio.OnClick := @UpdateCertChoiceControls;
  CertHostsLabel := TNewStaticText.Create(CertChoicePage);
  CertHostsLabel.Parent := CertChoicePage.Surface;
  CertHostsLabel.Top := CertGenerateRadio.Top + CertGenerateRadio.Height + ScaleY(12);
  CertHostsLabel.Left := ScaleX(18);
  CertHostsLabel.Caption := CustomMessage('WinCertHosts');
  CertHostsEdit := TNewEdit.Create(CertChoicePage);
  CertHostsEdit.Parent := CertChoicePage.Surface;
  CertHostsEdit.Top := CertHostsLabel.Top + CertHostsLabel.Height + ScaleY(4);
  CertHostsEdit.Left := ScaleX(18);
  CertHostsEdit.Width := CertChoicePage.SurfaceWidth - ScaleX(18);
  CertHostsEdit.Text := GetComputerNameString;
  CertNote := TNewStaticText.Create(CertChoicePage);
  CertNote.Parent := CertChoicePage.Surface;
  CertNote.Top := CertHostsEdit.Top + CertHostsEdit.Height + ScaleY(14);
  CertNote.Width := CertChoicePage.SurfaceWidth;
  CertNote.AutoSize := False;
  CertNote.WordWrap := True;
  CertNote.Height := ScaleY(70);
  CertNote.Caption := CustomMessage('WinCertGenerateNote');
  UpdateCertChoiceControls(nil);
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  ShownLicense := -1;
  IsUpdate := RegQueryStringValue(HKLM64, '{#UninstallKey}', 'DisplayVersion', PreviousVersion);
  if IsUpdate then
    Log('KeysGateway ' + PreviousVersion + ' is installed; this is an upgrade or repair to {#AppVersion}; the configuration pages are skipped.')
  else
    Log('Fresh installation of KeysGateway {#AppVersion}.');
end;

{ Check of [InstallDelete]: an earlier installation is registered (upgrade or repair) and the installation folder holds
  its KeysGateway.Server.exe (an upgrade given another /DIR deletes nothing there) }
function IsUpgradeOrRepair: Boolean;
begin
  Result := IsUpdate and FileExists(ExpandConstant('{app}\KeysGateway.Server.exe'));
end;

procedure CreateLicenseTypePage;
var
  I, Index: Integer;
  Value: String;
begin
  { Before the license page: the question decides which license text it shows. }
  LicenseTypePage := CreateInputOptionPage(wpWelcome, CustomMessage('WinLicenseTypePageTitle'), CustomMessage('WinLicenseTypePageDescription'),
    CustomMessage('CommonLicenseTypePrompt'), True, False);
  LicenseTypePage.Add(CustomMessage('CommonLicenseNoncommercial'));
  LicenseTypePage.Add(CustomMessage('CommonLicenseTrial'));
  LicenseTypePage.Add(CustomMessage('CommonLicenseInternal'));
  LicenseTypePage.Add(CustomMessage('CommonLicensePublic'));
  { No default: the choice is the user's. /LICENSE=<id> (silent or not) or the type of the installed version preselects. }
  for I := LicenseNoncommercial to LicensePublic do
    LicenseTypePage.Values[I] := False;
  Value := GetSwitchValue('/LICENSE=');
  if Value = '' then
    Value := GetPreviousData('LicenseType', '');
  Index := LicenseTypeIndex(Value);
  if Index >= 0 then
    LicenseTypePage.Values[Index] := True;
end;

procedure InitializeWizard;
var
  Value: String;
begin
  CreateLicenseTypePage;
  DataDirPage := CreateInputDirPage(wpSelectDir, CustomMessage('WinDataDirectoryPageTitle'), CustomMessage('WinDataDirectoryPageDescription'),
    CustomMessage('WinDataDirectoryPageSubCaption'), False, '');
  DataDirPage.Add(CustomMessage('CommonDataDirectoryPrompt'));
  Value := GetPreviousData('DataDir', '');
  if Value = '' then
  begin
    Value := GetSwitchPath('/DATADIR=');
    if Value = '' then
      Value := DefaultDataDir;
  end
  else if GetSwitchValue('/DATADIR=') <> '' then
    Log('/DATADIR is ignored: the installed data directory ' + Value + ' is kept.');
  DataDirPage.Values[0] := Value;

  CreateEndpointsPage(DataDirPage.ID);
  CreateBackendPage(EndpointsPage.ID);
  AwsPage := CreateInputQueryPage(BackendPage.ID, CustomMessage('WinAwsPageTitle'), CustomMessage('WinAwsPageDescription'), '');
  AwsPage.Add(CustomMessage('WinAwsRegion'), False);
  AwsPage.Add(CustomMessage('WinAwsKey'), False);
  AwsPage.Add(CustomMessage('WinAwsPrefix'), False);
  CreateAzurePages(AwsPage.ID);
  CreateCertChoicePage(AzureCredentialPage.ID);
  CreateCertificatePage(CertChoicePage.ID);
  UpdateEndpointControls(nil);
end;

{ The firewall rule also covers the Public network profile: /FIREWALLPUBLIC, or kept from the installation that is
  updated. By default it covers the Domain and Private profiles only. }
function FirewallPublic: Boolean;
begin
  Result := HasSwitch('/FIREWALLPUBLIC') or (IsUpdate and (GetPreviousData('FirewallPublic', '0') = '1'));
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
var
  Firewall: String;
begin
  SetPreviousData(PreviousDataKey, 'DataDir', DataDir);
  SetPreviousData(PreviousDataKey, 'LicenseType', LicenseTypeId(SelectedLicense));
  if IsUpdate then
    Firewall := GetPreviousData('Firewall', '1')
  else if FirewallCheck.Checked then
    Firewall := '1'
  else
    Firewall := '0';
  SetPreviousData(PreviousDataKey, 'Firewall', Firewall);
  if FirewallPublic then
    SetPreviousData(PreviousDataKey, 'FirewallPublic', '1')
  else
    SetPreviousData(PreviousDataKey, 'FirewallPublic', '0');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = DataDirPage.ID) or (PageID = EndpointsPage.ID) or (PageID = BackendPage.ID) or (PageID = AwsPage.ID) or
     (PageID = AzurePage.ID) or (PageID = AzureCredentialPage.ID) or (PageID = CertChoicePage.ID) or (PageID = CertificatePage.ID) then
  begin
    if IsUpdate then
      Result := True
    { Silent: only the data directory (/DATADIR) applies; the configuration comes from /CONFIG or is added later. }
    else if WizardSilent and (PageID <> DataDirPage.ID) then
      Result := True
    else if PageID = AwsPage.ID then
      Result := not BackendUsesAws
    else if PageID = AzurePage.ID then
      Result := not BackendUsesAzure
    else if PageID = AzureCredentialPage.ID then
      Result := not (BackendUsesAzure and AzureCertificateRadio.Checked)
    else if PageID = CertificatePage.ID then
      Result := CertGenerateRadio.Checked;
  end;
end;

function CheckPort(Check: TNewCheckBox; Edit: TNewEdit): Boolean;
var
  Port: Integer;
begin
  Result := True;
  if not Check.Checked then
    Exit;
  Port := StrToIntDef(Trim(Edit.Text), -1);
  if (Port < 1) or (Port > 65535) then
  begin
    MsgBox(Msg('CommonPortRange', ['1', '65535']), mbError, MB_OK);
    WizardForm.ActiveControl := Edit;
    Result := False;
  end;
end;

function PortOf(Check: TNewCheckBox; Edit: TNewEdit): Integer;
begin
  if Check.Checked then
    Result := StrToIntDef(Trim(Edit.Text), -1)
  else
    Result := -1;
end;

function RequireValue(const Value, Caption: String): Boolean;
begin
  Result := Trim(Value) <> '';
  if not Result then
    MsgBox(Msg('WinValueRequired', [Caption]), mbError, MB_OK);
end;

{ True when Path is Folder or inside it }
function IsInside(const Path, Folder: String): Boolean;
begin
  Result := (Folder <> '') and (Pos(Uppercase(AddBackslash(Folder)), Uppercase(AddBackslash(Path))) = 1);
end;

{ True when the folder does not exist, is empty, or holds a database (*.db) kept from an earlier installation }
function DataDirUsable(const Path: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := True;
  if not DirExists(Path) then
    Exit;
  if FindFirst(AddBackslash(Path) + '*.db', FindRec) then
  try
    repeat
      if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
        Exit;
    until not FindNext(FindRec);
  finally
    FindClose(FindRec);
  end;
  if FindFirst(AddBackslash(Path) + '*', FindRec) then
  try
    repeat
      if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
      begin
        Result := False;
        Exit;
      end;
    until not FindNext(FindRec);
  finally
    FindClose(FindRec);
  end;
end;

{ The page check; kg-setup.ps1 checks the same (and more) again before any file is copied. }
function CheckDataDir(const Path: String): Boolean;
var
  ProgramData, Profiles: String;
begin
  ProgramData := RemoveBackslash(ExpandConstant('{commonappdata}'));
  Profiles := ExtractFileDir(RemoveBackslash(GetEnv('PUBLIC')));
  Result := (Length(Path) > 3) and (Copy(Path, 2, 2) = ':\') and (Pos('"', Path) = 0) and
    not IsInside(Path, ExpandConstant('{win}')) and not IsInside(Path, ExpandConstant('{app}')) and
    not IsInside(Path, ExpandConstant('{commonpf}')) and not IsInside(Path, ExpandConstant('{commonpf32}')) and
    not ((Profiles <> '') and IsInside(Path, Profiles)) and
    not (IsInside(Path, ProgramData) and not IsInside(Path, ProgramData + '\KeysGateway'));
  if not Result then
  begin
    Log(Msg('WinDataDirectoryInvalid', [Path]));
    SuppressibleMsgBox(Msg('WinDataDirectoryInvalid', [Path]), mbError, MB_OK, IDOK);
  end
  else if not IsUpdate and not DataDirUsable(Path) then
  begin
    Result := False;
    Log(Msg('WinHelperDataDirNotEmpty', [Path]));
    SuppressibleMsgBox(Msg('WinHelperDataDirNotEmpty', [Path]), mbError, MB_OK, IDOK);
  end;
end;

function CheckFiles(const Value: String): Boolean;
var
  Items: TArrayOfString;
  I: Integer;
begin
  Result := True;
  Items := StringSplit(Value, [';'], stExcludeEmpty);
  for I := 0 to GetArrayLength(Items) - 1 do
    if not FileExists(Trim(Items[I])) then
    begin
      MsgBox(Msg('WinFileNotFound', [Trim(Items[I])]), mbError, MB_OK);
      Result := False;
      Exit;
    end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  K, V, H: Integer;
begin
  Result := True;
  if CurPageID = LicenseTypePage.ID then
  begin
    { A silent installation has no one to ask: PrepareToInstall refuses it without a license type. }
    if (SelectedLicense < 0) and not WizardSilent then
    begin
      MsgBox(CustomMessage('WinLicenseTypeRequired'), mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = DataDirPage.ID then
    Result := CheckDataDir(DataDir)
  else if CurPageID = EndpointsPage.ID then
  begin
    Result := CheckPort(KmipCheck, KmipEdit) and CheckPort(VaultCheck, VaultEdit) and CheckPort(HealthCheck, HealthEdit);
    if Result and not KmipCheck.Checked and not VaultCheck.Checked then
    begin
      MsgBox(CustomMessage('WinNoEndpoint'), mbError, MB_OK);
      Result := False;
    end;
    K := PortOf(KmipCheck, KmipEdit);
    V := PortOf(VaultCheck, VaultEdit);
    H := PortOf(HealthCheck, HealthEdit);
    if Result and (((K > 0) and ((K = V) or (K = H))) or ((V > 0) and (V = H))) then
    begin
      MsgBox(CustomMessage('WinPortDuplicate'), mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = BackendPage.ID then
  begin
    if BackendIsLocal and not SingleCopyCheck.Checked then
    begin
      MsgBox(CustomMessage('WinBackendSingleCopyRequired'), mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = AwsPage.ID then
    Result := RequireValue(AwsPage.Values[0], AwsPage.PromptLabels[0].Caption) and RequireValue(AwsPage.Values[1], AwsPage.PromptLabels[1].Caption)
  else if CurPageID = AzurePage.ID then
  begin
    Result := RequireValue(AzurePage.Values[0], AzurePage.PromptLabels[0].Caption);
    if Result and (SelectedBackend = BackendAzure) then
      Result := RequireValue(AzurePage.Values[1], AzurePage.PromptLabels[1].Caption);
  end
  else if CurPageID = AzureCredentialPage.ID then
    Result := RequireValue(AzureCredentialPage.Values[0], AzureCredentialPage.PromptLabels[0].Caption) and
      RequireValue(AzureCredentialPage.Values[1], AzureCredentialPage.PromptLabels[1].Caption) and
      RequireValue(AzureCredentialPage.Values[2], AzureCredentialPage.PromptLabels[2].Caption) and
      CheckFiles(AzureCredentialPage.Values[2])
  else if CurPageID = CertChoicePage.ID then
  begin
    if CertGenerateRadio.Checked and not HostNamesValid(CertHostsEdit.Text) then
    begin
      MsgBox(CustomMessage('WinCertHostsInvalid'), mbError, MB_OK);
      WizardForm.ActiveControl := CertHostsEdit;
      Result := False;
    end;
  end
  else if CurPageID = CertificatePage.ID then
    Result := CheckFiles(CertificatePage.Values[0]) and CheckFiles(CertificatePage.Values[1]) and CheckFiles(CertificatePage.Values[2]);
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo + NewLine + NewLine + CustomMessage('CommonDataDirectoryPrompt') + ':' + NewLine + Space + DataDir;
  if not IsUpdate and CertGenerateRadio.Checked then
    Result := Result + NewLine + NewLine + CustomMessage('WinCertChoicePageTitle') + ':' + NewLine + Space + CustomMessage('WinCertGenerate');
  if SelectedLicense >= 0 then
    Result := Result + NewLine + NewLine + CustomMessage('CommonLicenseTypePrompt') + ':' + NewLine + Space + LicenseTypePage.CheckListBox.ItemCaption[SelectedLicense];
  if not IsUpdate then
    Result := Result + NewLine + NewLine + CustomMessage('CommonBackendPrompt') + ':' + NewLine + Space + BackendPage.CheckListBox.ItemCaption[SelectedBackend];
end;

{ ------------------------------------------------------------------ installation }

procedure AddItem(var Items: TArrayOfString; const S: String);
begin
  SetArrayLength(Items, GetArrayLength(Items) + 1);
  Items[GetArrayLength(Items) - 1] := S;
end;

procedure AddPortArguments(var Items: TArrayOfString; Check: TNewCheckBox; Edit: TNewEdit; const Name: String);
begin
  if Check.Checked then
  begin
    AddItem(Items, '--' + Name + '-port');
    AddItem(Items, Trim(Edit.Text));
  end
  else
    AddItem(Items, '--no-' + Name);
end;

{ The 'config init' choices of the wizard, one per line (paths and identifiers only, no secret) }
function WriteInitArguments(const FileName: String): Boolean;
var
  Items, CaFiles: TArrayOfString;
  I: Integer;
begin
  AddItem(Items, '--backend');
  case SelectedBackend of
    BackendAws: AddItem(Items, 'aws');
    BackendAzure: AddItem(Items, 'azure');
    BackendSqliteAws: AddItem(Items, 'sqlite-aws');
    BackendSqliteAzure: AddItem(Items, 'sqlite-azure');
  else
    AddItem(Items, 'development');
  end;
  if BackendIsLocal then
    AddItem(Items, '--acknowledge-single-copy');
  if BackendUsesAws then
  begin
    AddItem(Items, '--aws-region');
    AddItem(Items, Trim(AwsPage.Values[0]));
    AddItem(Items, '--aws-kms-key');
    AddItem(Items, Trim(AwsPage.Values[1]));
    if Trim(AwsPage.Values[2]) <> '' then
    begin
      AddItem(Items, '--aws-prefix');
      AddItem(Items, Trim(AwsPage.Values[2]));
    end;
  end;
  if BackendUsesAzure then
  begin
    AddItem(Items, '--azure-key-id');
    AddItem(Items, Trim(AzurePage.Values[0]));
    if (SelectedBackend = BackendAzure) and (Trim(AzurePage.Values[1]) <> '') then
    begin
      AddItem(Items, '--azure-secrets-vault');
      AddItem(Items, Trim(AzurePage.Values[1]));
    end;
    AddItem(Items, '--azure-credential');
    if AzureCertificateRadio.Checked then
    begin
      AddItem(Items, 'ClientCertificate');
      AddItem(Items, '--azure-tenant-id');
      AddItem(Items, Trim(AzureCredentialPage.Values[0]));
      AddItem(Items, '--azure-client-id');
      AddItem(Items, Trim(AzureCredentialPage.Values[1]));
      AddItem(Items, '--azure-certificate');
      AddItem(Items, Trim(AzureCredentialPage.Values[2]));
    end
    else
      AddItem(Items, 'ManagedIdentity');
  end;
  AddPortArguments(Items, KmipCheck, KmipEdit, 'kmip');
  AddPortArguments(Items, VaultCheck, VaultEdit, 'vault');
  AddPortArguments(Items, HealthCheck, HealthEdit, 'health');
  if not CertGenerateRadio.Checked and (Trim(CertificatePage.Values[0]) <> '') then
  begin
    AddItem(Items, '--server-cert');
    AddItem(Items, Trim(CertificatePage.Values[0]));
  end;
  if not CertGenerateRadio.Checked and (Trim(CertificatePage.Values[1]) <> '') then
  begin
    AddItem(Items, '--server-key');
    AddItem(Items, Trim(CertificatePage.Values[1]));
  end;
  if CertGenerateRadio.Checked then
    SetArrayLength(CaFiles, 0)
  else
    CaFiles := StringSplit(CertificatePage.Values[2], [';'], stExcludeEmpty);
  for I := 0 to GetArrayLength(CaFiles) - 1 do
    if Trim(CaFiles[I]) <> '' then
    begin
      AddItem(Items, '--client-ca');
      AddItem(Items, Trim(CaFiles[I]));
    end;
  Result := SaveStringsToUTF8File(FileName, Items, False);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Params, Value: String;
begin
  Result := '';
  { The license type: chosen on its page, or given with /LICENSE= in a silent installation (which has no page to ask on). }
  if SelectedLicense < 0 then
  begin
    Value := GetSwitchValue('/LICENSE=');
    if Value <> '' then
    begin
      Log('License type refused: invalid value ' + Value);
      Result := Msg('WinLicenseTypeSwitchInvalid', [Value]);
    end
    else
    begin
      Log('License type refused: none given');
      Result := Msg('WinLicenseTypeSwitchRequired', ['{#RepositoryUrl}']);
    end;
    Log(Result);
    Exit;
  end;
  Log('License type: ' + LicenseTypeId(SelectedLicense) + ' (its terms were accepted).');
  { Before any file is copied: refuse planted folders (fresh installation), create or protect the installation,
    configuration, log and data folders, and stop the service. }
  ExtractTemporaryFile('kg-setup.ps1');
  Params := ' -DataDir ' + Q(DataDir);
  if not IsUpdate then
    Params := Params + ' -Fresh';
  Code := RunHelper(ExpandConstant('{tmp}\kg-setup.ps1'), 'Prepare', Params);
  WasRunning := HasHelperMessage('ServiceStopped');
  StoppedBySetup := WasRunning;
  if Code <> 0 then
  begin
    Result := HelperSummary;
    if HasHelperMessage('ServiceStopFailed') then
      Result := Result + #13#10 + Msg('WinStopFailed', [SetupLogFile]);
  end;
end;

procedure ConfigureAndStart;
var
  Params, Value, ArgsFile: String;
  Code: Integer;
  Firewall, ConfigOk: Boolean;
begin
  Params := ' -DataDir ' + Q(DataDir);
  Value := GetSwitchPath('/CONFIG=');
  if Value <> '' then
    Params := Params + ' -ConfigFile ' + Q(Value);
  Value := GetSwitchPath('/PEPPERFILE=');
  if Value <> '' then
    Params := Params + ' -PepperFile ' + Q(Value);
  if not IsUpdate and not WizardSilent and (GetSwitchValue('/CONFIG=') = '') then
  begin
    ArgsFile := ExpandConstant('{tmp}\kg-init-arguments.txt');
    if WriteInitArguments(ArgsFile) then
    begin
      Params := Params + ' -InitArgsFile ' + Q(ArgsFile);
      if CertGenerateRadio.Checked then
        Params := Params + ' -GenerateCertificates -CertificateHosts ' + Q(Trim(CertHostsEdit.Text))
      else if CopyCertificatesCheck.Checked then
        Params := Params + ' -CopyCertificates';
    end;
  end;
  if HasSwitch('/NOFIREWALL') then
    Firewall := False
  else if IsUpdate then
    Firewall := GetPreviousData('Firewall', '1') = '1'
  else
    Firewall := FirewallCheck.Checked;
  if Firewall then
  begin
    Params := Params + ' -Firewall';
    if FirewallPublic then
      Params := Params + ' -FirewallPublic';
  end;

  WizardForm.StatusLabel.Caption := CustomMessage('WinConfiguring');
  // The copy in the temporary folder (extracted by PrepareToInstall) runs, not the one in the installation folder.
  Code := RunHelper(ExpandConstant('{tmp}\kg-setup.ps1'), 'Configure', Params);
  ConfigOk := Code = 0;
  CertificateNote := HelperMessageText('CertificatesGenerated');
  if Code = 2 then
  begin
    ConfigureFailed := True;
    ResultText := HelperSummary + #13#10 + Msg('WinConfigureFailed', [SetupLogFile]);
    SuppressibleMsgBox(ResultText, mbError, MB_OK, IDOK);
  end
  else if HasHelperMessage('ConfigMissing') then
    ResultText := Msg('WinNoConfiguration', [ConfigDir + '\appsettings.json'])
  else if not ConfigOk then
    ResultText := Msg('CommonServiceNotStarted', [SetupLogFile]);

  if not ConfigOk then
    NotStarted := True
  else if HasSwitch('/NOSTART') then
    ResultText := CustomMessage('WinServiceNotStartedByRequest')
  else if IsUpdate and not WasRunning then
    ResultText := CustomMessage('WinServiceKeptStopped')
  else
  begin
    WizardForm.StatusLabel.Caption := CustomMessage('WinStartingService');
    Code := RunHelper(ExpandConstant('{tmp}\kg-setup.ps1'), 'Start', ' -DataDir ' + Q(DataDir));
    if Code = 0 then
      ResultText := CustomMessage('CommonServiceStarted')
    else
    begin
      NotStarted := True;
      ResultText := Msg('WinHelperServiceStartFailed', [SetupLogFile]);
    end;
  end;
  // Only Public networks are connected (typical of cloud VMs): the firewall rule for Domain and Private applies to none.
  if HasHelperMessage('FirewallPublicNetwork') then
    ResultText := ResultText + #13#10#13#10 + HelperMessageText('FirewallPublicNetwork');
  Log(ResultText);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    FilesTouched := True
  else if CurStep = ssPostInstall then
    ConfigureAndStart;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpLicense then
    ShowChosenLicense
  else if CurPageID = wpFinished then
  begin
    if ResultText <> '' then
      WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + ResultText;
    if CertificateNote <> '' then
      WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + CertificateNote;
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
      Msg('CommonGuide', [ExpandConstant('{app}\docs\README.md'), '{#GuideUrl}']);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if ConfigureFailed then
    Result := ConfigureFailedExitCode
  else if NotStarted then
    Result := NotStartedExitCode
  else
    Result := 0;
end;

procedure DeinitializeSetup;
var
  Code: Integer;
begin
  { Rollback: no file was replaced yet, so the service that setup stopped can run again. }
  if StoppedBySetup and not FilesTouched then
  begin
    Log('No file was changed; starting the service that setup stopped.');
    Exec(ExpandConstant('{sys}\sc.exe'), 'start KeysGateway', ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

{ ------------------------------------------------------------------ uninstallation }

function InitializeUninstall: Boolean;
begin
  Result := True;
  if not RegQueryStringValue(HKLM64, '{#UninstallKey}', 'Inno Setup CodeFile: DataDir', UninstallDataDir) or (UninstallDataDir = '') then
    UninstallDataDir := DefaultDataDir;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Purge: Boolean;
  Installed, Helper, Text: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    // The installed helper runs where it is: the installation folder can be changed only by SYSTEM and administrators
    // (the same trust as the server it installed), and its files are deleted only after this step. No copy is made in
    // a temporary folder, which other accounts may be able to write to (C:\Windows\Temp when the uninstaller runs as
    // SYSTEM on older Windows versions).
    Installed := ExpandConstant('{app}\setup\kg-setup.ps1');
    Helper := Installed;
    if not FileExists(Installed) then
      Helper := '';
    if Helper <> '' then
    begin
      RunHelper(Helper, 'Remove', ' -DataDir ' + Q(UninstallDataDir));
      // The development key of an evaluation configuration was deleted with the service; the data is kept.
      Text := HelperMessageText('DevelopmentKeyRemoved');
      if (Text <> '') and not UninstallSilent then
        MsgBox(Text, mbInformation, MB_OK);
    end
    else
      Log('kg-setup.ps1 is missing; the service is not removed.');
    Purge := HasSwitch('/PURGECONFIG');
    if not Purge and not UninstallSilent then
      Purge := MsgBox(Msg('WinUninstallPurgeQuestion', [ConfigDir, LogDir]), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    if Purge and (Helper <> '') then
    begin
      RunHelper(Helper, 'Purge', ' -DataDir ' + Q(UninstallDataDir));
      // A folder that was kept (a process of the service account could not be ended, or the folder holds a link) or
      // a failure: the user has to delete the folders. A silent uninstallation has only its log (RunHelper wrote it).
      Text := HelperMessageTexts('PurgeBusy') + HelperMessageTexts('PurgeRefused') + HelperMessageTexts('Failed');
      if (Text <> '') and not UninstallSilent then
        MsgBox(Trim(Text), mbError, MB_OK);
    end
    else
      Log('The configuration and the logs are kept.');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    Text := Msg('CommonDataDirectoryKept', [UninstallDataDir]);
    Log(Text);
    if not UninstallSilent then
      MsgBox(Text, mbInformation, MB_OK);
  end;
end;
