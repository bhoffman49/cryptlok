unit OPD.SequoiaEngine;

{ Second engine: RFC 9580 (v6) keys, including post-quantum ML-DSA / ML-KEM keys, through Sequoia's sq.exe
  (sq 1.5.0, bundled in the Sequoia folder next to CryptLok.exe).  GnuPG can't read v6 keys, so TDualEngine
  (OPD.DualEngine) sends everything about v6 keys here and everything else to TGpgEngine.

  Every sq call: "--cli-version 1.5.0 --batch --overwrite --home=<data>\sequoia", with GNUPGHOME set to an empty
  folder and PATH = the Sequoia folder + System32, so sq never looks at the user's real GnuPG (sq probes a
  gpg-agent key store through gpgconf on PATH).  Passwords go through a one-shot named pipe
  (--password-file=\\.\pipe\<random>), never a file.  sq has no machine-readable output: the key list is read
  from its certificate store (pgp.cert.d) by OPD.PgpPackets; only its exit code and a few status lines are used.

  Only v6 certificates are listed and imported here; a v4 key always belongs to GnuPG (one source of truth). }

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, OPD.Engine;

const
  SQ_NOT_YET = 'This is not available for RFC 9580 (v6) keys yet';

type
  TSequoiaEngine = class(TInterfacedObject, IKeyEngine)
  private
    FExe: string;
    FHome: string;
    FArmorVersion, FArmorComment: string;
    FEnv: string;
    function Run(const AArgs: array of string; const APasswords: array of TBytes;
      out AOut, AErr: string; out AExit: Integer): Boolean;
    function BuildEnvironment: string;
    function CertDir: string;
    function SoftKeyFile(const AFingerprint: string): string;
    function TrustFile: string;
    function V6Only(const AFileName, AOutFile: string; out ACerts: TArray<string>): Boolean;
    function Verify(const AArgs: TArray<string>; const AScanFile: string): TCryptoResult;
    function LiteralFileName(const AInFile: string; const APassphrase: TBytes): string; overload;
    function LiteralFileName(const AInFile: string; const APassphrase: TBytes; out ASignedOn: TDateTime): string; overload;
  public
    constructor Create(const AHomeDir: string = ''; const AExe: string = '');
    { the cert file sq keeps for a fingerprint ('' when it is not there) }
    function CertFile(const AFingerprint: string): string;
    { where sq keeps the revocation certificate it made with a key (may not exist) }
    function RevocationFile(const AFingerprint: string): string;
    function HasSecretKey(const AFingerprint: string): Boolean;
    { True when sq's web of trust fully authenticates the key (one of its user IDs) }
    function IsAuthenticated(const AFingerprint: string): Boolean;
    { the trust level CryptLok set for a key: u f m n, or '-' for none }
    function TrustOf(const AFingerprint: string): Char;
    function ExePath: string;
    { IKeyEngine }
    function EngineName: string;
    function Available(out Info: string): Boolean;
    function HomeDir: string;
    procedure SetArmorHeaders(const AVersion, AComment: string);
    function ListKeys: TKeyInfoArray;
    function LastListError: string;
    function PreviewFile(const AFileName: string): TKeyInfoArray;
    function ImportFile(const AFileName: string; const APassphrase: TBytes): TImportReport;
    function HasUnsupportedKey(const AFileName: string): Boolean;
    function CheckPassphrase(const AFingerprint: string; const APassphrase: TBytes;
      out AReason: string): Boolean;
    function EncryptText(const AText: string; const ARecipients: TArray<string>;
      const ASigner: string; const APassphrase: TBytes): TCryptoResult;
    function SignText(const AText, ASigner: string; const APassphrase: TBytes): TCryptoResult;
    function DecryptText(const AText: string; const APassphrase: TBytes): TCryptoResult;
    function MessageRecipients(const AText: string): TArray<string>;
    function FileRecipients(const AFileName: string): TArray<string>;
    function EncryptFile(const AInFile, AOutFile: string;
      const ARecipients: TArray<string>): TCryptoResult;
    function DecryptFile(const AInFile, AOutFile: string;
      const APassphrase: TBytes): TCryptoResult;
    function EncryptFileAdv(const AInFile, AOutFile, AInnerName: string;
      const ARecipients: TArray<string>; const ASigner: string;
      const ASignerPass, ASymPass: TBytes; ACompress: Boolean): TCryptoResult;
    function DecryptFileEx(const AInFile, AOutFile: string;
      const APassphrase: TBytes): TCryptoResult;
    function ExportPublicKey(const AFingerprint: string): TCryptoResult;
    function DeleteKey(const AFingerprint: string; AIncludingSecret: Boolean): TCryptoResult;
    function SetOwnerTrust(const AFingerprint: string; ATrust: Char): TCryptoResult;
    function SignKey(const AFingerprint, ASignerFingerprint: string; ALocal: Boolean;
      const APassphrase: TBytes): TCryptoResult;
    function ListCertifications(const AFingerprint: string): TArray<TCertInfo>;
    function VerifyDetached(const ASigFile, ADataFile: string): TCryptoResult;
    function SignFile(const AFile, ASignerFingerprint, ASigFile: string; AArmor: Boolean;
      const APassphrase: TBytes): TCryptoResult;
    function GenerateKey(const AName, AEmail: string; ABits, AExpireDays: Integer;
      const APassphrase: TBytes): TCryptoResult;
    { APrimaryAlgo = a cipher suite from PQ6_SUITE (e.g. 'mldsa65-ed25519'); ASubAlgo is not used: the suite
      decides the encryption subkey.  Result.Text = the new fingerprint. }
    function GenerateKeyAlgo(const AName, AEmail, APrimaryAlgo, ASubAlgo: string; AExpireDays: Integer;
      const APassphrase: TBytes): TCryptoResult;
    function AddEncryptionSubkey(const AFingerprint, ASubAlgo: string; AExpireDays: Integer;
      const APassphrase: TBytes): TCryptoResult;
    function ChangePassphrase(const AFingerprint: string; const AOld, ANew: TBytes): TCryptoResult;
    function AddUserId(const AFingerprint, AName, AEmail: string; const APassphrase: TBytes): TCryptoResult;
    function SetPrimaryUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
    function RevokeUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
    procedure StopAgent;
    function ReadKeyExtras(const AFingerprint: string; out APhotos: TArray<TBytes>;
      out APrefs: TKeyPrefs): Boolean;
    function AddPhotoId(const AFingerprint, AJpegFile: string; const APassphrase: TBytes): TCryptoResult;
    function RemovePhotoId(const AFingerprint: string; APhotoNumber: Integer): TCryptoResult;
    function SetKeyPreferences(const AFingerprint: string; const ACiphers, AHashes, ACompression: TArray<string>;
      const AKeyserver: string; const APassphrase: TBytes): TCryptoResult;
  end;

{ The sq.exe CryptLok uses: Sequoia\sq.exe next to CryptLok.exe ('' when it is not there). }
function FindSq: string;
{ <data folder>\sequoia }
function DefaultSequoiaHome: string;
{ Reads sq's signature status lines (decrypt / verify stderr) into R.Sig / SignedBy / SignerKeyId. }
procedure ParseSqSignatures(const AErr: string; var R: TCryptoResult);
{ The text of a clear-signed message (dash-escaping undone). }
function ClearSignedBody(const AText: string): string;

implementation

uses
  Winapi.Windows, System.IOUtils, System.StrUtils, System.Math, System.IniFiles, System.DateUtils, OPD.PgpPackets;

const
  SQ_CLI_VERSION = '1.5.0';
  PIPE_REJECT_REMOTE_CLIENTS = $00000008;
  SDDL_REVISION_1 = 1;

function ConvertStringSecurityDescriptorToSecurityDescriptorW(StringSecurityDescriptor: PWideChar;
  StringSDRevision: DWORD; out SecurityDescriptor: PSECURITY_DESCRIPTOR; SecurityDescriptorSize: PULONG): BOOL;
  stdcall; external advapi32;
function ConvertSidToStringSidW(Sid: PSID; out StringSid: PWideChar): BOOL; stdcall; external advapi32;

function FindSq: string;
begin
  Result := ExtractFilePath(ParamStr(0)) + 'Sequoia\sq.exe';
  if not FileExists(Result) then
    Result := '';
end;

function DefaultSequoiaHome: string;
begin
  Result := IncludeTrailingPathDelimiter(CryptLokDataFolder) + 'sequoia';
end;

{ The extended-length form of a path (\\?\C:\... or \\?\UNC\server\share\...).  sq writes files deep under its home
  (a revocation certificate is the home + ~110 characters, through a temporary file with a longer name), so a home of
  more than ~135 characters hit Windows' 260-character limit ("os error 3"); in this form the limit does not apply. }
function LongPathForm(const APath: string): string;
begin
  if APath.StartsWith('\\?\') then
    Result := APath
  else if APath.StartsWith('\\') then
    Result := '\\?\UNC\' + Copy(APath, 3, MaxInt)
  else if (Length(APath) >= 3) and (APath[2] = ':') and (APath[3] = '\') then
    Result := '\\?\' + APath
  else
    Result := APath;
end;

function QuoteArg(const S: string): string;
begin
  if (S <> '') and (S.IndexOfAny([' ', #9, '"']) < 0) then
    Exit(S);
  Result := '"' + StringReplace(S, '"', '\"', [rfReplaceAll]) + '"';
end;

function ReadAllBytes(const AFile: string): TBytes;
var
  FS: TFileStream;
begin
  Result := nil;
  if not FileExists(AFile) then Exit;
  FS := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, FS.Size);
    if Length(Result) > 0 then
      FS.ReadBuffer(Result[0], Length(Result));
  finally
    FS.Free;
  end;
end;

procedure WriteAllBytes(const AFile: string; const ABytes: TBytes);
var
  FS: TFileStream;
begin
  FS := TFileStream.Create(AFile, fmCreate);
  try
    if Length(ABytes) > 0 then
      FS.WriteBuffer(ABytes[0], Length(ABytes));
  finally
    FS.Free;
  end;
end;

function MakeWorkDir(const AHome: string): string;
begin
  Result := IncludeTrailingPathDelimiter(AHome) + 'tmp-' +
    TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '').Replace('-', '');
  ForceDirectories(Result);
end;

procedure RemoveWorkDir(const ADir: string);
var
  F: string;
begin
  if not DirectoryExists(ADir) then Exit;
  for F in TDirectory.GetFiles(ADir) do
    SecureDeleteFile(F);
  RemoveDir(ADir);
end;

{ Last "Error: ..." / "because: ..." lines of sq's stderr, as one readable reason. }
function SqReason(const AErr: string): string;
var
  Line, T: string;
begin
  Result := '';
  for Line in AErr.Split([#10]) do
  begin
    T := Trim(Line);
    if T.StartsWith('Error: ') then
      Result := Copy(T, 8, MaxInt)
    else if T.StartsWith('because: ') and (Result <> '') then
      Result := Result + ': ' + Copy(T, 10, MaxInt);
  end;
  if Result = '' then
  begin
    { no "Error:" line: the last thing sq said }
    for Line in AErr.Split([#10]) do
      if Trim(Line) <> '' then
        T := Trim(Line);
    Result := IfThen(T <> '', T, 'sq reported an error');
  end;
end;

{ sq can't unlock a secret key: a wrong passphrase when signing shows up as "no secret key material" for a key
  whose secret key file is there }
function SignPasswordFailure(const AErr, AKeyFile: string): Boolean;
begin
  Result := ContainsText(AErr, 'Password prompting is disabled') or
    (ContainsText(AErr, 'No secret key material') and FileExists(AKeyFile));
end;

function IsPasswordFailure(const AErr: string): Boolean;
begin
  { sq says the same for a wrong password and for none (prompting is off in --batch mode) }
  Result := ContainsText(AErr, 'Password prompting is disabled') or ContainsText(AErr, 'Bad password') or
    ContainsText(AErr, 'password is incorrect');
end;

{ ---- signature status ------------------------------------------------------------------------- }

procedure ParseSqSignatures(const AErr: string; var R: TCryptoResult);

  function After(const ALine, AMark: string; out AFpr, AName: string): Boolean;
  var
    P, Q: Integer;
    Rest: string;
  begin
    P := Pos(AMark, ALine);
    Result := P > 0;
    if not Result then Exit;
    Rest := Copy(ALine, P + Length(AMark), MaxInt);
    AFpr := '';
    while (Length(AFpr) < 64) and (Length(Rest) > Length(AFpr)) and
          CharInSet(Rest[Length(AFpr) + 1], ['0'..'9', 'A'..'F']) do
      AFpr := AFpr + Rest[Length(AFpr) + 1];
    Rest := Copy(Rest, Length(AFpr) + 1, MaxInt);
    AName := '';
    P := Pos('(', Rest);
    if (P > 0) and (P <= 2) then
    begin
      { "(Name <mail>)" possibly followed by ": reason" }
      Q := Pos('):', Rest);
      if Q = 0 then Q := LastDelimiter(')', Rest);
      if Q > P then AName := Copy(Rest, P + 1, Q - P - 1);
    end;
  end;

var
  Line, T, Fpr, Name: string;
  St: TSigStatus;
begin
  for Line in AErr.Split([#10]) do
  begin
    T := Trim(Line);
    St := ssNone;
    if After(T, 'Authenticated signature made by ', Fpr, Name) then
      St := ssGood
    else if After(T, 'allegedly made by ', Fpr, Name) then
      St := ssNoKey
    else if After(T, 'Error verifying signature made by ', Fpr, Name) then
      St := ssBad
    else if After(T, 'Can''t authenticate signature made by ', Fpr, Name) then
    begin
      { a mathematically good signature whose key isn't vouched for in sq's web of trust: like GnuPG's GOODSIG
        from a key with unknown validity.  Expired / revoked / anything else counts as not good. }
      if ContainsText(T, 'can''t be authenticated') then St := ssGood
      else if ContainsText(T, 'expired') then St := ssExpired
      else St := ssBad;
    end;
    if St = ssNone then Continue;
    { the first signature decides, but a bad one always wins }
    if (R.Sig = ssNone) or (St = ssBad) then
    begin
      R.Sig := St;
      R.SignerKeyId := KeyIdOfFpr(Fpr);
      if Name <> '' then R.SignedBy := Name
      else if Fpr <> '' then R.SignedBy := 'unknown key 0x' + Copy(Fpr, 1, 8)
      else R.SignedBy := 'unknown key';
      if (St = ssNoKey) and (Fpr <> '') then
        R.SignedBy := 'unknown key 0x' + Copy(Fpr, 1, 8);
    end;
  end;
end;

{ ---- engine ------------------------------------------------------------------------------------- }

constructor TSequoiaEngine.Create(const AHomeDir, AExe: string);
begin
  inherited Create;
  if AExe <> '' then FExe := AExe else FExe := FindSq;
  if AHomeDir <> '' then FHome := AHomeDir else FHome := DefaultSequoiaHome;
  FHome := ExcludeTrailingPathDelimiter(FHome);
  ForceDirectories(FHome);
  ForceDirectories(FHome + '\no-gnupg');       { GNUPGHOME for sq: empty, so its gpg-agent probe finds nothing }
  FEnv := BuildEnvironment;
end;

function TSequoiaEngine.ExePath: string;
begin
  Result := FExe;
end;

function TSequoiaEngine.BuildEnvironment: string;
var
  P, Start: PWideChar;
  Item, Name, SysDir: string;
  Buf: array[0..MAX_PATH] of Char;
begin
  Result := '';
  P := GetEnvironmentStringsW;
  if P <> nil then
  try
    Start := P;
    while Start^ <> #0 do
    begin
      Item := Start;
      Inc(Start, Length(Item) + 1);
      Name := UpperCase(Copy(Item, 1, Pos('=', Copy(Item, 2, MaxInt))));
      if (Name = 'PATH') or (Name = 'GNUPGHOME') or Name.StartsWith('SEQUOIA_') or (Name = 'SQ_HOME') then
        Continue;
      Result := Result + Item + #0;
    end;
  finally
    FreeEnvironmentStringsW(P);
  end;
  SetString(SysDir, Buf, GetSystemDirectory(Buf, MAX_PATH));
  Result := Result + 'PATH=' + ExcludeTrailingPathDelimiter(ExtractFilePath(FExe)) + ';' + SysDir + #0 +
    'GNUPGHOME=' + FHome + '\no-gnupg' + #0 + #0;
end;

{ A security descriptor that lets only the current user open the password pipe. }
function OwnerOnlyDescriptor(out ASD: PSECURITY_DESCRIPTOR): Boolean;
var
  Token: THandle;
  Need: DWORD;
  Buf: TBytes;
  SidStr: PWideChar;
begin
  Result := False;
  ASD := nil;
  if not OpenProcessToken(GetCurrentProcess, TOKEN_QUERY, Token) then Exit;
  try
    Need := 0;
    GetTokenInformation(Token, TokenUser, nil, 0, Need);
    if Need = 0 then Exit;
    SetLength(Buf, Need);
    if not GetTokenInformation(Token, TokenUser, @Buf[0], Need, Need) then Exit;
    if not ConvertSidToStringSidW(PTokenUser(@Buf[0])^.User.Sid, SidStr) then Exit;
    try
      Result := ConvertStringSecurityDescriptorToSecurityDescriptorW(
        PWideChar('D:P(A;;GA;;;' + string(SidStr) + ')'), SDDL_REVISION_1, ASD, nil);
    finally
      LocalFree(HLOCAL(SidStr));
    end;
  finally
    CloseHandle(Token);
  end;
end;

type
  { one password served through a named pipe; sq opens --password-file once (a second open is served too) }
  TPassPipe = record
    Name: string;
    Handle: THandle;
    Ov: TOverlapped;
    Serves: Integer;
  end;

function TSequoiaEngine.Run(const AArgs: array of string; const APasswords: array of TBytes;
  out AOut, AErr: string; out AExit: Integer): Boolean;
const
  MAX_SERVES = 3;
var
  SA, PipeSA: TSecurityAttributes;
  SD: PSECURITY_DESCRIPTOR;
  InR, InW, OutR, OutW, ErrR, ErrW: THandle;
  SI: TStartupInfo;
  PI: TProcessInformation;
  CmdLine, A: string;
  OutB, ErrB: TBytes;
  Buf: array[0..8191] of Byte;
  Avail, Got, Code: DWORD;
  Alive: Boolean;
  Pipes: array of TPassPipe;
  I, J: Integer;

  procedure Drain(AHandle: THandle; var ADest: TBytes);
  begin
    while PeekNamedPipe(AHandle, nil, 0, nil, @Avail, nil) and (Avail > 0) do
    begin
      if not ReadFile(AHandle, Buf, SizeOf(Buf), Got, nil) or (Got = 0) then
        Break;
      SetLength(ADest, Length(ADest) + Integer(Got));
      Move(Buf, ADest[Length(ADest) - Integer(Got)], Got);
    end;
  end;

  function OpenPipe(var P: TPassPipe; AFirst: Boolean): Boolean;
  var
    Flags: DWORD;
  begin
    Flags := PIPE_ACCESS_OUTBOUND or FILE_FLAG_OVERLAPPED;
    if AFirst then
      Flags := Flags or FILE_FLAG_FIRST_PIPE_INSTANCE;     { fails if anyone else already owns this name }
    P.Handle := CreateNamedPipe(PChar(P.Name), Flags, PIPE_TYPE_BYTE or PIPE_WAIT or PIPE_REJECT_REMOTE_CLIENTS,
      2, 4096, 0, 0, @PipeSA);
    Result := P.Handle <> INVALID_HANDLE_VALUE;
    if not Result then
    begin
      P.Handle := 0;
      Exit;
    end;
    ResetEvent(P.Ov.hEvent);
    if not ConnectNamedPipe(P.Handle, @P.Ov) then
      case GetLastError of
        ERROR_IO_PENDING: ;
        ERROR_PIPE_CONNECTED: SetEvent(P.Ov.hEvent);
      else
        CloseHandle(P.Handle);
        P.Handle := 0;
        Result := False;
      end;
  end;

  procedure ServePipes;
  var
    K: Integer;
    W: DWORD;
    WOv: TOverlapped;
  begin
    for K := 0 to High(Pipes) do
    begin
      if Pipes[K].Handle = 0 then
      begin
        { re-open for another read when sq asks again (the old instance may still be closing) }
        if (Pipes[K].Serves > 0) and (Pipes[K].Serves < MAX_SERVES) then
          OpenPipe(Pipes[K], False);
        Continue;
      end;
      if WaitForSingleObject(Pipes[K].Ov.hEvent, 0) <> WAIT_OBJECT_0 then
        Continue;
      FillChar(WOv, SizeOf(WOv), 0);
      WOv.hEvent := CreateEvent(nil, True, False, nil);
      try
        if Length(APasswords[K]) > 0 then
          if not WriteFile(Pipes[K].Handle, APasswords[K][0], Length(APasswords[K]), W, @WOv) and
             (GetLastError = ERROR_IO_PENDING) then
            GetOverlappedResult(Pipes[K].Handle, WOv, W, True);
        { closing our end gives sq the end of the "file"; the bytes already written stay readable }
        FlushFileBuffers(Pipes[K].Handle);
      finally
        CloseHandle(WOv.hEvent);
      end;
      CloseHandle(Pipes[K].Handle);
      Pipes[K].Handle := 0;
      Inc(Pipes[K].Serves);
    end;
  end;

begin
  AOut := '';
  AErr := '';
  AExit := -1;
  Result := False;
  if FExe = '' then
    Exit;
  SD := nil;
  FillChar(PipeSA, SizeOf(PipeSA), 0);
  PipeSA.nLength := SizeOf(PipeSA);
  SetLength(Pipes, Length(APasswords));
  for I := 0 to High(Pipes) do
  begin
    Pipes[I].Handle := 0;
    Pipes[I].Serves := 0;
    FillChar(Pipes[I].Ov, SizeOf(TOverlapped), 0);
    Pipes[I].Ov.hEvent := CreateEvent(nil, True, False, nil);
    Pipes[I].Name := '\\.\pipe\cryptlok-sq-' +
      TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '').Replace('-', '');
  end;
  try
    if Length(Pipes) > 0 then
    begin
      if not OwnerOnlyDescriptor(SD) then Exit;
      PipeSA.lpSecurityDescriptor := SD;
      PipeSA.bInheritHandle := False;
      for I := 0 to High(Pipes) do
        if not OpenPipe(Pipes[I], True) then Exit;
    end;

    CmdLine := QuoteArg(FExe) + ' --cli-version ' + SQ_CLI_VERSION + ' --batch --overwrite ' +
      QuoteArg('--home=' + LongPathForm(FHome));
    for A in AArgs do
    begin
      CmdLine := CmdLine + ' ';
      if A.Contains('{PW') then
      begin
        // the {PW0}, {PW1} ... placeholders become the pipe paths
        CmdLine := CmdLine + QuoteArg(A);
        for J := 0 to High(Pipes) do
          CmdLine := CmdLine.Replace('{PW' + IntToStr(J) + '}', Pipes[J].Name);
      end
      else
        CmdLine := CmdLine + QuoteArg(A);
    end;

    FillChar(SA, SizeOf(SA), 0);
    SA.nLength := SizeOf(SA);
    SA.bInheritHandle := True;
    if not CreatePipe(InR, InW, @SA, 0) then Exit;
    if not CreatePipe(OutR, OutW, @SA, 0) then Exit;
    if not CreatePipe(ErrR, ErrW, @SA, 0) then Exit;
    SetHandleInformation(InW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(OutR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(ErrR, HANDLE_FLAG_INHERIT, 0);

    FillChar(SI, SizeOf(SI), 0);
    SI.cb := SizeOf(SI);
    SI.dwFlags := STARTF_USESTDHANDLES or STARTF_USESHOWWINDOW;
    SI.wShowWindow := SW_HIDE;
    SI.hStdInput := InR;
    SI.hStdOutput := OutW;
    SI.hStdError := ErrW;
    UniqueString(CmdLine);
    if not CreateProcess(nil, PChar(CmdLine), nil, nil, True,
      CREATE_NO_WINDOW or CREATE_UNICODE_ENVIRONMENT, PChar(FEnv), PChar(FHome), SI, PI) then
    begin
      CloseHandle(InR); CloseHandle(InW); CloseHandle(OutR); CloseHandle(OutW);
      CloseHandle(ErrR); CloseHandle(ErrW);
      Exit;
    end;
    CloseHandle(InR);
    CloseHandle(OutW);
    CloseHandle(ErrW);
    CloseHandle(InW);            { nothing on stdin }
    try
      repeat
        ServePipes;
        Drain(OutR, OutB);
        Drain(ErrR, ErrB);
        Alive := WaitForSingleObject(PI.hProcess, 10) = WAIT_TIMEOUT;
      until not Alive;
      Drain(OutR, OutB);
      Drain(ErrR, ErrB);
      GetExitCodeProcess(PI.hProcess, Code);
      AExit := Integer(Code);
      AOut := TEncoding.UTF8.GetString(OutB);
      AErr := TEncoding.UTF8.GetString(ErrB);
      Result := True;
      { testing aid: CRYPTLOK_SQ_LOG=<file> logs each command line (passwords are never on it) and stderr }
      if GetEnvironmentVariable('CRYPTLOK_SQ_LOG') <> '' then
        try
          TFile.AppendAllText(GetEnvironmentVariable('CRYPTLOK_SQ_LOG'), '> ' + CmdLine + sLineBreak +
            'exit ' + IntToStr(AExit) + sLineBreak + AErr + sLineBreak, TEncoding.UTF8);
        except
        end;
    finally
      CloseHandle(PI.hProcess);
      CloseHandle(PI.hThread);
      CloseHandle(OutR);
      CloseHandle(ErrR);
    end;
  finally
    for I := 0 to High(Pipes) do
    begin
      if Pipes[I].Handle <> 0 then
      begin
        CancelIo(Pipes[I].Handle);
        CloseHandle(Pipes[I].Handle);
      end;
      CloseHandle(Pipes[I].Ov.hEvent);
    end;
    if SD <> nil then
      LocalFree(HLOCAL(SD));
  end;
end;

function TSequoiaEngine.EngineName: string;
begin
  Result := 'Sequoia (sq.exe)';
end;

function TSequoiaEngine.Available(out Info: string): Boolean;
var
  O, E: string;
  Code: Integer;
  Line: string;
begin
  Result := False;
  Info := 'sq.exe not found';
  if FExe = '' then Exit;
  if Run(['version'], [], O, E, Code) and (Code = 0) then
  begin
    Line := Trim(O + #10 + E);
    Line := Trim(Copy(Line, 1, Pos(#10, Line + #10) - 1));
    Info := Line + ' (' + FExe + ')';
    Result := Line.StartsWith('sq ');
  end
  else
    Info := 'sq.exe did not start: ' + FExe;
end;

function TSequoiaEngine.HomeDir: string;
begin
  Result := FHome;
end;

procedure TSequoiaEngine.SetArmorHeaders(const AVersion, AComment: string);
var
  C: string;
begin
  C := Trim(AComment.Replace(#13#10, ' ').Replace(#13, ' ').Replace(#10, ' '));
  if Length(C) > 200 then
    C := Copy(C, 1, 200);
  FArmorVersion := Trim(AVersion.Replace(#13, ' ').Replace(#10, ' '));
  FArmorComment := C;
end;

function TSequoiaEngine.CertDir: string;
begin
  Result := FHome + '\data\pgp.cert.d';
end;

function TSequoiaEngine.CertFile(const AFingerprint: string): string;
var
  F: string;
begin
  F := LowerCase(AFingerprint);
  Result := '';
  if Length(F) < 3 then Exit;
  Result := CertDir + '\' + Copy(F, 1, 2) + '\' + Copy(F, 3, MaxInt);
  if not FileExists(Result) then
    Result := '';
end;

function TSequoiaEngine.SoftKeyFile(const AFingerprint: string): string;
begin
  Result := FHome + '\data\keystore\softkeys\' + UpperCase(AFingerprint) + '.pgp';
end;

function TSequoiaEngine.HasSecretKey(const AFingerprint: string): Boolean;
begin
  Result := (AFingerprint <> '') and FileExists(SoftKeyFile(AFingerprint));
end;

function TSequoiaEngine.RevocationFile(const AFingerprint: string): string;
begin
  Result := FHome + '\data\revocation-certificates\' + UpperCase(AFingerprint) + '-revocation.pgp';
end;

function TSequoiaEngine.ListKeys: TKeyInfoArray;
var
  L: TList<TKeyInfo>;
  Dir, F: string;
  C: TPgpCert;
  K: TKeyInfo;
  I: Integer;
begin
  L := TList<TKeyInfo>.Create;
  try
    if DirectoryExists(CertDir) then
      for Dir in TDirectory.GetDirectories(CertDir) do
      begin
        if Length(ExtractFileName(Dir)) <> 2 then Continue;
        for F in TDirectory.GetFiles(Dir) do
        begin
          { file name = fingerprint without its first two hex digits: 62 for v6 (40-hex v4 certs such as sq's
            own trust root are not ours to show) }
          if Length(ExtractFileName(F)) <> 62 then Continue;
          try
            for C in ReadCertsFromFile(F) do
              if (C.Version = 6) and SameText(C.Info.Fingerprint, ExtractFileName(Dir) + ExtractFileName(F)) then
              begin
                K := C.Info;
                K.HasSecret := HasSecretKey(K.Fingerprint);
                if K.HasSecret and not K.Revoked and not K.Expired then
                begin
                  { your own key: like GnuPG's ultimately trusted own keys }
                  K.Validity := 'u';
                  K.OwnerTrust := 'u';
                  for I := 0 to High(K.UserIds) do
                    if not K.UserIds[I].Revoked then
                      K.UserIds[I].Validity := 'u';
                end
                else if not K.HasSecret then
                begin
                  { someone else's key: the trust you gave it (Key Properties) also makes it verified, the way
                    sq's web of trust treats a linked key }
                  K.OwnerTrust := TrustOf(K.Fingerprint);
                  if not K.Revoked and not K.Expired then
                  begin
                    case K.OwnerTrust of
                      'u', 'f': K.Validity := 'f';
                      'm': K.Validity := 'm';
                      'n': K.Validity := 'n';
                    end;
                    for I := 0 to High(K.UserIds) do
                      if not K.UserIds[I].Revoked then
                        K.UserIds[I].Validity := K.Validity;
                  end;
                end;
                L.Add(K);
                Break;
              end;
          except
            { an unreadable file is skipped }
          end;
        end;
      end;
    Result := L.ToArray;
  finally
    L.Free;
  end;
end;

function TSequoiaEngine.LastListError: string;
begin
  Result := '';
end;

function TSequoiaEngine.PreviewFile(const AFileName: string): TKeyInfoArray;
var
  L: TList<TKeyInfo>;
  C: TPgpCert;
begin
  L := TList<TKeyInfo>.Create;
  try
    for C in ReadCertsFromFile(AFileName) do
      if C.Version = 6 then
        L.Add(C.Info);
    Result := L.ToArray;
  finally
    L.Free;
  end;
end;

{ Writes only the v6 certificates of a key file (binary) to AOutFile; ACerts = their fingerprints. }
function TSequoiaEngine.V6Only(const AFileName, AOutFile: string; out ACerts: TArray<string>): Boolean;
var
  D, Part: TBytes;
  C: TPgpCert;
  L: TList<string>;
begin
  D := Dearmor(ReadAllBytes(AFileName));
  Part := nil;
  L := TList<string>.Create;
  try
    for C in ReadCerts(D) do
      if (C.Version = 6) and (C.Info.Fingerprint <> '') and (C.Stop > C.Start) then
      begin
        Part := Part + Copy(D, C.Start, C.Stop - C.Start);
        L.Add(C.Info.Fingerprint);
      end;
    ACerts := L.ToArray;
  finally
    L.Free;
  end;
  Result := Length(Part) > 0;
  if Result then
    WriteAllBytes(AOutFile, Part);
end;

function TSequoiaEngine.ImportFile(const AFileName: string; const APassphrase: TBytes): TImportReport;
var
  Dir, Tmp, O, E, Path: string;
  Fprs: TArray<string>;
  Before: TArray<TBytes>;
  HadSecret: TArray<Boolean>;
  Certs: TPgpCertArray;
  Items: TList<TImportItem>;
  Notes: TList<string>;
  It: TImportItem;
  I, Code: Integer;
  AnySecret: Boolean;
  After: TBytes;
  C: TPgpCert;
begin
  Items := TList<TImportItem>.Create;
  Notes := TList<string>.Create;
  Dir := MakeWorkDir(FHome);
  Tmp := Dir + '\in.pgp';
  try
    if not V6Only(AFileName, Tmp, Fprs) then
    begin
      Notes.Add('No RFC 9580 (v6) keys in this file');
      Result.Items := nil;
      Result.Notes := Notes.ToArray;
      Exit;
    end;
    Certs := ReadCertsFromFile(Tmp);
    SetLength(Before, Length(Fprs));
    SetLength(HadSecret, Length(Fprs));
    AnySecret := False;
    for I := 0 to High(Fprs) do
    begin
      Path := CertFile(Fprs[I]);
      if Path <> '' then Before[I] := ReadAllBytes(Path) else Before[I] := nil;
      HadSecret[I] := HasSecretKey(Fprs[I]);
    end;
    for C in Certs do
      AnySecret := AnySecret or C.HasSecret;
    { key import takes the secret parts into sq's key store and the certificate into the cert store; secret key
      material stays protected by its own passphrase, so none is needed here }
    if AnySecret then
      Run(['key', 'import', Tmp], [], O, E, Code)
    else
      Run(['cert', 'import', Tmp], [], O, E, Code);
    if Code <> 0 then
      Notes.Add(SqReason(E));
    for I := 0 to High(Fprs) do
    begin
      FillChar(It, SizeOf(It), 0);
      It.Fingerprint := Fprs[I];
      It.KeyId := KeyIdOfFpr(Fprs[I]);
      for C in Certs do
        if SameText(C.Info.Fingerprint, Fprs[I]) and (Length(C.Info.UserIds) > 0) then
          It.UserId := C.Info.UserIds[0].UserId;
      Path := CertFile(Fprs[I]);
      It.SecretImported := not HadSecret[I] and HasSecretKey(Fprs[I]);
      if Path = '' then
      begin
        It.Outcome := ioFailed;
        It.Detail := 'Sequoia did not take this key: ' + IfThen(Code <> 0, SqReason(E), 'unknown reason');
      end
      else
      begin
        After := ReadAllBytes(Path);
        if Before[I] = nil then
        begin
          It.Outcome := ioNew;
          It.Detail := IfThen(It.SecretImported, 'New key pair imported', 'New public key imported') +
            ' (RFC 9580, Sequoia)';
        end
        else if (Length(After) <> Length(Before[I])) or not CompareMem(@After[0], @Before[I][0], Length(After)) or
                It.SecretImported then
        begin
          It.Outcome := ioUpdated;
          It.Detail := 'Existing key updated';
        end
        else
        begin
          It.Outcome := ioUnchanged;
          It.Detail := 'Already in the keyring, nothing new';
        end;
        if It.SecretImported then
          { your own key: sq treats it as authenticated (like --own-key at generation) }
          Run(['pki', 'link', 'authorize', '--unconstrained', '--cert', Fprs[I], '--all'], [], O, E, Code);
      end;
      Items.Add(It);
    end;
    Result.Items := Items.ToArray;
    Result.Notes := Notes.ToArray;
  finally
    RemoveWorkDir(Dir);
    Items.Free;
    Notes.Free;
  end;
end;

function TSequoiaEngine.HasUnsupportedKey(const AFileName: string): Boolean;
begin
  Result := False;
end;

function TSequoiaEngine.CheckPassphrase(const AFingerprint: string; const APassphrase: TBytes;
  out AReason: string): Boolean;
var
  Dir, InF, SigF, O, E: string;
  Code: Integer;
begin
  Result := False;
  AReason := '';
  Dir := MakeWorkDir(FHome);
  InF := Dir + '\probe.txt';
  SigF := Dir + '\probe.sig';
  try
    WriteAllBytes(InF, TEncoding.ASCII.GetBytes('passphrase check'));
    if not Run(['--password-file={PW0}', 'sign', '--signer', AFingerprint, '--signature-file', SigF, InF],
      [APassphrase], O, E, Code) then
    begin
      AReason := 'could not start sq';
      Exit;
    end;
    Result := (Code = 0) and FileExists(SigF);
    if not Result then
      if SignPasswordFailure(E, SoftKeyFile(AFingerprint)) then AReason := 'wrong passphrase'
      else AReason := SqReason(E);
  finally
    RemoveWorkDir(Dir);
  end;
end;

{ ---- text and files ------------------------------------------------------------------------------ }

function TSequoiaEngine.EncryptText(const AText: string; const ARecipients: TArray<string>;
  const ASigner: string; const APassphrase: TBytes): TCryptoResult;
var
  Dir, InF, OutF, O, E, R: string;
  Args: TList<string>;
  Code: Integer;
  Ok: Boolean;
begin
  FillChar(Result, SizeOf(Result), 0);
  if Length(ARecipients) = 0 then
  begin
    Result.Error := 'No recipients selected';
    Exit;
  end;
  Dir := MakeWorkDir(FHome);
  InF := Dir + '\in.txt';
  OutF := Dir + '\out.asc';
  Args := TList<string>.Create;
  try
    WriteAllBytes(InF, TEncoding.UTF8.GetBytes(AText));
    if ASigner <> '' then Args.Add('--password-file={PW0}');
    Args.Add('encrypt');
    for R in ARecipients do
      Args.AddRange(['--for', R]);
    if ASigner <> '' then
      Args.AddRange(['--signer', ASigner])
    else
      Args.Add('--without-signature');
    Args.AddRange(['--output', OutF, InF]);
    if ASigner <> '' then
      Ok := Run(Args.ToArray, [APassphrase], O, E, Code)
    else
      Ok := Run(Args.ToArray, [], O, E, Code);
    if not Ok then
    begin
      Result.Error := 'Could not start sq';
      Exit;
    end;
    if (Code = 0) and FileExists(OutF) then
    begin
      Result.Ok := True;
      Result.Text := AddArmorLines(TEncoding.UTF8.GetString(ReadAllBytes(OutF)), FArmorVersion, FArmorComment);
    end
    else
    begin
      Result.WrongPassphrase := (ASigner <> '') and SignPasswordFailure(E, SoftKeyFile(ASigner));
      Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
    end;
  finally
    Args.Free;
    RemoveWorkDir(Dir);
  end;
end;

function TSequoiaEngine.SignText(const AText, ASigner: string; const APassphrase: TBytes): TCryptoResult;
var
  Dir, InF, OutF, O, E: string;
  Code: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  Dir := MakeWorkDir(FHome);
  InF := Dir + '\in.txt';
  OutF := Dir + '\out.asc';
  try
    WriteAllBytes(InF, TEncoding.UTF8.GetBytes(AText));
    if not Run(['--password-file={PW0}', 'sign', '--cleartext', '--signer', ASigner, '--output', OutF, InF],
      [APassphrase], O, E, Code) then
    begin
      Result.Error := 'Could not start sq';
      Exit;
    end;
    if (Code = 0) and FileExists(OutF) then
    begin
      Result.Ok := True;
      Result.Text := AddArmorLines(TEncoding.UTF8.GetString(ReadAllBytes(OutF)), FArmorVersion, FArmorComment);
    end
    else
    begin
      Result.WrongPassphrase := SignPasswordFailure(E, SoftKeyFile(ASigner));
      Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
    end;
  finally
    RemoveWorkDir(Dir);
  end;
end;

{ for when sq gives no text back (bad signature) }
function ClearSignedBody(const AText: string): string;
var
  Lines: TArray<string>;
  I: Integer;
  InBody: Boolean;
  SB: TStringBuilder;
  L: string;
begin
  Result := '';
  Lines := AText.Replace(#13#10, #10).Split([#10]);
  InBody := False;
  SB := TStringBuilder.Create;
  try
    I := 0;
    while I <= High(Lines) do
    begin
      L := Lines[I];
      if not InBody then
      begin
        if L.StartsWith('-----BEGIN PGP SIGNED MESSAGE') then
        begin
          { skip the Hash: header lines up to the empty line }
          Inc(I);
          while (I <= High(Lines)) and (Trim(Lines[I]) <> '') do Inc(I);
          InBody := True;
        end;
      end
      else
      begin
        if L.StartsWith('-----BEGIN PGP SIGNATURE') then Break;
        if L.StartsWith('- ') then L := Copy(L, 3, MaxInt);
        if SB.Length > 0 then SB.Append(#13#10);
        SB.Append(L);
      end;
      Inc(I);
    end;
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

function TSequoiaEngine.Verify(const AArgs: TArray<string>; const AScanFile: string): TCryptoResult;
var
  O, E, O2, E2: string;
  Code, Code2: Integer;
  Sc: TPgpScan;
begin
  FillChar(Result, SizeOf(Result), 0);
  if not Run(AArgs, [], O, E, Code) then
  begin
    Result.Error := 'Could not start sq';
    Exit;
  end;
  ParseSqSignatures(E, Result);
  Sc := ScanFile(AScanFile);
  Result.SignedOn := Sc.SignedOn;
  if (Result.Sig = ssGood) and (Code <> 0) and (Sc.SignerFpr <> '') then
  begin
    { sq refuses signatures from keys it has no web-of-trust path to.  Ask again naming the signer: exit 0
      proves the signature is mathematically good (CryptLok shows the key's validity separately). }
    if not (Run(AArgs + ['--signer', Sc.SignerFpr], [], O2, E2, Code2) and (Code2 = 0)) then
      Result.Sig := ssBad;
  end;
  Result.Ok := Result.Sig in [ssGood, ssExpired];
  Result.Text := O;
  if Result.Sig = ssNone then
    Result.Error := SqReason(E);
end;

function TSequoiaEngine.DecryptText(const AText: string; const APassphrase: TBytes): TCryptoResult;
var
  Dir, InF, OutF, O, E: string;
  Code: Integer;
  Sc: TPgpScan;
begin
  FillChar(Result, SizeOf(Result), 0);
  Dir := MakeWorkDir(FHome);
  InF := Dir + '\in.asc';
  OutF := Dir + '\out.txt';
  try
    WriteAllBytes(InF, TEncoding.UTF8.GetBytes(AText));
    Sc := ScanFile(InF);
    if AText.Contains('-----BEGIN PGP SIGNED MESSAGE') then
    begin
      { clear-signed: verify only }
      Result := Verify(['verify', '--cleartext', '--output', OutF, InF], InF);
      Result.Text := TEncoding.UTF8.GetString(ReadAllBytes(OutF));
      if Result.Text = '' then Result.Text := ClearSignedBody(AText);
      Result.Ok := Result.Sig <> ssNone;
      Exit;
    end;
    if not Sc.Encrypted and (Sc.SignerKeyId <> '') then
    begin
      { signed, not encrypted }
      Result := Verify(['verify', '--message', '--output', OutF, InF], InF);
      Result.Text := TEncoding.UTF8.GetString(ReadAllBytes(OutF));
      Result.Ok := Result.Sig <> ssNone;
      Exit;
    end;
    if not Run(['--password-file={PW0}', 'decrypt', '--output', OutF, InF], [APassphrase], O, E, Code) then
    begin
      Result.Error := 'Could not start sq';
      Exit;
    end;
    ParseSqSignatures(E, Result);
    if (Code = 0) and FileExists(OutF) then
    begin
      Result.Ok := True;
      Result.Text := TEncoding.UTF8.GetString(ReadAllBytes(OutF));
      { sq decrypt does not say when the message was signed; the packet dump does }
      if Result.Sig <> ssNone then
        LiteralFileName(InF, APassphrase, Result.SignedOn);
    end
    else
    begin
      Result.Sig := ssNone;
      if IsPasswordFailure(E) then
      begin
        Result.WrongPassphrase := True;
        Result.Error := 'Wrong passphrase';
      end
      else if ContainsText(E, 'No key to decrypt') or ContainsText(E, 'Missing secret key') then
        Result.Error := 'None of your private keys can decrypt this message'
      else if not Sc.IsOpenPgp then
        Result.Error := 'The clipboard does not contain an OpenPGP message'
      else
        Result.Error := SqReason(E);
    end;
  finally
    RemoveWorkDir(Dir);
  end;
end;

function TSequoiaEngine.MessageRecipients(const AText: string): TArray<string>;
begin
  Result := ScanMessage(TEncoding.UTF8.GetBytes(AText)).Recipients;
end;

function TSequoiaEngine.FileRecipients(const AFileName: string): TArray<string>;
begin
  Result := ScanFile(AFileName).Recipients;
end;

function TSequoiaEngine.EncryptFile(const AInFile, AOutFile: string;
  const ARecipients: TArray<string>): TCryptoResult;
var
  Args: TList<string>;
  R, O, E: string;
  Code: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  if Length(ARecipients) = 0 then
  begin
    Result.Error := 'No recipients selected';
    Exit;
  end;
  Args := TList<string>.Create;
  try
    Args.AddRange(['encrypt', '--binary', '--without-signature']);
    for R in ARecipients do
      Args.AddRange(['--for', R]);
    Args.AddRange(['--output', AOutFile, AInFile]);
    if Run(Args.ToArray, [], O, E, Code) and (Code = 0) and FileExists(AOutFile) then
      Result.Ok := True
    else
      Result.Error := SqReason(E);
  finally
    Args.Free;
  end;
end;

function TSequoiaEngine.DecryptFile(const AInFile, AOutFile: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := DecryptFileEx(AInFile, AOutFile, APassphrase);
  Result.Text := '';
end;

function TSequoiaEngine.EncryptFileAdv(const AInFile, AOutFile, AInnerName: string;
  const ARecipients: TArray<string>; const ASigner: string;
  const ASignerPass, ASymPass: TBytes; ACompress: Boolean): TCryptoResult;
var
  Args: TList<string>;
  Pws: TArray<TBytes>;
  R, O, E: string;
  Code: Integer;
begin
  { PGP Zip with RFC 9580 keys: the same layout as the GnuPG archives (the caller adds the "PGP" marker), the inner
    name as literal-data metadata.  Recipients, the signer's passphrase and an archive passphrase may be combined;
    each passphrase reaches sq through its own one-shot pipe. }
  FillChar(Result, SizeOf(Result), 0);
  if (Length(ARecipients) = 0) and (Length(ASymPass) = 0) and (ASigner <> '') then
  begin
    { Sign Only: a signed, not encrypted message (sq sign keeps no file name: opening it names the data after
      the archive, "report.docx.sig" -> "report.docx") }
    if not Run(['--password-file={PW0}', 'sign', '--message', '--binary', '--signer', ASigner, '--output', AOutFile,
      AInFile], [ASignerPass], O, E, Code) then
    begin
      Result.Error := 'Could not start sq';
      Exit;
    end;
    if (Code = 0) and FileExists(AOutFile) then
      Result.Ok := True
    else
    begin
      Result.WrongPassphrase := SignPasswordFailure(E, SoftKeyFile(ASigner));
      Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
      SecureDeleteFile(AOutFile);
    end;
    Exit;
  end;
  if (Length(ARecipients) = 0) and (Length(ASymPass) = 0) then
  begin
    Result.Error := 'No recipients selected';
    Exit;
  end;
  SetLength(Pws, 0);
  Args := TList<string>.Create;
  try
    if ASigner <> '' then
    begin
      Args.Add('--password-file={PW0}');
      Pws := Pws + [ASignerPass];
    end;
    { a passphrase-only archive gets the old SKESK v4 / SEIPD v1 wrapper even with a v6 signer (sq 1.5 ignores
      --profile there): TDualEngine.DecryptFileEx hands such a file back to Sequoia to check the signature }
    Args.AddRange(['encrypt', '--binary']);
    for R in ARecipients do
      Args.AddRange(['--for', R]);
    if Length(ASymPass) > 0 then
    begin
      Args.Add('--with-password-file={PW' + IntToStr(Length(Pws)) + '}');
      Pws := Pws + [ASymPass];
    end;
    if ASigner <> '' then
      Args.AddRange(['--signer', ASigner])
    else
      Args.Add('--without-signature');
    if AInnerName <> '' then
      Args.AddRange(['--set-metadata-filename', AInnerName]);
    { "pad" (sq's default) hides the exact size without compressing, like PGP's uncompressed archives }
    Args.AddRange(['--compression', IfThen(ACompress, 'zlib', 'pad'), '--output', AOutFile, AInFile]);
    if not Run(Args.ToArray, Pws, O, E, Code) then
    begin
      Result.Error := 'Could not start sq';
      Exit;
    end;
    if (Code = 0) and FileExists(AOutFile) then
      Result.Ok := True
    else
    begin
      Result.WrongPassphrase := (ASigner <> '') and SignPasswordFailure(E, SoftKeyFile(ASigner));
      Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
      SecureDeleteFile(AOutFile);
    end;
  finally
    Args.Free;
  end;
end;

{ The literal-data file name of an encrypted file ('' when it has none or sq can't open it).  sq decrypt does not
  report it, but sq packet dump does ("Filename: ..."); the dump only shows the start of the content. }
function TSequoiaEngine.LiteralFileName(const AInFile: string; const APassphrase: TBytes): string;
var
  Dummy: TDateTime;
begin
  Result := LiteralFileName(AInFile, APassphrase, Dummy);
end;

{ The inner file name and when the message was signed (0 = not signed / unknown), from `sq packet dump`, which
  decrypts with the passphrase and lists the packets inside: sq decrypt reports neither.  The time is the first
  "Signature creation time" in the dump, in UTC, given back in local time. }
function TSequoiaEngine.LiteralFileName(const AInFile: string; const APassphrase: TBytes;
  out ASignedOn: TDateTime): string;
const
  SIG_TIME = 'Signature creation time: ';
var
  O, E, L, S: string;
  Code: Integer;
  Lines: TStringList;
  FS: TFormatSettings;
  T: TDateTime;
  HaveName: Boolean;
begin
  Result := '';
  ASignedOn := 0;
  HaveName := False;
  if not Run(['--password-file={PW0}', 'packet', 'dump', AInFile], [APassphrase], O, E, Code) then
    Exit;
  FS := TFormatSettings.Create('en-US');
  FS.DateSeparator := '-';
  FS.ShortDateFormat := 'yyyy-mm-dd';
  FS.TimeSeparator := ':';
  FS.LongTimeFormat := 'hh:nn:ss';
  Lines := TStringList.Create;
  try
    Lines.Text := O;
    for L in Lines do
    begin
      { the dump draws a tree in front of nested packets: strip the box characters }
      S := Trim(L.TrimLeft([' ', #9, #$2502, #$251C, #$2514, #$2500]));
      if not HaveName and S.StartsWith('Filename: ') then
      begin
        Result := Copy(S, Length('Filename: ') + 1, MaxInt);
        HaveName := True;
      end
      else if (ASignedOn = 0) and S.StartsWith(SIG_TIME) and
        TryStrToDateTime(Copy(S, Length(SIG_TIME) + 1, 19), T, FS) then
        ASignedOn := TTimeZone.Local.ToLocalTime(T);
    end;
  finally
    Lines.Free;
    WipeString(O);
  end;
end;

function TSequoiaEngine.DecryptFileEx(const AInFile, AOutFile: string;
  const APassphrase: TBytes): TCryptoResult;
var
  O, E: string;
  Code: Integer;
  Sc: TPgpScan;
  SignedOn: TDateTime;
begin
  FillChar(Result, SizeOf(Result), 0);
  Sc := ScanFile(AInFile);
  if not Sc.Encrypted and (Sc.SignerKeyId <> '') then
  begin
    { signed, not encrypted (a Sign Only archive): check the signature and take the data out }
    Result := Verify(['verify', '--message', '--output', AOutFile, AInFile], AInFile);
    Result.Ok := (Result.Sig <> ssNone) and FileExists(AOutFile);
    if Result.Ok then
      Result.Text := LiteralFileName(AInFile, nil)
    else
    begin
      if Result.Error = '' then Result.Error := 'The signature could not be read';
      SecureDeleteFile(AOutFile);
    end;
    Exit;
  end;
  if not Run(['--password-file={PW0}', 'decrypt', '--output', AOutFile, AInFile], [APassphrase], O, E, Code) then
  begin
    Result.Error := 'Could not start sq';
    Exit;
  end;
  ParseSqSignatures(E, Result);
  if (Code = 0) and FileExists(AOutFile) then
  begin
    Result.Ok := True;
    { the inner name, as GnuPG's DecryptFileEx gives it, and when it was signed }
    Result.Text := LiteralFileName(AInFile, APassphrase, SignedOn);
    if Result.Sig <> ssNone then
      Result.SignedOn := SignedOn;
  end
  else
  begin
    Result.Sig := ssNone;
    Result.WrongPassphrase := IsPasswordFailure(E);
    if Result.WrongPassphrase then
      Result.Error := 'Wrong passphrase'
    else if ContainsText(E, 'No key to decrypt') or ContainsText(E, 'Missing secret key') then
      Result.Error := 'None of your private keys can open this file'
    else
      Result.Error := SqReason(E);
    SecureDeleteFile(AOutFile);
  end;
end;

{ ---- key management -------------------------------------------------------------------------------- }

function TSequoiaEngine.ExportPublicKey(const AFingerprint: string): TCryptoResult;
var
  O, E: string;
  Code: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  if Run(['cert', 'export', '--cert', AFingerprint], [], O, E, Code) and (Code = 0) and
     O.Contains('BEGIN PGP PUBLIC KEY BLOCK') then
  begin
    Result.Ok := True;
    Result.Text := AddArmorLines(O, FArmorVersion, FArmorComment);
  end
  else
    Result.Error := IfThen(Trim(E) = '', 'Nothing was exported', SqReason(E));
end;

function TSequoiaEngine.DeleteKey(const AFingerprint: string; AIncludingSecret: Boolean): TCryptoResult;
var
  O, E, Path: string;
  Code: Integer;
  Ini: TIniFile;
begin
  FillChar(Result, SizeOf(Result), 0);
  if HasSecretKey(AFingerprint) then
  begin
    if not AIncludingSecret then
    begin
      Result.Error := 'This is your key pair: delete the private key too';
      Exit;
    end;
    if not (Run(['key', 'delete', '--cert', AFingerprint], [], O, E, Code) and (Code = 0)) or
       HasSecretKey(AFingerprint) then
    begin
      Result.Error := SqReason(E);
      Exit;
    end;
  end;
  { sq has no command to remove a certificate: it is one file in the pgp.cert.d store }
  Path := CertFile(AFingerprint);
  if Path = '' then
  begin
    Result.Error := 'The key was not found';
    Exit;
  end;
  if System.SysUtils.DeleteFile(Path) then
  begin
    Result.Ok := True;
    Ini := TIniFile.Create(TrustFile);      { forget the trust level CryptLok kept for it }
    try
      Ini.DeleteKey('Trust', UpperCase(AFingerprint));
      Ini.DeleteKey('Changed', UpperCase(AFingerprint));
    finally
      Ini.Free;
    end;
  end
  else
    Result.Error := 'The key file could not be removed: ' + SysErrorMessage(GetLastError);
end;

function TSequoiaEngine.TrustFile: string;
begin
  Result := FHome + '\cryptlok-trust.ini';
end;

function TSequoiaEngine.TrustOf(const AFingerprint: string): Char;
var
  S: string;
begin
  with TIniFile.Create(TrustFile) do
  try
    S := ReadString('Trust', UpperCase(AFingerprint), '-');
  finally
    Free;
  end;
  if (S <> '') and CharInSet(S[1], ['u', 'f', 'm', 'n']) then Result := S[1] else Result := '-';
end;

function TSequoiaEngine.IsAuthenticated(const AFingerprint: string): Boolean;
var
  O, E: string;
  Code: Integer;
begin
  Result := Run(['pki', 'identify', '--cert', AFingerprint], [], O, E, Code) and (Code = 0);
end;

{ Trust for RFC 9580 keys: CryptLok keeps the level (cryptlok-trust.ini in the Sequoia home, so it is backed up and
  moved with the keyring) and mirrors it into sq's web of trust as a link from the local trust root:
  Complete / Implicit = full link (120), Marginal = partial link (60), None / Untrusted = link retracted.  "Implicit"
  is not an sq "authorize" (introducer): sq's retract can't take that back.  Your own keys stay Implicit (sq made them
  trusted introducers at generation / import). }
function TSequoiaEngine.SetOwnerTrust(const AFingerprint: string; ATrust: Char): TCryptoResult;
var
  O, E, Prev: string;
  Code: Integer;
  Ok: Boolean;
  Ini: TIniFile;
  Last, NowMs: Int64;
begin
  FillChar(Result, SizeOf(Result), 0);
  if HasSecretKey(AFingerprint) then
  begin
    Result.Error := 'Your own RFC 9580 keys are always trusted (Implicit)';
    Exit;
  end;
  if CertFile(AFingerprint) = '' then
  begin
    Result.Error := 'The key was not found';
    Exit;
  end;
  Ini := TIniFile.Create(TrustFile);
  try
    { sq dates each link to the second: a change in the same second as the previous one would not win }
    Last := StrToInt64Def(Ini.ReadString('Changed', UpperCase(AFingerprint), '0'), 0);
    NowMs := DateTimeToUnix(Now, False) * 1000 + MilliSecondOf(Now);
    if (NowMs - Last >= 0) and (NowMs - Last < 1100) then
      Sleep(1100 - (NowMs - Last));
    case ATrust of
      'u', 'f': Ok := Run(['pki', 'link', 'add', '--cert', AFingerprint, '--all'], [], O, E, Code) and (Code = 0);
      'm': Ok := Run(['pki', 'link', 'add', '--cert', AFingerprint, '--all', '--amount', '60'], [], O, E, Code) and
        (Code = 0);
    else
      begin
        Prev := Ini.ReadString('Trust', UpperCase(AFingerprint), '-');
        { nothing to take back when no link was ever made }
        if CharInSet((Prev + '-')[1], ['u', 'f', 'm']) then
          Ok := Run(['pki', 'link', 'retract', '--cert', AFingerprint, '--all'], [], O, E, Code) and (Code = 0)
        else
          Ok := True;
      end;
    end;
    if not Ok then
    begin
      Result.Error := SqReason(E);
      Exit;
    end;
    Ini.WriteString('Trust', UpperCase(AFingerprint), ATrust);
    Ini.WriteString('Changed', UpperCase(AFingerprint),
      IntToStr(DateTimeToUnix(Now, False) * 1000 + MilliSecondOf(Now)));
    Result.Ok := True;
  finally
    Ini.Free;
  end;
end;

function TSequoiaEngine.SignKey(const AFingerprint, ASignerFingerprint: string; ALocal: Boolean;
  const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.ListCertifications(const AFingerprint: string): TArray<TCertInfo>;
begin
  Result := nil;
end;

function TSequoiaEngine.VerifyDetached(const ASigFile, ADataFile: string): TCryptoResult;
begin
  Result := Verify(['verify', '--signature-file', ASigFile, ADataFile], ASigFile);
  Result.Text := '';
  if (Result.Sig = ssNone) and not ScanFile(ASigFile).IsOpenPgp then
    Result.Error := 'This file is not an OpenPGP signature';
end;

function TSequoiaEngine.SignFile(const AFile, ASignerFingerprint, ASigFile: string; AArmor: Boolean;
  const APassphrase: TBytes): TCryptoResult;
var
  O, E: string;
  Code: Integer;
  Args: TArray<string>;
begin
  FillChar(Result, SizeOf(Result), 0);
  Args := ['--password-file={PW0}', 'sign', '--signer', ASignerFingerprint, '--signature-file', ASigFile];
  if not AArmor then Args := Args + ['--binary'];
  Args := Args + [AFile];
  if Run(Args, [APassphrase], O, E, Code) and (Code = 0) and FileExists(ASigFile) then
  begin
    Result.Ok := True;
    if AArmor then
      WriteAllBytes(ASigFile, TEncoding.UTF8.GetBytes(AddArmorLines(TEncoding.UTF8.GetString(ReadAllBytes(ASigFile)),
        FArmorVersion, FArmorComment)));
  end
  else
  begin
    Result.WrongPassphrase := SignPasswordFailure(E, SoftKeyFile(ASignerFingerprint));
    Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
  end;
end;

function TSequoiaEngine.GenerateKey(const AName, AEmail: string; ABits, AExpireDays: Integer;
  const APassphrase: TBytes): TCryptoResult;
begin
  Result := GenerateKeyAlgo(AName, AEmail, PQ6_SUITE[False], '', AExpireDays, APassphrase);
end;

function TSequoiaEngine.GenerateKeyAlgo(const AName, AEmail, APrimaryAlgo, ASubAlgo: string;
  AExpireDays: Integer; const APassphrase: TBytes): TCryptoResult;
var
  Uid, O, E, Expire, Fpr, Old: string;
  Code: Integer;
  Before: TArray<string>;
  K: TKeyInfo;
  Args: TArray<string>;
  Found: Boolean;
begin
  FillChar(Result, SizeOf(Result), 0);
  Uid := Trim(AName);
  if Trim(AEmail) <> '' then
    Uid := Trim(Uid + ' <' + Trim(AEmail) + '>');
  if Uid = '' then
  begin
    Result.Error := 'Enter a name or an email address';
    Exit;
  end;
  if (APrimaryAlgo <> PQ6_SUITE[False]) and (APrimaryAlgo <> PQ6_SUITE[True]) then
  begin
    Result.Error := 'Unknown RFC 9580 key type: ' + APrimaryAlgo;
    Exit;
  end;
  if AExpireDays > 0 then Expire := IntToStr(AExpireDays) + 'd' else Expire := 'never';
  Before := nil;
  for K in ListKeys do
    Before := Before + [K.Fingerprint];
  { --own-key: sq marks it as yours (authenticated, a trusted introducer); sq also keeps a revocation
    certificate for it in data\revocation-certificates }
  Args := ['key', 'generate', '--own-key', '--userid', Uid, '--cipher-suite', APrimaryAlgo, '--profile', 'rfc9580',
    '--expiration', Expire];
  if Length(APassphrase) > 0 then
    Args := Args + ['--new-password-file', '{PW0}']
  else
    Args := Args + ['--without-password'];
  { no --output: the key goes into sq's key store, and sq writes the revocation certificate itself }
  if Length(APassphrase) > 0 then
    Found := Run(Args, [APassphrase], O, E, Code)
  else
    Found := Run(Args, [], O, E, Code);
  if not Found or (Code <> 0) then
  begin
    Result.Error := SqReason(E);
    Exit;
  end;
  Fpr := '';
  for K in ListKeys do
  begin
    Found := False;
    for Old in Before do
      if SameText(Old, K.Fingerprint) then Found := True;
    if not Found and K.HasSecret then
      Fpr := K.Fingerprint;
  end;
  if Fpr = '' then
  begin
    Result.Error := 'The key was created but could not be found again';
    Exit;
  end;
  Result.Ok := True;
  Result.Text := Fpr;
end;

function TSequoiaEngine.AddEncryptionSubkey(const AFingerprint, ASubAlgo: string; AExpireDays: Integer;
  const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.ChangePassphrase(const AFingerprint: string; const AOld, ANew: TBytes): TCryptoResult;
var
  O, E: string;
  Code: Integer;
  Ok: Boolean;
begin
  FillChar(Result, SizeOf(Result), 0);
  if Length(ANew) > 0 then
    Ok := Run(['--password-file={PW0}', 'key', 'password', '--cert', AFingerprint, '--new-password-file', '{PW1}'],
      [AOld, ANew], O, E, Code)
  else
    Ok := Run(['--password-file={PW0}', 'key', 'password', '--cert', AFingerprint, '--clear-password'],
      [AOld], O, E, Code);
  if Ok and (Code = 0) then
    Result.Ok := True
  else
  begin
    Result.WrongPassphrase := IsPasswordFailure(E);
    Result.Error := IfThen(Result.WrongPassphrase, 'Wrong passphrase', SqReason(E));
  end;
end;

function TSequoiaEngine.AddUserId(const AFingerprint, AName, AEmail: string; const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.SetPrimaryUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.RevokeUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

procedure TSequoiaEngine.StopAgent;
begin
  { sq runs its key store inside each call: nothing keeps running }
end;

function TSequoiaEngine.ReadKeyExtras(const AFingerprint: string; out APhotos: TArray<TBytes>;
  out APrefs: TKeyPrefs): Boolean;
begin
  SetLength(APhotos, 0);
  FillChar(APrefs, SizeOf(APrefs), 0);
  Result := False;
end;

function TSequoiaEngine.AddPhotoId(const AFingerprint, AJpegFile: string; const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.RemovePhotoId(const AFingerprint: string; APhotoNumber: Integer): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

function TSequoiaEngine.SetKeyPreferences(const AFingerprint: string; const ACiphers, AHashes,
  ACompression: TArray<string>; const AKeyserver: string; const APassphrase: TBytes): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Error := SQ_NOT_YET;
end;

end.
