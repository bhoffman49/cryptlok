unit OPD.DualEngine;

{ The engine the UI gets: GnuPG (TGpgEngine) for everything it always did, plus Sequoia (TSequoiaEngine) for RFC 9580
  (v6) keys, which GnuPG can't read.  Both keyrings show as one list.

  Routing:
  - a call naming a key goes by that key: a fingerprint or key ID of a key Sequoia holds = Sequoia, anything else =
    GnuPG (never by fingerprint length: GnuPG's v5 Ed448 keys have 64-hex fingerprints like v6 keys);
  - imports go by content: v6 certificates to Sequoia, everything else to GnuPG (a file with both is split);
  - messages and signatures go by what is in them: v6 packets (PKESK v6, v6 signatures, SEIPD v2) or a recipient /
    signer that Sequoia holds = Sequoia, else GnuPG;
  - encrypting: all recipients (and the signer) in one engine = that engine; v6 keys and GnuPG keys mixed =
    refused with a clear message, because neither engine can read the other's keys.

  Without Sequoia\sq.exe next to CryptLok.exe everything goes to GnuPG, as before 0.4.0. }

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, OPD.Engine, OPD.SequoiaEngine;

const
  MIXED_RECIPIENTS = 'RFC 9580 (v6) keys and GnuPG keys can''t be used in the same message.' + sLineBreak +
    sLineBreak + 'GnuPG can''t read RFC 9580 (v6) keys, and Sequoia, which handles them, doesn''t hold your ' +
    'GnuPG keys. Encrypt one message for the RFC 9580 recipients and another for the rest.' + sLineBreak +
    sLineBreak + 'Master keys (Options) are added to every message and count as recipients too.';
  MIXED_SIGNER_V6 = 'To sign a message for RFC 9580 (v6) recipients, sign it with one of your own RFC 9580 keys ' +
    '(or don''t sign it).';
  MIXED_SIGNER_GPG = 'Your RFC 9580 (v6) key can only sign messages for RFC 9580 recipients. Choose a GnuPG key ' +
    'to sign this message.';

type
  TDualEngine = class(TInterfacedObject, IKeyEngine)
  private
    FGpg: IKeyEngine;
    FSqObj: TSequoiaEngine;
    FSq: IKeyEngine;              { nil when sq.exe isn't there }
    FSqInfo: string;
    FSqChecked, FSqOk: Boolean;
    function SqIds: TStringList;
    function IsSqKey(const AId: string): Boolean;
    function ByKey(const AId: string): IKeyEngine;
    function ForRecipients(const ARecipients: TArray<string>; const ASigner: string;
      out AError: string): IKeyEngine;
    function ForMessage(const AData: TBytes): IKeyEngine;
    function ForFile(const AFileName: string): IKeyEngine;
    function SplitKeyFile(const AFileName: string; out AGpgFile, ASqFile, ATmpDir: string): Boolean;
  public
    { AGpgHome = '' uses the data folder's gnupg; the Sequoia home is the "sequoia" folder beside it.  ASqExe = ''
      looks for Sequoia\sq.exe next to CryptLok.exe. }
    constructor Create(const AGpgHome: string = ''; const ASqHome: string = ''; const ASqExe: string = '');
    { the Sequoia engine, nil when sq.exe is missing }
    function Sequoia: TSequoiaEngine;
    function SequoiaAvailable: Boolean;
    function GnuPG: IKeyEngine;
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
    { APrimaryAlgo from PQ6_SUITE = an RFC 9580 key made by Sequoia; anything else = GnuPG }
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

{ The Sequoia engine behind a UI engine (nil when there is none, or when sq.exe is missing). }
function SequoiaOf(const AEngine: IKeyEngine): TSequoiaEngine;

implementation

uses
  System.IOUtils, System.StrUtils, OPD.PgpPackets;

function SequoiaOf(const AEngine: IKeyEngine): TSequoiaEngine;
var
  O: TObject;
begin
  Result := nil;
  if AEngine = nil then Exit;
  O := AEngine as TObject;
  if O is TDualEngine then
    Result := TDualEngine(O).Sequoia
  else if O is TSequoiaEngine then
    Result := TSequoiaEngine(O);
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

constructor TDualEngine.Create(const AGpgHome, ASqHome, ASqExe: string);
var
  Exe, SqHome, Base: string;
begin
  inherited Create;
  FGpg := TGpgEngine.Create(AGpgHome);
  if ASqExe <> '' then Exe := ASqExe else Exe := FindSq;
  if Exe <> '' then
  begin
    SqHome := ASqHome;
    if SqHome = '' then
    begin
      { beside the GnuPG home: <data folder>\gnupg -> <data folder>\sequoia }
      Base := ExtractFilePath(ExcludeTrailingPathDelimiter(FGpg.HomeDir));
      SqHome := IncludeTrailingPathDelimiter(Base) + 'sequoia';
    end;
    FSqObj := TSequoiaEngine.Create(SqHome, Exe);
    FSq := FSqObj;
  end;
end;

function TDualEngine.Sequoia: TSequoiaEngine;
begin
  Result := FSqObj;
end;

function TDualEngine.GnuPG: IKeyEngine;
begin
  Result := FGpg;
end;

function TDualEngine.SequoiaAvailable: Boolean;
begin
  if not FSqChecked then
  begin
    FSqChecked := True;
    FSqOk := (FSq <> nil) and FSq.Available(FSqInfo);
  end;
  Result := FSqOk;
end;

{ fingerprints and key IDs (primary and subkeys) of the keys Sequoia holds }
function TDualEngine.SqIds: TStringList;
var
  K: TKeyInfo;
  S: TSubKeyInfo;
begin
  Result := TStringList.Create;
  Result.CaseSensitive := False;
  if FSq = nil then Exit;
  for K in FSq.ListKeys do
  begin
    Result.Add(K.Fingerprint);
    Result.Add(K.KeyId);
    for S in K.SubKeys do
    begin
      Result.Add(S.Fingerprint);
      Result.Add(S.KeyId);
    end;
  end;
end;

function TDualEngine.IsSqKey(const AId: string): Boolean;
var
  L: TStringList;
  Id: string;
begin
  if FSq = nil then Exit(False);
  Id := AId;
  if Id.StartsWith('0x') or Id.StartsWith('0X') then Id := Copy(Id, 3, MaxInt);
  { only what Sequoia itself holds: a 64-hex fingerprint can also be a GnuPG v5 key (Ed448) }
  L := SqIds;
  try
    Result := L.IndexOf(Id) >= 0;
  finally
    L.Free;
  end;
end;

function TDualEngine.ByKey(const AId: string): IKeyEngine;
begin
  if IsSqKey(AId) then Result := FSq else Result := FGpg;
end;

function TDualEngine.ForRecipients(const ARecipients: TArray<string>; const ASigner: string;
  out AError: string): IKeyEngine;
var
  R: string;
  V6, Other: Integer;
begin
  AError := '';
  V6 := 0;
  Other := 0;
  for R in ARecipients do
    if IsSqKey(R) then Inc(V6) else Inc(Other);
  if (V6 > 0) and (Other > 0) then
  begin
    AError := MIXED_RECIPIENTS;
    Exit(nil);
  end;
  if V6 > 0 then
  begin
    if (ASigner <> '') and not IsSqKey(ASigner) then
    begin
      AError := MIXED_SIGNER_V6;
      Exit(nil);
    end;
    Exit(FSq);
  end;
  if (ASigner <> '') and IsSqKey(ASigner) then
  begin
    if Other > 0 then
    begin
      AError := MIXED_SIGNER_GPG;
      Exit(nil);
    end;
    Exit(FSq);
  end;
  Result := FGpg;
end;

function TDualEngine.ForMessage(const AData: TBytes): IKeyEngine;
var
  Sc: TPgpScan;
  L: TStringList;
  Id: string;
begin
  Result := FGpg;
  if FSq = nil then Exit;
  Sc := ScanMessage(AData);
  if Sc.HasV6 then Exit(FSq);
  L := SqIds;
  try
    for Id in Sc.Recipients do
      if L.IndexOf(Id) >= 0 then Exit(FSq);
    if (Sc.SignerKeyId <> '') and (L.IndexOf(Sc.SignerKeyId) >= 0) then Exit(FSq);
  finally
    L.Free;
  end;
end;

function TDualEngine.ForFile(const AFileName: string): IKeyEngine;
var
  Sc: TPgpScan;
  L: TStringList;
  Id: string;
begin
  Result := FGpg;
  if FSq = nil then Exit;
  Sc := ScanFile(AFileName);
  if Sc.HasV6 then Exit(FSq);
  L := SqIds;
  try
    for Id in Sc.Recipients do
      if L.IndexOf(Id) >= 0 then Exit(FSq);
    if (Sc.SignerKeyId <> '') and (L.IndexOf(Sc.SignerKeyId) >= 0) then Exit(FSq);
  finally
    L.Free;
  end;
end;

{ Which engines a key file is for.  Only a file holding both v6 and other keys is split into two temporary files
  (AGpgFile / ASqFile, in ATmpDir); otherwise the original file is named for the one engine it belongs to and the
  other name is ''.  False when Sequoia is not there (everything for GnuPG). }
function TDualEngine.SplitKeyFile(const AFileName: string; out AGpgFile, ASqFile, ATmpDir: string): Boolean;
var
  D, G, S: TBytes;
  C: TPgpCert;
  HasV6, HasOther: Boolean;
  Certs: TPgpCertArray;
begin
  AGpgFile := AFileName;
  ASqFile := '';
  ATmpDir := '';
  Result := False;
  if FSq = nil then Exit;
  D := Dearmor(ReadAllBytes(AFileName));
  Certs := ReadCerts(D);
  HasV6 := False;
  HasOther := False;
  for C in Certs do
    if C.Version = 6 then HasV6 := True else HasOther := True;
  if not HasV6 then Exit;              { the usual case: GnuPG gets the file exactly as before }
  Result := True;
  if not HasOther then
  begin
    AGpgFile := '';
    ASqFile := AFileName;
    Exit;
  end;
  G := nil;
  S := nil;
  for C in Certs do
    if C.Stop > C.Start then
      if C.Version = 6 then S := S + Copy(D, C.Start, C.Stop - C.Start)
      else G := G + Copy(D, C.Start, C.Stop - C.Start);
  ATmpDir := IncludeTrailingPathDelimiter(FGpg.HomeDir) + 'tmp-' +
    TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '').Replace('-', '');
  ForceDirectories(ATmpDir);
  AGpgFile := ATmpDir + '\gnupg.pgp';
  ASqFile := ATmpDir + '\sequoia.pgp';
  WriteAllBytes(AGpgFile, G);
  WriteAllBytes(ASqFile, S);
end;

procedure RemoveTmp(const ADir: string);
var
  F: string;
begin
  if (ADir = '') or not DirectoryExists(ADir) then Exit;
  for F in TDirectory.GetFiles(ADir) do
    SecureDeleteFile(F);
  RemoveDir(ADir);
end;

{ ---- IKeyEngine --------------------------------------------------------------------------------- }

function TDualEngine.EngineName: string;
begin
  Result := FGpg.EngineName;
  if FSq <> nil then
    Result := Result + ' + ' + FSq.EngineName;
end;

function TDualEngine.Available(out Info: string): Boolean;
var
  V: string;
begin
  Result := FGpg.Available(Info);
  if SequoiaAvailable then
  begin
    V := FSqInfo;
    if Pos(' (', V) > 0 then V := Copy(V, 1, Pos(' (', V) - 1);     { "sq 1.5.0" without the path }
    Info := Info + ' + Sequoia ' + V;
  end;
end;

function TDualEngine.HomeDir: string;
begin
  Result := FGpg.HomeDir;
end;

procedure TDualEngine.SetArmorHeaders(const AVersion, AComment: string);
begin
  FGpg.SetArmorHeaders(AVersion, AComment);
  if FSq <> nil then
    FSq.SetArmorHeaders(AVersion, AComment);
end;

function TDualEngine.ListKeys: TKeyInfoArray;
begin
  Result := FGpg.ListKeys;
  if FSq <> nil then
    Result := Result + FSq.ListKeys;
end;

function TDualEngine.LastListError: string;
begin
  Result := FGpg.LastListError;
end;

function TDualEngine.PreviewFile(const AFileName: string): TKeyInfoArray;
var
  G, S, Tmp: string;
begin
  if not SplitKeyFile(AFileName, G, S, Tmp) then
    Exit(FGpg.PreviewFile(AFileName));
  try
    Result := nil;
    if G <> '' then Result := FGpg.PreviewFile(G);
    if S <> '' then Result := Result + FSq.PreviewFile(S);
  finally
    RemoveTmp(Tmp);
  end;
end;

function TDualEngine.ImportFile(const AFileName: string; const APassphrase: TBytes): TImportReport;
var
  G, S, Tmp: string;
  R2: TImportReport;
begin
  if not SplitKeyFile(AFileName, G, S, Tmp) then
    Exit(FGpg.ImportFile(AFileName, APassphrase));
  try
    Result.Items := nil;
    Result.Notes := nil;
    if G <> '' then Result := FGpg.ImportFile(G, APassphrase);
    if S <> '' then
    begin
      R2 := FSq.ImportFile(S, APassphrase);
      Result.Items := Result.Items + R2.Items;
      Result.Notes := Result.Notes + R2.Notes;
    end;
  finally
    RemoveTmp(Tmp);
  end;
end;

function TDualEngine.HasUnsupportedKey(const AFileName: string): Boolean;
var
  G, S, Tmp: string;
begin
  if not SplitKeyFile(AFileName, G, S, Tmp) then
    Exit(FGpg.HasUnsupportedKey(AFileName));
  try
    { the v6 keys are Sequoia's now; only what GnuPG gets can still be unsupported }
    Result := (G <> '') and FGpg.HasUnsupportedKey(G);
  finally
    RemoveTmp(Tmp);
  end;
end;

function TDualEngine.CheckPassphrase(const AFingerprint: string; const APassphrase: TBytes;
  out AReason: string): Boolean;
begin
  Result := ByKey(AFingerprint).CheckPassphrase(AFingerprint, APassphrase, AReason);
end;

function TDualEngine.EncryptText(const AText: string; const ARecipients: TArray<string>;
  const ASigner: string; const APassphrase: TBytes): TCryptoResult;
var
  E: IKeyEngine;
  Err: string;
begin
  E := ForRecipients(ARecipients, ASigner, Err);
  if E = nil then
  begin
    FillChar(Result, SizeOf(Result), 0);
    Result.Error := Err;
    Exit;
  end;
  Result := E.EncryptText(AText, ARecipients, ASigner, APassphrase);
end;

function TDualEngine.SignText(const AText, ASigner: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(ASigner).SignText(AText, ASigner, APassphrase);
end;

const
  DAMAGED_TEXT = 'This message is damaged or was tampered with, so it can''t be read. Ask the sender for a new copy.';

{ What the engines' parser errors look like when the message itself was changed or cut short }
function IsDamageError(const AErr: string): Boolean;
const
  Marks: array[0..13] of string = ('invalid packet', 'mpi larger', 'too short', 'CRC error', 'invalid armor',
    'premature', 'unknown version', 'invalid radix64', 'malformed', 'unexpected', 'Bad data', 'truncated',
    'invalid character', 'packet parse');
var
  M: string;
begin
  Result := False;
  for M in Marks do
    if ContainsText(AErr, M) then Exit(True);
end;

{ A damaged message: a clear-signed text is still shown, with its signature reported as not valid (the viewer
  turns red); anything else can't be read at all. }
function DamagedResult(const AText: string): TCryptoResult;
begin
  FillChar(Result, SizeOf(Result), 0);
  if AText.Contains('-----BEGIN PGP SIGNED MESSAGE') then
  begin
    Result.Ok := True;
    Result.Sig := ssBad;
    Result.Text := ClearSignedBody(AText);
  end
  else
    Result.Error := DAMAGED_TEXT;
end;

function TDualEngine.DecryptText(const AText: string; const APassphrase: TBytes): TCryptoResult;
var
  E: IKeyEngine;
  R2: TCryptoResult;
  K: TKeyInfo;
  Why: string;
begin
  { a changed letter in armored text: its checksum no longer fits (the engines' own errors for it are cryptic) }
  if ArmorDamaged(TEncoding.UTF8.GetBytes(AText)) then
    Exit(DamagedResult(AText));
  E := ForMessage(TEncoding.UTF8.GetBytes(AText));
  Result := E.DecryptText(AText, APassphrase);
  { something the packet scan couldn't see into (e.g. a compressed signed message) that GnuPG can't read either:
    give Sequoia a try; its answer is only used when it worked }
  if (E = FGpg) and (FSq <> nil) and not Result.Ok and not Result.WrongPassphrase and (Result.Sig = ssNone) and
     SequoiaAvailable and (Length(FSq.ListKeys) > 0) and ScanMessage(TEncoding.UTF8.GetBytes(AText)).IsOpenPgp then
  begin
    R2 := FSq.DecryptText(AText, APassphrase);
    if R2.Ok then
      Result := R2;
  end;
  if Result.Ok or (Result.Sig in [ssBad, ssGood, ssExpired]) then
    Exit;
  if not Result.WrongPassphrase and IsDamageError(Result.Error) then
    Exit(DamagedResult(AText));
  { a clear-signed text whose signature no engine could even read is a bad signature, not an error }
  if not Result.WrongPassphrase and AText.Contains('-----BEGIN PGP SIGNED MESSAGE') then
    Exit(DamagedResult(AText));
  { sq says "wrong password" for a damaged v6 message too (RFC 9580 armor has no checksum): if the passphrase
    opens one of your v6 keys, the passphrase was right and the message is what is wrong }
  if Result.WrongPassphrase and (E = FSq) and (Length(APassphrase) > 0) then
    for K in FSq.ListKeys do
      if K.HasSecret and FSq.CheckPassphrase(K.Fingerprint, APassphrase, Why) then
        Exit(DamagedResult(AText));
end;

function TDualEngine.MessageRecipients(const AText: string): TArray<string>;
begin
  Result := ForMessage(TEncoding.UTF8.GetBytes(AText)).MessageRecipients(AText);
end;

function TDualEngine.FileRecipients(const AFileName: string): TArray<string>;
begin
  Result := ForFile(AFileName).FileRecipients(AFileName);
end;

function TDualEngine.EncryptFile(const AInFile, AOutFile: string;
  const ARecipients: TArray<string>): TCryptoResult;
var
  E: IKeyEngine;
  Err: string;
begin
  E := ForRecipients(ARecipients, '', Err);
  if E = nil then
  begin
    FillChar(Result, SizeOf(Result), 0);
    Result.Error := Err;
    Exit;
  end;
  Result := E.EncryptFile(AInFile, AOutFile, ARecipients);
end;

function TDualEngine.DecryptFile(const AInFile, AOutFile: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ForFile(AInFile).DecryptFile(AInFile, AOutFile, APassphrase);
end;

function TDualEngine.EncryptFileAdv(const AInFile, AOutFile, AInnerName: string;
  const ARecipients: TArray<string>; const ASigner: string;
  const ASignerPass, ASymPass: TBytes; ACompress: Boolean): TCryptoResult;
var
  E: IKeyEngine;
  Err: string;
begin
  { PGP Zip: the same routing as every other message (v6 recipients / signer = Sequoia, mixed = refused); a
    passphrase-only archive without a v6 signer stays with GnuPG }
  E := ForRecipients(ARecipients, ASigner, Err);
  if E = nil then
  begin
    FillChar(Result, SizeOf(Result), 0);
    Result.Error := Err;
    Exit;
  end;
  Result := E.EncryptFileAdv(AInFile, AOutFile, AInnerName, ARecipients, ASigner, ASignerPass, ASymPass, ACompress);
end;

function TDualEngine.DecryptFileEx(const AInFile, AOutFile: string; const APassphrase: TBytes): TCryptoResult;
var
  E: IKeyEngine;
  R2: TCryptoResult;
  SqOut: string;
begin
  E := ForFile(AInFile);
  Result := E.DecryptFileEx(AInFile, AOutFile, APassphrase);
  { a passphrase archive signed by an RFC 9580 key: sq writes the old (SKESK v4 / SEIPD v1) wrapper even then, so
    nothing outside says v6 and GnuPG opens it, but can't check the v6 signature inside.  When the signer is a key
    Sequoia holds, let Sequoia open it again (into a separate file, so GnuPG's result stays if that fails). }
  if (E = FGpg) and (FSq <> nil) and Result.Ok and (Result.Sig = ssNoKey) and (Result.SignerKeyId <> '') and
     IsSqKey(Result.SignerKeyId) then
  begin
    SqOut := AOutFile + '.sq';
    R2 := FSq.DecryptFileEx(AInFile, SqOut, APassphrase);
    if R2.Ok and (R2.Sig <> ssNoKey) then
    begin
      SecureDeleteFile(AOutFile);
      if RenameFile(SqOut, AOutFile) then
        Result := R2
      else
      begin
        SecureDeleteFile(SqOut);
        Result.Ok := False;
        Result.Error := 'Could not write ' + AOutFile;
      end;
    end
    else
      SecureDeleteFile(SqOut);
  end;
end;

function TDualEngine.ExportPublicKey(const AFingerprint: string): TCryptoResult;
begin
  Result := ByKey(AFingerprint).ExportPublicKey(AFingerprint);
end;

function TDualEngine.DeleteKey(const AFingerprint: string; AIncludingSecret: Boolean): TCryptoResult;
begin
  Result := ByKey(AFingerprint).DeleteKey(AFingerprint, AIncludingSecret);
end;

function TDualEngine.SetOwnerTrust(const AFingerprint: string; ATrust: Char): TCryptoResult;
begin
  Result := ByKey(AFingerprint).SetOwnerTrust(AFingerprint, ATrust);
end;

function TDualEngine.SignKey(const AFingerprint, ASignerFingerprint: string; ALocal: Boolean;
  const APassphrase: TBytes): TCryptoResult;
begin
  if IsSqKey(AFingerprint) or IsSqKey(ASignerFingerprint) then
    Result := FSq.SignKey(AFingerprint, ASignerFingerprint, ALocal, APassphrase)
  else
    Result := FGpg.SignKey(AFingerprint, ASignerFingerprint, ALocal, APassphrase);
end;

function TDualEngine.ListCertifications(const AFingerprint: string): TArray<TCertInfo>;
begin
  Result := ByKey(AFingerprint).ListCertifications(AFingerprint);
end;

function TDualEngine.VerifyDetached(const ASigFile, ADataFile: string): TCryptoResult;
begin
  Result := ForFile(ASigFile).VerifyDetached(ASigFile, ADataFile);
end;

function TDualEngine.SignFile(const AFile, ASignerFingerprint, ASigFile: string; AArmor: Boolean;
  const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(ASignerFingerprint).SignFile(AFile, ASignerFingerprint, ASigFile, AArmor, APassphrase);
end;

function TDualEngine.GenerateKey(const AName, AEmail: string; ABits, AExpireDays: Integer;
  const APassphrase: TBytes): TCryptoResult;
begin
  Result := FGpg.GenerateKey(AName, AEmail, ABits, AExpireDays, APassphrase);
end;

function TDualEngine.GenerateKeyAlgo(const AName, AEmail, APrimaryAlgo, ASubAlgo: string; AExpireDays: Integer;
  const APassphrase: TBytes): TCryptoResult;
begin
  if (APrimaryAlgo = PQ6_SUITE[False]) or (APrimaryAlgo = PQ6_SUITE[True]) then
  begin
    if FSq = nil then
    begin
      FillChar(Result, SizeOf(Result), 0);
      Result.Error := 'Sequoia (Sequoia\sq.exe) is missing, so RFC 9580 keys can''t be made. Reinstall CryptLok.';
      Exit;
    end;
    Result := FSq.GenerateKeyAlgo(AName, AEmail, APrimaryAlgo, ASubAlgo, AExpireDays, APassphrase);
  end
  else
    Result := FGpg.GenerateKeyAlgo(AName, AEmail, APrimaryAlgo, ASubAlgo, AExpireDays, APassphrase);
end;

function TDualEngine.AddEncryptionSubkey(const AFingerprint, ASubAlgo: string; AExpireDays: Integer;
  const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).AddEncryptionSubkey(AFingerprint, ASubAlgo, AExpireDays, APassphrase);
end;

function TDualEngine.ChangePassphrase(const AFingerprint: string; const AOld, ANew: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).ChangePassphrase(AFingerprint, AOld, ANew);
end;

function TDualEngine.AddUserId(const AFingerprint, AName, AEmail: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).AddUserId(AFingerprint, AName, AEmail, APassphrase);
end;

function TDualEngine.SetPrimaryUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).SetPrimaryUserId(AFingerprint, AUserId, APassphrase);
end;

function TDualEngine.RevokeUserId(const AFingerprint, AUserId: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).RevokeUserId(AFingerprint, AUserId, APassphrase);
end;

procedure TDualEngine.StopAgent;
begin
  FGpg.StopAgent;
end;

function TDualEngine.ReadKeyExtras(const AFingerprint: string; out APhotos: TArray<TBytes>;
  out APrefs: TKeyPrefs): Boolean;
begin
  Result := ByKey(AFingerprint).ReadKeyExtras(AFingerprint, APhotos, APrefs);
end;

function TDualEngine.AddPhotoId(const AFingerprint, AJpegFile: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).AddPhotoId(AFingerprint, AJpegFile, APassphrase);
end;

function TDualEngine.RemovePhotoId(const AFingerprint: string; APhotoNumber: Integer): TCryptoResult;
begin
  Result := ByKey(AFingerprint).RemovePhotoId(AFingerprint, APhotoNumber);
end;

function TDualEngine.SetKeyPreferences(const AFingerprint: string; const ACiphers, AHashes,
  ACompression: TArray<string>; const AKeyserver: string; const APassphrase: TBytes): TCryptoResult;
begin
  Result := ByKey(AFingerprint).SetKeyPreferences(AFingerprint, ACiphers, AHashes, ACompression, AKeyserver,
    APassphrase);
end;

end.
