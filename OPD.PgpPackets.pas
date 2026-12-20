unit OPD.PgpPackets;

{ A small OpenPGP packet reader for the Sequoia (RFC 9580 / v6) side of CryptLok.  sq has no machine-readable
  output, so the key list is read straight from the certificates sq stores, and messages are looked at here to
  decide which engine handles them.

  - ReadCerts: certificates (transferable public or secret keys) with their user IDs, subkeys, dates, key flags,
    expiry and revocations, taken from the newest self-signatures.  Signatures are NOT checked here: sq checks
    them when it imports and uses a key; this is only for showing the key list.
  - ScanMessage: what an encrypted / signed message or signature contains: PKESK recipients, whether anything in
    it is v6 (only Sequoia can read it), and the issuer + time of the first signature.

  Armored data is decoded first (all blocks; for a clear-signed text, its signature block). }

interface

uses
  System.SysUtils, System.Classes, OPD.Engine;

type
  TPgpCert = record
    Info: TKeyInfo;
    Version: Integer;      { version of the primary key packet }
    HasSecret: Boolean;    { secret key packets in the data }
    Start, Stop: Integer;  { byte range of the whole certificate in the (decoded) data }
  end;
  TPgpCertArray = TArray<TPgpCert>;

  TPgpScan = record
    IsOpenPgp: Boolean;          { at least one packet could be read }
    HasV6: Boolean;              { a v6 PKESK, signature or one-pass signature, or SEIPD v2 }
    Encrypted: Boolean;          { has PKESK / SKESK / encrypted data packets }
    Recipients: TArray<string>;  { key IDs (16 hex) of the PKESK packets, upper case }
    RecipientFprs: TArray<string>; { fingerprints from v6 PKESKs (empty string for v3 or anonymous ones) }
    SignerFpr: string;           { issuer fingerprint of the first signature found (40 or 64 hex) }
    SignerKeyId: string;         { its key ID (16 hex) }
    SignedOn: TDateTime;         { signature creation time, 0 = unknown }
  end;

{ Decodes ASCII armor.  Not armored = returned unchanged.  All armored blocks are decoded and joined; of a
  clear-signed text only the signature block is taken. }
function Dearmor(const AData: TBytes): TBytes;
function IsArmored(const AData: TBytes): Boolean;
{ True when an armored block's CRC-24 line ("=XXXX") does not match its data: the text was changed after it was
  made (one changed letter is always caught).  Blocks without a CRC line (RFC 9580 dropped it) count as fine. }
function ArmorDamaged(const AData: TBytes): Boolean;
function ReadCerts(const AData: TBytes): TPgpCertArray;
function ReadCertsFromFile(const AFileName: string): TPgpCertArray;
function ScanMessage(const AData: TBytes): TPgpScan;
{ Reads at most AMaxBytes of the file (the packets at the front are enough to route a message). }
function ScanFile(const AFileName: string; AMaxBytes: Integer = 4 * 1024 * 1024): TPgpScan;
function BytesToHex(const AData: TBytes; AStart, ACount: Integer): string;

implementation

uses
  System.NetEncoding, System.Hash, System.DateUtils, System.StrUtils, System.Generics.Collections, System.Math;

function BytesToHex(const AData: TBytes; AStart, ACount: Integer): string;
const
  H: array[0..15] of Char = '0123456789ABCDEF';
var
  I: Integer;
begin
  SetLength(Result, ACount * 2);
  for I := 0 to ACount - 1 do
  begin
    Result[I * 2 + 1] := H[AData[AStart + I] shr 4];
    Result[I * 2 + 2] := H[AData[AStart + I] and 15];
  end;
end;

{ ---- armor ------------------------------------------------------------------------------------- }

function IsArmored(const AData: TBytes): Boolean;
var
  S: string;
begin
  S := TEncoding.ASCII.GetString(AData, 0, Min(Length(AData), 65536));
  Result := Pos('-----BEGIN PGP ', S) > 0;
end;

function Dearmor(const AData: TBytes): TBytes;
var
  Text, Line, B64: string;
  Lines: TArray<string>;
  I: Integer;
  InBlock, InBody: Boolean;
  Part: TBytes;
begin
  if not IsArmored(AData) then
    Exit(AData);
  Result := nil;
  Text := TEncoding.ANSI.GetString(AData).Replace(#13, '');
  Lines := Text.Split([#10]);
  InBlock := False;
  InBody := False;
  B64 := '';
  for I := 0 to High(Lines) do
  begin
    Line := Trim(Lines[I]);
    { a byte order mark or other junk in front of the armor line (files saved by Notepad) }
    if (Pos('-----BEGIN PGP ', Line) > 1) then
      Line := Copy(Line, Pos('-----BEGIN PGP ', Line), MaxInt);
    if not InBlock then
    begin
      if Line.StartsWith('-----BEGIN PGP ') and not Line.StartsWith('-----BEGIN PGP SIGNED MESSAGE') then
      begin
        InBlock := True;
        InBody := False;
        B64 := '';
      end;
      Continue;
    end;
    if Line.StartsWith('-----END PGP ') then
    begin
      try
        Part := TNetEncoding.Base64.DecodeStringToBytes(B64);
      except
        Part := nil;
      end;
      Result := Result + Part;
      InBlock := False;
      Continue;
    end;
    if not InBody then
    begin
      { header lines ("Version: ...", "Comment: ...") end with an empty line }
      if Line = '' then
        InBody := True
      else if Pos(':', Line) = 0 then
      begin
        InBody := True;           { no header block at all }
        B64 := B64 + Line;
      end;
      Continue;
    end;
    if Line.StartsWith('=') then  { CRC-24 line }
      Continue;
    B64 := B64 + Line;
  end;
end;

function Crc24(const D: TBytes): Cardinal;
var
  I, J: Integer;
begin
  Result := $B704CE;
  for I := 0 to High(D) do
  begin
    Result := Result xor (Cardinal(D[I]) shl 16);
    for J := 1 to 8 do
    begin
      Result := Result shl 1;
      if (Result and $1000000) <> 0 then
        Result := Result xor $1864CFB;
    end;
  end;
  Result := Result and $FFFFFF;
end;

function ArmorDamaged(const AData: TBytes): Boolean;
var
  Lines: TArray<string>;
  Line, B64, Crc: string;
  I: Integer;
  InBlock, InBody: Boolean;
  Data, C: TBytes;
begin
  Result := False;
  if not IsArmored(AData) then
    Exit;
  Lines := TEncoding.ANSI.GetString(AData).Replace(#13, '').Split([#10]);
  InBlock := False;
  InBody := False;
  for I := 0 to High(Lines) do
  begin
    Line := Trim(Lines[I]);
    if Pos('-----BEGIN PGP ', Line) > 1 then
      Line := Copy(Line, Pos('-----BEGIN PGP ', Line), MaxInt);
    if not InBlock then
    begin
      if Line.StartsWith('-----BEGIN PGP ') and not Line.StartsWith('-----BEGIN PGP SIGNED MESSAGE') then
      begin
        InBlock := True;
        InBody := False;
        B64 := '';
        Crc := '';
      end;
      Continue;
    end;
    if Line.StartsWith('-----END PGP ') then
    begin
      InBlock := False;
      if Crc = '' then
        Continue;
      try
        Data := TNetEncoding.Base64.DecodeStringToBytes(B64);
        C := TNetEncoding.Base64.DecodeStringToBytes(Crc);
      except
        Exit(True);
      end;
      if (Length(C) <> 3) or (Crc24(Data) <> (Cardinal(C[0]) shl 16 or Cardinal(C[1]) shl 8 or C[2])) then
        Exit(True);
      Continue;
    end;
    if not InBody then
    begin
      if Line = '' then
        InBody := True
      else if Pos(':', Line) = 0 then
      begin
        InBody := True;
        B64 := B64 + Line;
      end;
      Continue;
    end;
    if Line.StartsWith('=') and (Length(Line) = 5) then
      Crc := Copy(Line, 2, 4)
    else
      B64 := B64 + Line;
  end;
end;

{ ---- packet walking ----------------------------------------------------------------------------- }

type
  TPacket = record
    Tag: Integer;
    HeadStart: Integer;   { offset of the packet header }
    BodyStart: Integer;
    BodyLen: Integer;     { length of the first (or only) body chunk }
    Next: Integer;        { offset after the whole packet }
    Partial: Boolean;     { body uses partial lengths (only BodyStart..BodyStart+BodyLen is contiguous) }
  end;

function U32(const D: TBytes; P: Integer): Int64;
begin
  Result := (Int64(D[P]) shl 24) or (Int64(D[P + 1]) shl 16) or (Int64(D[P + 2]) shl 8) or D[P + 3];
end;

{ Reads the packet at P.  Returns False at the end of the data or on a header that does not fit. }
function NextPacket(const D: TBytes; P: Integer; out K: TPacket): Boolean;
var
  N, B, L: Integer;
  Len: Int64;
  Q: Integer;
begin
  Result := False;
  N := Length(D);
  if P >= N then Exit;
  K.HeadStart := P;
  K.Partial := False;
  B := D[P]; Inc(P);
  if (B and $80) = 0 then Exit;
  if (B and $40) <> 0 then
  begin
    K.Tag := B and $3F;
    if P >= N then Exit;
    L := D[P]; Inc(P);
    if L < 192 then Len := L
    else if L < 224 then
    begin
      if P >= N then Exit;
      Len := ((L - 192) shl 8) + D[P] + 192; Inc(P);
    end
    else if L = 255 then
    begin
      if P + 4 > N then Exit;
      Len := U32(D, P); Inc(P, 4);
    end
    else
    begin
      { partial body length: chunks until a normal length }
      K.Partial := True;
      K.BodyStart := P;
      K.BodyLen := 1 shl (L and $1F);
      Q := P + K.BodyLen;
      while True do
      begin
        if Q >= N then begin K.Next := N; Exit(True); end;
        L := D[Q]; Inc(Q);
        if L < 192 then begin Inc(Q, L); Break; end
        else if L < 224 then
        begin
          if Q >= N then begin K.Next := N; Exit(True); end;
          Inc(Q, ((L - 192) shl 8) + D[Q] + 192 + 1);
          Break;
        end
        else if L = 255 then
        begin
          if Q + 4 > N then begin K.Next := N; Exit(True); end;
          Inc(Q, 4 + U32(D, Q));
          Break;
        end
        else
          Inc(Q, 1 shl (L and $1F));
      end;
      K.Next := Min(Q, N);
      Exit(True);
    end;
  end
  else
  begin
    K.Tag := (B shr 2) and $F;
    case B and 3 of
      0: begin if P >= N then Exit; Len := D[P]; Inc(P); end;
      1: begin if P + 2 > N then Exit; Len := (Integer(D[P]) shl 8) or D[P + 1]; Inc(P, 2); end;
      2: begin if P + 4 > N then Exit; Len := U32(D, P); Inc(P, 4); end;
    else
      Len := N - P;
    end;
  end;
  K.BodyStart := P;
  K.BodyLen := Integer(Min(Len, Int64(N - P)));   { a truncated last packet keeps what is there }
  K.Next := P + K.BodyLen;
  Result := True;
end;

{ ---- signatures --------------------------------------------------------------------------------- }

type
  TSigInfo = record
    Valid: Boolean;
    Version: Integer;
    SigType: Integer;
    Created: Int64;        { unix seconds }
    KeyExpire: Int64;      { seconds after key creation, 0 = never, -1 = not stated }
    HasFlags: Boolean;
    Flags: Integer;
    PrimaryUid: Boolean;
    IssuerFpr: string;
    IssuerKeyId: string;
  end;

procedure ReadSubpackets(const D: TBytes; P, AEnd: Integer; var S: TSigInfo);
var
  L, T, Q: Integer;
  Len: Int64;
begin
  while P < AEnd do
  begin
    L := D[P]; Inc(P);
    if L < 192 then Len := L
    else if L < 255 then
    begin
      if P >= AEnd then Exit;
      Len := ((L - 192) shl 8) + D[P] + 192; Inc(P);
    end
    else
    begin
      if P + 4 > AEnd then Exit;
      Len := U32(D, P); Inc(P, 4);
    end;
    if (Len < 1) or (P + Len > AEnd) then Exit;
    T := D[P] and $7F;
    Q := P + 1;
    case T of
      2: if Len >= 5 then S.Created := U32(D, Q);
      9: if Len >= 5 then S.KeyExpire := U32(D, Q);
      27: if Len >= 2 then begin S.HasFlags := True; S.Flags := D[Q]; end;
      25: if Len >= 2 then S.PrimaryUid := D[Q] <> 0;
      16: if Len >= 9 then S.IssuerKeyId := BytesToHex(D, Q, 8);
      33: if Len >= 2 then
          begin
            if (D[Q] = 6) and (Len >= 34) then S.IssuerFpr := BytesToHex(D, Q + 1, 32)
            else if (D[Q] = 4) and (Len >= 22) then S.IssuerFpr := BytesToHex(D, Q + 1, 20);
          end;
    end;
    Inc(P, Len);
  end;
end;

function ReadSig(const D: TBytes; const K: TPacket): TSigInfo;
var
  P, E, HL, UL: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.KeyExpire := -1;
  P := K.BodyStart;
  E := K.BodyStart + K.BodyLen;
  if P + 6 > E then Exit;
  Result.Version := D[P];
  Result.SigType := D[P + 1];
  if Result.Version in [4, 5, 6] then
  begin
    if Result.Version = 6 then
    begin
      if P + 8 > E then Exit;
      HL := Integer(U32(D, P + 4));
      P := P + 8;
    end
    else
    begin
      HL := (Integer(D[P + 4]) shl 8) or D[P + 5];
      P := P + 6;
    end;
    if (HL < 0) or (P + HL > E) then Exit;
    ReadSubpackets(D, P, P + HL, Result);
    P := P + HL;
    { unhashed area: the issuer key ID often lives there }
    if Result.Version = 6 then
    begin
      if P + 4 > E then begin Result.Valid := True; Exit; end;
      UL := Integer(U32(D, P)); P := P + 4;
    end
    else
    begin
      if P + 2 > E then begin Result.Valid := True; Exit; end;
      UL := (Integer(D[P]) shl 8) or D[P + 1]; P := P + 2;
    end;
    if (UL >= 0) and (P + UL <= E) then
      ReadSubpackets(D, P, P + UL, Result);
    if (Result.IssuerKeyId = '') and (Result.IssuerFpr <> '') then
      Result.IssuerKeyId := KeyIdOfFpr(Result.IssuerFpr);
    Result.Valid := True;
  end
  else if Result.Version = 3 then
  begin
    if P + 15 > E then Exit;
    Result.SigType := D[P + 2];
    Result.Created := U32(D, P + 3);
    Result.IssuerKeyId := BytesToHex(D, P + 7, 8);
    Result.Valid := True;
  end;
end;

{ ---- keys --------------------------------------------------------------------------------------- }

type
  TKeyPkt = record
    Valid: Boolean;
    Version: Integer;
    Created: Int64;
    Algo: Integer;
    Fpr: string;
  end;

function ReadKeyPkt(const D: TBytes; const K: TPacket): TKeyPkt;
var
  P, E, PubLen: Integer;
  MatLen: Int64;
  Buf: TBytes;
  H: THashSHA2;
begin
  FillChar(Result, SizeOf(Result), 0);
  P := K.BodyStart;
  E := K.BodyStart + K.BodyLen;
  if P + 6 > E then Exit;
  Result.Version := D[P];
  Result.Created := U32(D, P + 1);
  Result.Algo := D[P + 5];
  if Result.Version = 6 then
  begin
    if P + 10 > E then Exit;
    MatLen := U32(D, P + 6);
    if P + 10 + MatLen > E then Exit;
    PubLen := 10 + Integer(MatLen);
    { v6 fingerprint = SHA-256(0x9B, 4-octet length, public key packet body) }
    SetLength(Buf, 5 + PubLen);
    Buf[0] := $9B;
    Buf[1] := (PubLen shr 24) and $FF;
    Buf[2] := (PubLen shr 16) and $FF;
    Buf[3] := (PubLen shr 8) and $FF;
    Buf[4] := PubLen and $FF;
    Move(D[P], Buf[5], PubLen);
    H := THashSHA2.Create;
    H.Update(Buf);
    Result.Fpr := BytesToHex(H.HashAsBytes, 0, 32);
  end;
  { v4 and older keys belong to GnuPG; only their version matters here }
  Result.Valid := True;
end;

function MLBits(AAlgo: Integer): Integer;
begin
  case AAlgo of
    30: Result := 65;
    31: Result := 87;
    32, 33: Result := 128;
    34: Result := 256;
    35: Result := 768;
    36: Result := 1024;
    25, 27: Result := 255;
    26, 28: Result := 448;
  else
    Result := 0;
  end;
end;

function FlagsToCaps(AFlags: Integer): string;
begin
  Result := '';
  if AFlags and $04 <> 0 then Result := Result + 'e'
  else if AFlags and $08 <> 0 then Result := Result + 'e';
  if AFlags and $02 <> 0 then Result := Result + 's';
  if AFlags and $01 <> 0 then Result := Result + 'c';
  if AFlags and $20 <> 0 then Result := Result + 'a';
end;

function UnixTime(ASecs: Int64): TDateTime;
begin
  if ASecs > 0 then Result := UnixToDateTime(ASecs, False) else Result := 0;
end;

procedure SplitUid(const AUid: string; out AName, AEmail: string);
var
  P, Q: Integer;
begin
  P := LastDelimiter('<', AUid);
  Q := LastDelimiter('>', AUid);
  if (P > 0) and (Q > P) then
  begin
    AEmail := Copy(AUid, P + 1, Q - P - 1);
    AName := Trim(Copy(AUid, 1, P - 1));
  end
  else if (Pos('@', AUid) > 0) and (Pos(' ', Trim(AUid)) = 0) then
  begin
    AName := '';
    AEmail := Trim(AUid);
  end
  else
  begin
    AName := Trim(AUid);
    AEmail := '';
  end;
end;

type
  { what is being collected while walking one certificate }
  TCertBuild = class
    Cert: TPgpCert;
    Fpr: string;
    KeyCreated: Int64;
    { primary key: newest direct-key self-signature and newest user ID self-signature }
    DirectSig, UidSig: TSigInfo;
    UidSigPrimary: Boolean;
    Uids: TList<TUserIdInfo>;
    UidNewest: TList<Int64>;          { newest self-certification time per user ID }
    Subs: TList<TSubKeyInfo>;
    SubSigTime: TList<Int64>;
    SubExpire: TList<Int64>;
    SubCreated: TList<Int64>;
    constructor Create;
    destructor Destroy; override;
    function Finish(const ANow: TDateTime): TPgpCert;
  end;

constructor TCertBuild.Create;
begin
  inherited Create;
  FillChar(DirectSig, SizeOf(DirectSig), 0);
  FillChar(UidSig, SizeOf(UidSig), 0);
  Uids := TList<TUserIdInfo>.Create;
  UidNewest := TList<Int64>.Create;
  Subs := TList<TSubKeyInfo>.Create;
  SubSigTime := TList<Int64>.Create;
  SubExpire := TList<Int64>.Create;
  SubCreated := TList<Int64>.Create;
end;

destructor TCertBuild.Destroy;
begin
  Uids.Free;
  UidNewest.Free;
  Subs.Free;
  SubSigTime.Free;
  SubExpire.Free;
  SubCreated.Free;
  inherited;
end;

function TCertBuild.Finish(const ANow: TDateTime): TPgpCert;
var
  Src: TSigInfo;
  I: Integer;
  S: TSubKeyInfo;
  All: string;
  C: Char;
begin
  Result := Cert;
  { RFC 9580: the direct-key signature describes a v6 primary key; else the (primary) user ID binding }
  if DirectSig.Valid then Src := DirectSig else Src := UidSig;
  if Src.Valid then
  begin
    if Src.HasFlags then Result.Info.Caps := FlagsToCaps(Src.Flags);
    if Src.KeyExpire > 0 then Result.Info.Expires := UnixTime(KeyCreated + Src.KeyExpire);
  end;
  if (Result.Info.Caps = '') then
    Result.Info.Caps := 'c';
  Result.Info.Expired := (Result.Info.Expires > 0) and (Result.Info.Expires < ANow);
  for I := 0 to Subs.Count - 1 do
  begin
    S := Subs[I];
    if SubExpire[I] > 0 then
      S.Expires := UnixTime(SubCreated[I] + SubExpire[I]);
    if (Result.Info.Expires > 0) and ((S.Expires = 0) or (S.Expires > Result.Info.Expires)) then
      S.Expires := Result.Info.Expires;       { a subkey can't outlive its primary key }
    S.Expired := (S.Expires > 0) and (S.Expires < ANow);
    S.Revoked := S.Revoked or Result.Info.Revoked;
    Subs[I] := S;
  end;
  { primary user ID first }
  Result.Info.UserIds := Uids.ToArray;
  Result.Info.SubKeys := Subs.ToArray;
  { key-level capabilities in upper case, like gpg's colon listing: what the whole key can still do }
  All := '';
  if not Result.Info.Revoked and not Result.Info.Expired then
  begin
    All := Result.Info.Caps;
    for S in Result.Info.SubKeys do
      if not S.Revoked and not S.Expired then
        All := All + S.Caps;
  end;
  for C in 'esca' do
    if Pos(C, All) > 0 then
      Result.Info.Caps := Result.Info.Caps + UpCase(C);
  if Result.Info.Revoked then Result.Info.Validity := 'r'
  else if Result.Info.Expired then Result.Info.Validity := 'e'
  else Result.Info.Validity := '-';
  Result.Info.OwnerTrust := '-';
end;

function ReadCerts(const AData: TBytes): TPgpCertArray;
var
  D: TBytes;
  P: Integer;
  K: TPacket;
  L: TList<TPgpCert>;
  B: TCertBuild;
  Kp: TKeyPkt;
  Sg: TSigInfo;
  Context: Integer;          { 0 primary, 1 user ID, 2 subkey, 3 user attribute }
  U: TUserIdInfo;
  S: TSubKeyInfo;
  Now: TDateTime;
  Raw: TBytes;
  IsSelf: Boolean;

  procedure Flush(AEnd: Integer);
  begin
    if B <> nil then
    begin
      B.Cert.Stop := AEnd;
      L.Add(B.Finish(Now));
      FreeAndNil(B);
    end;
  end;

begin
  D := Dearmor(AData);
  Now := System.SysUtils.Now;
  L := TList<TPgpCert>.Create;
  B := nil;
  Context := 0;
  try
    P := 0;
    while NextPacket(D, P, K) do
    begin
      case K.Tag of
        5, 6:
          begin
            Flush(K.HeadStart);
            Kp := ReadKeyPkt(D, K);
            B := TCertBuild.Create;
            FillChar(B.Cert, SizeOf(B.Cert), 0);
            B.Cert.Start := K.HeadStart;
            B.Cert.Version := Kp.Version;
            B.Cert.HasSecret := K.Tag = 5;
            B.Cert.Info.Version := Kp.Version;
            B.Cert.Info.Algo := Kp.Algo;
            B.Cert.Info.Bits := MLBits(Kp.Algo);
            B.Cert.Info.Created := UnixTime(Kp.Created);
            B.Cert.Info.Fingerprint := Kp.Fpr;
            if Kp.Fpr <> '' then
              B.Cert.Info.KeyId := KeyIdOfFpr(Kp.Fpr);
            B.Cert.Info.HasSecret := K.Tag = 5;
            B.Fpr := Kp.Fpr;
            B.KeyCreated := Kp.Created;
            Context := 0;
          end;
        7, 14:
          if B <> nil then
          begin
            if K.Tag = 7 then B.Cert.HasSecret := True;
            Kp := ReadKeyPkt(D, K);
            FillChar(S, SizeOf(S), 0);
            S.Algo := Kp.Algo;
            S.Bits := MLBits(Kp.Algo);
            S.Created := UnixTime(Kp.Created);
            S.Fingerprint := Kp.Fpr;
            if Kp.Fpr <> '' then S.KeyId := KeyIdOfFpr(Kp.Fpr);
            B.Subs.Add(S);
            B.SubSigTime.Add(-1);
            B.SubExpire.Add(0);
            B.SubCreated.Add(Kp.Created);
            Context := 2;
          end;
        13:
          if B <> nil then
          begin
            FillChar(U, SizeOf(U), 0);
            SetLength(Raw, K.BodyLen);
            if K.BodyLen > 0 then Move(D[K.BodyStart], Raw[0], K.BodyLen);
            U.UserId := TEncoding.UTF8.GetString(Raw);
            SplitUid(U.UserId, U.Name, U.Email);
            U.Validity := '-';
            B.Uids.Add(U);
            B.UidNewest.Add(-1);
            Context := 1;
          end;
        17:
          if B <> nil then
          begin
            FillChar(U, SizeOf(U), 0);
            U.UserId := '(photo ID)';
            U.IsPhoto := True;
            U.Validity := '-';
            B.Uids.Add(U);
            B.UidNewest.Add(-1);
            Context := 3;
          end;
        2:
          if B <> nil then
          begin
            Sg := ReadSig(D, K);
            if not Sg.Valid then
            begin
              P := K.Next;
              Continue;
            end;
            { a self-signature: issued by the primary key (no issuer stated = assume self) }
            IsSelf := ((Sg.IssuerFpr = '') and (Sg.IssuerKeyId = '')) or SameText(Sg.IssuerFpr, B.Fpr) or
              ((B.Fpr <> '') and SameText(Sg.IssuerKeyId, KeyIdOfFpr(B.Fpr)));
            if not IsSelf then
            begin
              P := K.Next;
              Continue;
            end;
            case Sg.SigType of
              $1F: if Sg.Created >= B.DirectSig.Created then B.DirectSig := Sg;
              $20: B.Cert.Info.Revoked := True;
              $10..$13:
                if Context in [1, 3] then
                begin
                  if Sg.Created > B.UidNewest[B.Uids.Count - 1] then
                    B.UidNewest[B.Uids.Count - 1] := Sg.Created;
                  { the primary user ID's newest binding wins, else the newest binding of any user ID }
                  if (Context = 1) and ((Sg.PrimaryUid and (not B.UidSigPrimary or (Sg.Created >= B.UidSig.Created))) or
                     (not Sg.PrimaryUid and not B.UidSigPrimary and (Sg.Created >= B.UidSig.Created))) then
                  begin
                    B.UidSig := Sg;
                    B.UidSigPrimary := Sg.PrimaryUid;
                    if Sg.PrimaryUid and (B.Uids.Count > 1) then
                    begin
                      { move the primary user ID to the front }
                      U := B.Uids[B.Uids.Count - 1];
                      B.Uids.Delete(B.Uids.Count - 1);
                      B.Uids.Insert(0, U);
                      B.UidNewest.Insert(0, B.UidNewest[B.UidNewest.Count - 1]);
                      B.UidNewest.Delete(B.UidNewest.Count - 1);
                      Context := 4;    { further signatures of this user ID: index 0 now }
                    end;
                  end;
                end;
              $30:
                if (Context in [1, 3]) and (B.Uids.Count > 0) then
                begin
                  U := B.Uids[B.Uids.Count - 1];
                  U.Revoked := True;
                  U.Validity := 'r';
                  B.Uids[B.Uids.Count - 1] := U;
                end
                else if (Context = 4) and (B.Uids.Count > 0) then
                begin
                  U := B.Uids[0];
                  U.Revoked := True;
                  U.Validity := 'r';
                  B.Uids[0] := U;
                end;
              $18:
                if (Context = 2) and (B.Subs.Count > 0) and (Sg.Created >= B.SubSigTime[B.Subs.Count - 1]) then
                begin
                  B.SubSigTime[B.Subs.Count - 1] := Sg.Created;
                  S := B.Subs[B.Subs.Count - 1];
                  if Sg.HasFlags then S.Caps := FlagsToCaps(Sg.Flags);
                  B.Subs[B.Subs.Count - 1] := S;
                  if Sg.KeyExpire >= 0 then
                    B.SubExpire[B.Subs.Count - 1] := Sg.KeyExpire;
                end;
              $28:
                if (Context = 2) and (B.Subs.Count > 0) then
                begin
                  S := B.Subs[B.Subs.Count - 1];
                  S.Revoked := True;
                  B.Subs[B.Subs.Count - 1] := S;
                end;
            end;
          end;
      end;
      P := K.Next;
    end;
    Flush(P);
    Result := L.ToArray;
  finally
    B.Free;
    L.Free;
  end;
end;

function ReadFileBytes(const AFileName: string; AMax: Integer): TBytes;
var
  FS: TFileStream;
  N: Int64;
begin
  Result := nil;
  if not FileExists(AFileName) then Exit;
  FS := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
  try
    N := FS.Size;
    if (AMax > 0) and (N > AMax) then N := AMax;
    SetLength(Result, N);
    if N > 0 then FS.ReadBuffer(Result[0], N);
  finally
    FS.Free;
  end;
end;

function ReadCertsFromFile(const AFileName: string): TPgpCertArray;
begin
  Result := ReadCerts(ReadFileBytes(AFileName, 0));
end;

{ ---- messages ----------------------------------------------------------------------------------- }

function ScanMessage(const AData: TBytes): TPgpScan;
var
  D: TBytes;
  P, Q, FLen: Integer;
  K: TPacket;
  Sg: TSigInfo;
  Ids, Fprs: TList<string>;
  Fpr, Id: string;
begin
  FillChar(Result, SizeOf(Result), 0);
  D := Dearmor(AData);
  Ids := TList<string>.Create;
  Fprs := TList<string>.Create;
  try
    P := 0;
    while NextPacket(D, P, K) do
    begin
      Result.IsOpenPgp := True;
      if K.BodyLen < 1 then
      begin
        P := K.Next;
        Continue;
      end;
      case K.Tag of
        1:
          begin
            Result.Encrypted := True;
            Q := K.BodyStart;
            Fpr := '';
            Id := '';
            if (D[Q] = 3) and (K.BodyLen >= 9) then
              Id := BytesToHex(D, Q + 1, 8)
            else if (D[Q] = 6) and (K.BodyLen >= 2) then
            begin
              Result.HasV6 := True;
              FLen := D[Q + 1];          { key version + fingerprint, 0 = anonymous recipient }
              if (FLen = 33) and (K.BodyLen >= 2 + FLen) and (D[Q + 2] = 6) then
              begin
                Fpr := BytesToHex(D, Q + 3, 32);
                Id := KeyIdOfFpr(Fpr);
              end
              else if (FLen = 21) and (K.BodyLen >= 2 + FLen) and (D[Q + 2] = 4) then
              begin
                Fpr := BytesToHex(D, Q + 3, 20);
                Id := KeyIdOfFpr(Fpr);
              end;
            end;
            if (Id <> '') and (Id <> '0000000000000000') then
            begin
              Ids.Add(Id);
              Fprs.Add(Fpr);
            end;
          end;
        3: Result.Encrypted := True;
        4:
          if D[K.BodyStart] = 6 then Result.HasV6 := True;
        2:
          begin
            Sg := ReadSig(D, K);
            if Sg.Valid and (Sg.Version = 6) then Result.HasV6 := True;
            if Sg.Valid and (Result.SignerKeyId = '') and (Result.SignerFpr = '') then
            begin
              Result.SignerFpr := Sg.IssuerFpr;
              Result.SignerKeyId := Sg.IssuerKeyId;
              Result.SignedOn := UnixTime(Sg.Created);
            end;
          end;
        18:
          begin
            Result.Encrypted := True;
            if D[K.BodyStart] = 2 then Result.HasV6 := True;
            Break;                 { everything after this is encrypted }
          end;
        9, 20:
          begin
            Result.Encrypted := True;
            Break;
          end;
        8: Break;                  { compressed: can't look inside without inflating }
      end;
      P := K.Next;
    end;
    Result.Recipients := Ids.ToArray;
    Result.RecipientFprs := Fprs.ToArray;
  finally
    Ids.Free;
    Fprs.Free;
  end;
end;

function ScanFile(const AFileName: string; AMaxBytes: Integer): TPgpScan;
var
  B: TBytes;
  S: string;
  P: Integer;
begin
  B := ReadFileBytes(AFileName, AMaxBytes);
  if IsArmored(B) then
  begin
    { an armored file cut short would lose its last base64 line: close the block so the front decodes }
    S := TEncoding.ANSI.GetString(B);
    P := S.LastIndexOf(#10);
    if (P > 0) and not S.Contains('-----END PGP ') then
      B := TEncoding.ANSI.GetBytes(Copy(S, 1, P) + #10 + '-----END PGP MESSAGE-----' + #10);
  end;
  Result := ScanMessage(B);
end;

end.
