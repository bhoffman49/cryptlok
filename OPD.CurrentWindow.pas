unit OPD.CurrentWindow;

{ "Current Window" (tray menu), as in PGP Desktop: works on the text you highlighted in the window you were using.

  - The window: while CryptLok runs, a WinEvent hook notes the last foreground window of another program, so the
    tray menu taking the focus does not lose it.
  - Copy: first WM_COPY to the control that has the focus in that window (standard edit / rich edit controls answer
    it, no keystrokes needed); when the clipboard does not change, Ctrl+C is sent with SendInput, but only after the
    window is back in front (checked right before the keystroke, so it can never land in another window).
  - Paste: the same way, WM_PASTE first, else Ctrl+V.
  - The text on the clipboard before is put back afterwards (text only: a picture or files on the clipboard are
    replaced by the copy).
  A window of a program that runs as administrator can't receive keystrokes or messages from CryptLok (Windows
  blocks it); that is reported instead of failing silently. }

interface

uses
  Winapi.Windows;

type
  TClipSnapshot = record
    HadText: Boolean;
    Text: string;
  end;

var
  { False = never fall back to Ctrl+C / Ctrl+V keystrokes (the test program uses this so it can't type into the desktop) }
  AllowKeystrokes: Boolean = True;
  { how the last copy went: 'message' (a text box answered) or 'keys' (Ctrl+C was needed / would have been) }
  LastCopyRoute: string;
  { diagnostics: when set (CryptLok /cwlog), each step of a copy is written to this file with timings - window
    types, focus, clipboard state and text LENGTHS only, never the text itself }
  CwLogFile: string;
  { the last PasteInto handed the result over but the text box did not show the change in time (it usually arrives
    anyway): a reason for a quiet note, not an alarm }
  PasteUnconfirmed: Boolean;

procedure StartWindowTracking;
procedure StopWindowTracking;
{ The last foreground window of another program that still exists (0 when there is none). }
function LastForeignWindow: HWND;
function WindowTitle(AWnd: HWND): string;
{ False for Windows' own shell windows (taskbar, tray overflow, Start, Alt+Tab, desktop) and tool pop-ups }
function IsTrackableWindow(AWnd: HWND): Boolean;
{ True when the window belongs to a program running as administrator while CryptLok does not. }
function IsHigherIntegrity(AWnd: HWND): Boolean;

function SnapshotClipboard: TClipSnapshot;
procedure RestoreClipboard(const ASnap: TClipSnapshot);

{ Copies the highlighted text of the window; False with a reason when nothing was highlighted or it can't be read. }
function CopySelectionFrom(AWnd: HWND; out AText, AError: string): Boolean;
{ Replaces the highlighted text of the window with AText (through the clipboard). }
function PasteInto(AWnd: HWND; const AText: string; out AError: string): Boolean;

{ The building blocks for one control (used by the above and by the test program). }
function CopyByMessage(AControl: HWND; out AText: string): Boolean;
function PasteByMessage(AControl: HWND; const AText: string): Boolean;

implementation

uses
  Winapi.Messages, System.SysUtils, System.StrUtils, Vcl.Clipbrd;

type
  HWINEVENTHOOK = THandle;
  TWinEventProc = procedure(hWinEventHook: HWINEVENTHOOK; event: DWORD; hwnd: HWND; idObject, idChild: Longint;
    idEventThread, dwmsEventTime: DWORD); stdcall;
  TTokenMandatoryLabelRec = record
    Label_: TSIDAndAttributes;
  end;
  PTokenMandatoryLabelRec = ^TTokenMandatoryLabelRec;

function SetWinEventHook(eventMin, eventMax: DWORD; hmodWinEventProc: HMODULE; pfnWinEventProc: TWinEventProc;
  idProcess, idThread, dwFlags: DWORD): HWINEVENTHOOK; stdcall; external user32;
function UnhookWinEvent(hWinEventHook: HWINEVENTHOOK): BOOL; stdcall; external user32;

var
  Hook: HWINEVENTHOOK = 0;
  LastWnd: HWND = 0;
  LogT0: UInt64;

function ClassOf(AWnd: HWND): string;
var
  Buf: array[0..255] of Char;
begin
  if AWnd = 0 then Exit('(none)');
  SetString(Result, Buf, GetClassName(AWnd, Buf, Length(Buf)));
end;

procedure CwLog(const S: string);
var
  F: TextFile;
begin
  if CwLogFile = '' then Exit;
  try
    AssignFile(F, CwLogFile);
    if FileExists(CwLogFile) then Append(F) else Rewrite(F);
    try
      WriteLn(F, FormatDateTime('hh:nn:ss.zzz', Now), Format(' +%5d ms  ', [GetTickCount64 - LogT0]), S);
    finally
      CloseFile(F);
    end;
  except
  end;
end;

const
  WINEVENT_OUTOFCONTEXT = 0;
  EVENT_SYSTEM_FOREGROUND = 3;

{ Windows' own shell windows come to the front on the way to CryptLok's tray menu (the tray overflow "^" pop-up,
  the taskbar, Start, search, Alt+Tab) but never hold your text: they must not replace the window you were in. }
function IsTrackableWindow(AWnd: HWND): Boolean;
const
  SHELL_CLASSES: array[0..13] of string = ('Shell_TrayWnd', 'Shell_SecondaryTrayWnd', 'NotifyIconOverflowWindow',
    'TopLevelWindowForOverflowXamlIsland', 'Windows.UI.Core.CoreWindow', 'XamlExplorerHostIslandWindow',
    'MultitaskingViewFrame', 'TaskSwitcherWnd', 'ForegroundStaging', 'TaskListThumbnailWnd', 'Progman', 'WorkerW',
    'DV2ControlHost', 'Windows.UI.Input.InputSite.WindowClass');
var
  Buf: array[0..255] of Char;
  Cls: string;
  Ex: NativeInt;
  C: string;
begin
  Result := False;
  if (AWnd = 0) or not IsWindow(AWnd) then Exit;
  SetString(Cls, Buf, GetClassName(AWnd, Buf, Length(Buf)));
  for C in SHELL_CLASSES do
    if SameText(Cls, C) then Exit;
  { small tool pop-ups (no taskbar button) are not where you type }
  Ex := GetWindowLongPtr(AWnd, GWL_EXSTYLE);
  if ((Ex and WS_EX_TOOLWINDOW) <> 0) and ((Ex and WS_EX_APPWINDOW) = 0) then Exit;
  Result := True;
end;

procedure ForegroundChanged(hWinEventHook: HWINEVENTHOOK; event: DWORD; hwnd: HWND; idObject, idChild: Longint;
  idEventThread, dwmsEventTime: DWORD); stdcall;
var
  Pid: DWORD;
begin
  if hwnd = 0 then Exit;
  GetWindowThreadProcessId(hwnd, Pid);
  if (Pid <> GetCurrentProcessId) and IsTrackableWindow(hwnd) then
    LastWnd := hwnd;
end;

procedure StartWindowTracking;
var
  Pid: DWORD;
  W: HWND;
begin
  if Hook <> 0 then Exit;
  W := GetForegroundWindow;
  if W <> 0 then
  begin
    GetWindowThreadProcessId(W, Pid);
    if (Pid <> GetCurrentProcessId) and IsTrackableWindow(W) then LastWnd := W;
  end;
  Hook := SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0, ForegroundChanged, 0, 0,
    WINEVENT_OUTOFCONTEXT);
end;

procedure StopWindowTracking;
begin
  if Hook <> 0 then
    UnhookWinEvent(Hook);
  Hook := 0;
end;

function LastForeignWindow: HWND;
begin
  Result := LastWnd;
  if (Result <> 0) and not IsWindow(Result) then
    Result := 0;
end;

function WindowTitle(AWnd: HWND): string;
var
  Buf: array[0..255] of Char;
begin
  SetString(Result, Buf, GetWindowText(AWnd, Buf, Length(Buf)));
  if Result = '' then Result := 'the window';
end;

function TokenIntegrity(AProcess: THandle): DWORD;
var
  Token: THandle;
  Need: DWORD;
  Buf: TBytes;
  Sid: PSID;
begin
  Result := 0;
  if not OpenProcessToken(AProcess, TOKEN_QUERY, Token) then Exit;
  try
    Need := 0;
    GetTokenInformation(Token, TokenIntegrityLevel, nil, 0, Need);
    if Need = 0 then Exit;
    SetLength(Buf, Need);
    if not GetTokenInformation(Token, TokenIntegrityLevel, @Buf[0], Need, Need) then Exit;
    Sid := PTokenMandatoryLabelRec(@Buf[0])^.Label_.Sid;
    Result := GetSidSubAuthority(Sid, GetSidSubAuthorityCount(Sid)^ - 1)^;
  finally
    CloseHandle(Token);
  end;
end;

function IsHigherIntegrity(AWnd: HWND): Boolean;
const
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
var
  Pid: DWORD;
  P: THandle;
begin
  GetWindowThreadProcessId(AWnd, Pid);
  P := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, Pid);
  if P = 0 then
    Exit(True);                     { can't even look at it: a protected / administrator process }
  try
    Result := TokenIntegrity(P) > TokenIntegrity(GetCurrentProcess);
  finally
    CloseHandle(P);
  end;
end;

{ ---- clipboard ------------------------------------------------------------------------------- }

{ One attempt at reading the clipboard's text straight through Windows.  False when the clipboard is held by another
  program at this moment (the copying program still writing, or a clipboard history / manager reading it) or holds
  no text; AText = '' then. }
function ReadClipboardOnce(out AText: string): Boolean;
var
  H: THandle;
  P: PChar;
begin
  AText := '';
  Result := False;
  if not OpenClipboard(0) then Exit;
  try
    H := GetClipboardData(CF_UNICODETEXT);
    if H = 0 then Exit;
    P := GlobalLock(H);
    if P = nil then Exit;
    try
      AText := P;
    finally
      GlobalUnlock(H);
    end;
    Result := True;
  finally
    CloseClipboard;
  end;
end;

function ClipboardText(out AText: string): Boolean;
var
  I: Integer;
begin
  for I := 1 to 20 do              { held by another program for a moment: try again }
  begin
    if ReadClipboardOnce(AText) then Exit(True);
    if not IsClipboardFormatAvailable(CF_UNICODETEXT) then Exit(False);
    Sleep(25);
  end;
  Result := False;
end;

{ Text that another program is putting on the clipboard: waits until it has finished writing and the text can be
  read, also while something else (Windows' clipboard history, a clipboard manager) briefly holds the clipboard.
  False when no text arrives within ATimeoutMs. }
function WaitClipboardText(out AText: string; ATimeoutMs: Integer): Boolean;
var
  T0: UInt64;
begin
  AText := '';
  T0 := GetTickCount64;
  repeat
    { look without opening the clipboard until the text is announced: opening it ourselves could make the copying
      program's own attempt fail (a plain text box gives up silently when the clipboard is busy) }
    if IsClipboardFormatAvailable(CF_UNICODETEXT) and ReadClipboardOnce(AText) and (AText <> '') then
      Exit(True);
    Sleep(25);
  until GetTickCount64 - T0 > UInt64(ATimeoutMs);
  Result := False;
end;

{ Programs that watch the clipboard (clipboard history, VMware's clipboard sharing, password managers ...) open it
  for a moment after every change.  A text box asked to copy or paste meanwhile silently does nothing, so CryptLok
  waits until nobody holds the clipboard before it asks. }
function WaitClipboardFree(ATimeoutMs: Integer): Boolean;
var
  T0: UInt64;
begin
  T0 := GetTickCount64;
  repeat
    if OpenClipboard(0) then
    begin
      CloseClipboard;
      Exit(True);
    end;
    Sleep(15);
  until GetTickCount64 - T0 > UInt64(ATimeoutMs);
  Result := False;
end;

function EmptyTheClipboard: Boolean;
var
  I: Integer;
begin
  for I := 1 to 20 do
  begin
    if OpenClipboard(0) then
    try
      Exit(EmptyClipboard);
    finally
      CloseClipboard;
    end;
    Sleep(25);
  end;
  Result := False;
end;

{ After CryptLok put something on the clipboard: let the watchers read it first, then wait until it is free. }
procedure SettleClipboard;
begin
  Sleep(120);
  WaitClipboardFree(1000);
end;

procedure SetClipboardText(const AText: string);
var
  I: Integer;
begin
  for I := 1 to 40 do
    try
      Clipboard.AsText := AText;
      Exit;
    except
      Sleep(30);
    end;
  Clipboard.AsText := AText;      { last try: let the error through }
end;

function SnapshotClipboard: TClipSnapshot;
begin
  Result.HadText := ClipboardText(Result.Text);
end;

procedure RestoreClipboard(const ASnap: TClipSnapshot);
begin
  try
    if ASnap.HadText then
      SetClipboardText(ASnap.Text)
    else
      Clipboard.Clear;
  except
  end;
end;

function WaitClipboardChange(ASeq: DWORD; ATimeoutMs: Integer): Boolean;
var
  T0: UInt64;
begin
  T0 := GetTickCount64;
  repeat
    if GetClipboardSequenceNumber <> ASeq then
    begin
      Sleep(30);                  { let the other program finish writing all its formats }
      Exit(True);
    end;
    Sleep(15);
  until GetTickCount64 - T0 > UInt64(ATimeoutMs);
  Result := False;
end;

{ ---- one control: messages ------------------------------------------------------------------- }

function CopyByMessage(AControl: HWND; out AText: string): Boolean;
var
  Seq: DWORD;
  R: DWORD_PTR;
  Attempt: Integer;
begin
  AText := '';
  { a text box whose copy found the clipboard busy copies nothing and says nothing: ask up to three times }
  for Attempt := 1 to 3 do
  begin
    WaitClipboardFree(1000);
    Seq := GetClipboardSequenceNumber;
    SendMessageTimeout(AControl, WM_COPY, 0, 0, SMTO_ABORTIFHUNG, 2000, @R);
    if (GetClipboardSequenceNumber <> Seq) or WaitClipboardChange(Seq, 600) then
      Exit(WaitClipboardText(AText, 2000));
    Sleep(100);
  end;
  Result := False;
end;

function PasteByMessage(AControl: HWND; const AText: string): Boolean;
var
  Before, After: Integer;
  R: DWORD_PTR;
  T0: UInt64;
begin
  SetClipboardText(AText);
  SettleClipboard;                 { a text box can't paste while a clipboard watcher still reads it }
  Before := GetWindowTextLength(AControl);
  SendMessageTimeout(AControl, WM_PASTE, 0, 0, SMTO_ABORTIFHUNG, 2000, @R);
  { some text boxes (Windows 11 Notepad) accept WM_PASTE and insert the text a moment later: wait for the change }
  T0 := GetTickCount64;
  repeat
    After := GetWindowTextLength(AControl);
    if After <> Before then Exit(True);
    Sleep(30);
  until GetTickCount64 - T0 > 3000;
  Result := False;
end;

{ ---- the window: keystrokes ------------------------------------------------------------------- }

function FocusedControl(AWnd: HWND): HWND;
var
  Info: TGUIThreadInfo;
begin
  Result := 0;
  FillChar(Info, SizeOf(Info), 0);
  Info.cbSize := SizeOf(Info);
  if GetGUIThreadInfo(GetWindowThreadProcessId(AWnd, nil), Info) and (Info.hwndFocus <> 0) then
    Result := Info.hwndFocus;
end;

function BringBack(AWnd: HWND): Boolean;
var
  T0: UInt64;
begin
  if IsIconic(AWnd) then
    ShowWindow(AWnd, SW_RESTORE);
  SetForegroundWindow(AWnd);
  T0 := GetTickCount64;
  while (GetForegroundWindow <> AWnd) and (GetTickCount64 - T0 < 1500) do
    Sleep(20);
  Result := GetForegroundWindow = AWnd;
  if not Result then Exit;
  { the program puts the focus back into its text box: wait until a control of the front window has it }
  T0 := GetTickCount64;
  repeat
    Sleep(30);
  until (FocusedControl(GetForegroundWindow) <> 0) or (GetTickCount64 - T0 > 700);
  Sleep(60);
end;

function ModifiersUp: Boolean;
var
  T0: UInt64;
  function Down(AKey: Integer): Boolean;
  begin
    Result := (GetAsyncKeyState(AKey) and $8000) <> 0;
  end;
begin
  T0 := GetTickCount64;
  repeat
    Result := not (Down(VK_SHIFT) or Down(VK_CONTROL) or Down(VK_MENU) or Down(VK_LWIN) or Down(VK_RWIN));
    if Result then Exit;
    Sleep(20);
  until GetTickCount64 - T0 > 2000;
end;

function SendCtrl(AWnd: HWND; AKey: Char): Boolean;
var
  Inputs: array[0..3] of TInput;
  I: Integer;
begin
  { never type into anything but the window we mean }
  Result := GetForegroundWindow = AWnd;
  if not Result then Exit;
  FillChar(Inputs, SizeOf(Inputs), 0);
  for I := 0 to 3 do
    Inputs[I].Itype := INPUT_KEYBOARD;
  Inputs[0].ki.wVk := VK_CONTROL;
  Inputs[1].ki.wVk := Ord(AKey);
  Inputs[2].ki.wVk := Ord(AKey);
  Inputs[2].ki.dwFlags := KEYEVENTF_KEYUP;
  Inputs[3].ki.wVk := VK_CONTROL;
  Inputs[3].ki.dwFlags := KEYEVENTF_KEYUP;
  Result := SendInput(4, Inputs[0], SizeOf(TInput)) = 4;
end;

function CannotReach(AWnd: HWND; out AError: string): Boolean;
begin
  Result := (AWnd = 0) or not IsWindow(AWnd);
  if Result then
  begin
    AError := 'There is no window to work on. Click into the window with the text, highlight the text, then choose ' +
      'Current Window in the CryptLok tray menu.';
    Exit;
  end;
  Result := IsHigherIntegrity(AWnd);
  if Result then
    AError := '"' + WindowTitle(AWnd) + '" runs as administrator, so Windows does not let CryptLok read or change ' +
      'its text. Copy the text yourself and use Clipboard instead.';
end;

var
  UsedKeys: Boolean;               { the copy needed Ctrl+C: paste with Ctrl+V as well }
  TextBox: HWND;                   { the text box the copy came from: the paste goes back into it }

type
  TBoxList = record
    Boxes: array of HWND;
  end;
  PBoxList = ^TBoxList;

function IsTextBoxClass(AWnd: HWND): Boolean;
var
  Buf: array[0..255] of Char;
  Cls: string;
begin
  SetString(Cls, Buf, GetClassName(AWnd, Buf, Length(Buf)));
  { Edit, RichEdit20W, RICHEDIT50W, Windows 11 Notepad's RichEditD2DPT, VCL's TMemo / TEdit / TRichEdit ... }
  Result := ContainsText(Cls, 'Edit') or ContainsText(Cls, 'TMemo');
end;

function CollectBox(AWnd: HWND; AParam: LPARAM): BOOL; stdcall;
var
  L: PBoxList;
begin
  { its own visible flag: hidden tabs clear it (IsWindowVisible would also judge the parents) }
  if ((GetWindowLong(AWnd, GWL_STYLE) and WS_VISIBLE) <> 0) and IsTextBoxClass(AWnd) then
  begin
    L := PBoxList(AParam);
    SetLength(L.Boxes, Length(L.Boxes) + 1);
    L.Boxes[High(L.Boxes)] := AWnd;
  end;
  Result := True;
end;

{ Start and end of the highlighted text of a text box (EM_GETSEL); False when the box doesn't answer. }
function Selection(ABox: HWND; out AStart, AEnd: DWORD): Boolean;
var
  R: DWORD_PTR;
begin
  AStart := 0;
  AEnd := 0;
  Result := SendMessageTimeout(ABox, EM_GETSEL, WPARAM(@AStart), LPARAM(@AEnd), SMTO_ABORTIFHUNG, 1000, @R) <> 0;
end;

{ The text box of the window that holds highlighted text.  Its text box may run on another thread than the
  window itself (Windows 11 Notepad), so all visible text boxes of the window are asked directly.  AFound = the
  window has text boxes at all (then "nothing highlighted" is certain and no keystrokes are needed). }
function HighlightedBox(AWnd: HWND; out AFound: Boolean): HWND;
var
  L: TBoxList;
  B, Focus: HWND;
  S, E: DWORD;
begin
  Result := 0;
  L.Boxes := nil;
  EnumChildWindows(AWnd, @CollectBox, LPARAM(@L));
  Focus := FocusedControl(AWnd);
  if (Focus <> 0) and IsTextBoxClass(Focus) then
    L.Boxes := [Focus] + L.Boxes;          { the focused one first }
  AFound := Length(L.Boxes) > 0;
  for B in L.Boxes do
    if Selection(B, S, E) and (E > S) then
      Exit(B);
end;

function CopySelectionFrom(AWnd: HWND; out AText, AError: string): Boolean;
var
  Ctl: HWND;
  Seq: DWORD;
  HasBoxes, Changed: Boolean;
begin
  Result := False;
  AText := '';
  UsedKeys := False;
  TextBox := 0;
  LogT0 := GetTickCount64;
  CwLog('--- copy from ' + ClassOf(AWnd) + ' "' + WindowTitle(AWnd) + '"');
  if CannotReach(AWnd, AError) then
  begin
    CwLog('cannot reach: ' + AError);
    Exit;
  end;
  Ctl := HighlightedBox(AWnd, HasBoxes);
  CwLog('standard text boxes: ' + BoolToStr(HasBoxes, True) + ', one with a highlight: ' + ClassOf(Ctl));
  if (Ctl <> 0) and CopyByMessage(Ctl, AText) then
  begin
    TextBox := Ctl;
    LastCopyRoute := 'message';
    Exit(True);
  end;
  if Ctl = 0 then LastCopyRoute := 'keys (no highlighted box)' else LastCopyRoute := 'keys (box copy empty)';
  { no standard text box holds highlighted text.  That does not prove nothing is highlighted: the text may be in
    another kind of view (a browser page, Outlook's Word-based message view - next to its many standard boxes for
    the header fields and search).  Bring the window back and press Ctrl+C for it. }
  if not AllowKeystrokes then
  begin
    AError := 'Nothing was highlighted in "' + WindowTitle(AWnd) + '".';
    Exit;
  end;
  if not BringBack(AWnd) then
  begin
    CwLog('could not bring it back; front window is ' + ClassOf(GetForegroundWindow));
    AError := 'CryptLok could not bring "' + WindowTitle(AWnd) + '" back to the front. Click into it and try again.';
    Exit;
  end;
  CwLog('back in front; front window ' + ClassOf(GetForegroundWindow) + ', focus ' +
    ClassOf(FocusedControl(GetForegroundWindow)));
  ModifiersUp;
  CwLog('clipboard free: ' + BoolToStr(WaitClipboardFree(1000), True) + ', held by ' + ClassOf(GetOpenClipboardWindow));
  { Outlook's Word view skips Ctrl+C when it believes the same selection is still on the clipboard (after CryptLok
    restored your previous clipboard text it missed every second time): start from an empty clipboard.  What was on
    it before is restored afterwards by the caller. }
  CwLog('clipboard emptied: ' + BoolToStr(EmptyTheClipboard, True));
  Seq := GetClipboardSequenceNumber;
  if not SendCtrl(AWnd, 'C') then
  begin
    CwLog('Ctrl+C not sent: front window is ' + ClassOf(GetForegroundWindow));
    AError := 'Another window came to the front, so nothing was copied. Try again.';
    Exit;
  end;
  CwLog('Ctrl+C sent, focus ' + ClassOf(FocusedControl(GetForegroundWindow)));
  UsedKeys := True;
  { a browser empties the clipboard first (that already counts as a change) and writes the text a moment later:
    wait for the text itself; if none comes (the first Ctrl+C can arrive before the page is ready), press it once
    more }
  Changed := WaitClipboardChange(Seq, 1200);
  CwLog('clipboard changed: ' + BoolToStr(Changed, True) + ', owner ' + ClassOf(GetClipboardOwner) + ', text announced ' +
    BoolToStr(IsClipboardFormatAvailable(CF_UNICODETEXT), True));
  if not (Changed and WaitClipboardText(AText, 2000)) then
  begin
    CwLog('no text (length ' + IntToStr(Length(AText)) + '); trying Ctrl+C again');
    ModifiersUp;
    WaitClipboardFree(1000);
    EmptyTheClipboard;
    Seq := GetClipboardSequenceNumber;
    if SendCtrl(AWnd, 'C') then
    begin
      Changed := WaitClipboardChange(Seq, 1200);
      CwLog('second Ctrl+C: changed ' + BoolToStr(Changed, True) + ', owner ' + ClassOf(GetClipboardOwner) +
        ', text announced ' + BoolToStr(IsClipboardFormatAvailable(CF_UNICODETEXT), True));
      if Changed then
        WaitClipboardText(AText, 2000);
    end
    else
      CwLog('second Ctrl+C not sent: front window is ' + ClassOf(GetForegroundWindow));
  end;
  CwLog('result: text length ' + IntToStr(Length(AText)));
  if Trim(AText) = '' then
  begin
    AError := 'Nothing was highlighted in "' + WindowTitle(AWnd) + '". Highlight the text first, then choose ' +
      'Current Window again.';
    AText := '';
    Exit;
  end;
  Result := True;
end;

function PasteInto(AWnd: HWND; const AText: string; out AError: string): Boolean;
var
  Ctl: HWND;
begin
  Result := False;
  PasteUnconfirmed := False;
  if CannotReach(AWnd, AError) then Exit;
  if not UsedKeys then
  begin
    Ctl := TextBox;
    if (Ctl <> 0) and IsWindow(Ctl) then
    begin
      { the copy came from this text box by message, so it takes the paste the same way.  Never press Ctrl+V on
        top of it: a text box that inserts late would get the result twice. }
      if PasteByMessage(Ctl, AText) then
      begin
        BringBack(AWnd);
        Exit(True);
      end;
      AError := 'CryptLok could not confirm that the result went into "' + WindowTitle(AWnd) + '".';
      PasteUnconfirmed := True;
      Exit;
    end;
    Ctl := FocusedControl(AWnd);
    if (Ctl <> 0) and PasteByMessage(Ctl, AText) then
    begin
      BringBack(AWnd);
      Exit(True);
    end;
  end;
  SetClipboardText(AText);
  SettleClipboard;
  if not AllowKeystrokes then
  begin
    AError := 'The text could not be put into "' + WindowTitle(AWnd) + '".';
    Exit;
  end;
  if not BringBack(AWnd) then
  begin
    AError := 'CryptLok could not bring "' + WindowTitle(AWnd) + '" back to the front, so the result was not put in.';
    Exit;
  end;
  ModifiersUp;
  if not SendCtrl(AWnd, 'V') then
  begin
    AError := 'Another window came to the front, so the result was not put in.';
    Exit;
  end;
  { the program reads the clipboard while it handles the keystroke: give it time before the clipboard is restored }
  Sleep(600);
  Result := True;
end;

initialization

finalization
  StopWindowTracking;

end.
