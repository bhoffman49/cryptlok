unit OPD.Help;

{ The user guide: plain HTML pages in a "help" folder next to CryptLok.exe (the same pages work on a web site, so
  links between them are relative and they load nothing from the internet).  Help > User Guide and F1 open a page
  in the default browser.  F1 is caught in Application.OnMessage (VCL's own help system and WM_HELP are not used):
  the page belongs to the window in front, by its class (HelpTopicForForm) or its HelpKeyword (the main window sets
  it to the sidebar section); a window with neither, such as a passphrase prompt, takes the page of the window
  below it.

  Testing aid: with CRYPTLOK_HELP_LOG=<file>, ShowHelp writes the page it would open to that file instead of
  starting the browser. }

interface

uses
  Winapi.Windows, System.Classes, Vcl.Forms;

const
  { page names (help\<name>.html) }
  HELP_INDEX = 'index';
  HELP_KEYS = 'keys';
  HELP_V6 = 'rfc9580';
  HELP_CLIPBOARD = 'clipboard';
  HELP_ZIP = 'zip';
  HELP_DISK = 'disk';
  HELP_VIEWER = 'viewer';
  HELP_FILES = 'files';
  HELP_KEYMGMT = 'keymgmt';
  HELP_OPTIONS = 'options';
  HELP_TROUBLE = 'troubleshooting';

{ The help folder (<program folder>\help) }
function HelpFolder: string;
{ The file for a topic; the contents page when the topic has no page of its own; '' when the guide is missing. }
function HelpFileFor(const ATopic: string): string;
{ The page for a CryptLok window class ('' = none of its own: it takes the page of the window it was opened from) }
function HelpTopicForForm(const AClassName: string): string;
{ Opens the page for ATopic ('' = contents) in the browser; says so when the guide is not installed. }
procedure ShowHelp(const ATopic: string = '');
{ The page for the window in front (see above) }
function ActiveHelpTopic: string;
{ Install as Application.OnMessage: F1 anywhere in CryptLok opens ActiveHelpTopic. }
type
  THelpHandler = class
    class procedure AppMessage(var Msg: TMsg; var Handled: Boolean);
  end;

implementation

uses
  System.SysUtils, System.IOUtils, Winapi.Messages, Winapi.ShellAPI;

function HelpFolder: string;
begin
  Result := ExtractFilePath(ParamStr(0)) + 'help';
end;

function HelpFileFor(const ATopic: string): string;
var
  Name: string;
  C: Char;
begin
  Name := LowerCase(Trim(ATopic));
  { a topic is a plain page name: never a path }
  for C in Name do
    if not CharInSet(C, ['a'..'z', '0'..'9', '-']) then
    begin
      Name := '';
      Break;
    end;
  if Name = '' then
    Name := HELP_INDEX;
  Result := TPath.Combine(HelpFolder, Name + '.html');
  if not FileExists(Result) then
    Result := TPath.Combine(HelpFolder, HELP_INDEX + '.html');
  if not FileExists(Result) then
    Result := '';
end;

function HelpTopicForForm(const AClassName: string): string;
const
  Map: array[0..14] of array[0..1] of string = (
    ('TListDialog', HELP_KEYS), ('TPropsDialog', HELP_KEYS), ('TChangePassDialog', HELP_KEYS),
    ('TAddEmailDialog', HELP_KEYS), ('TNewKeyDialog', HELP_KEYS), ('TPrefsForm', HELP_KEYS),
    ('TOptionsForm', HELP_OPTIONS), ('TShellForm', HELP_FILES), ('TShredForm', HELP_FILES),
    ('TSignFileForm', HELP_FILES), ('TWipeForm', HELP_FILES), ('TTextViewer', HELP_VIEWER),
    ('TZipViewer', HELP_ZIP), ('TZipWizard', HELP_ZIP), ('', ''));
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(Map) do
    if (Map[I][0] <> '') and SameText(Map[I][0], AClassName) then
      Exit(Map[I][1]);
end;

procedure ShowHelp(const ATopic: string);
var
  F, Log: string;
begin
  F := HelpFileFor(ATopic);
  Log := GetEnvironmentVariable('CRYPTLOK_HELP_LOG');
  if Log <> '' then
  begin
    TFile.AppendAllText(Log, ATopic + '=' + F + sLineBreak, TEncoding.UTF8);
    Exit;
  end;
  if F = '' then
  begin
    Application.MessageBox(PChar('The user guide is not installed (looked in ' + HelpFolder + ').' + sLineBreak +
      sLineBreak + 'Reinstalling CryptLok puts it back.'), 'CryptLok Help', MB_OK or MB_ICONINFORMATION);
    Exit;
  end;
  ShellExecute(0, 'open', PChar(F), nil, nil, SW_SHOWNORMAL);
end;

function ActiveHelpTopic: string;
var
  I: Integer;
  F: TCustomForm;
begin
  { Screen.Forms lists the most recently active window first }
  for I := 0 to Screen.FormCount - 1 do
  begin
    F := Screen.Forms[I];
    if not F.Visible then Continue;
    Result := HelpTopicForForm(F.ClassName);
    if Result = '' then
      Result := F.HelpKeyword;
    if Result <> '' then Exit;
  end;
  Result := HELP_INDEX;
end;

class procedure THelpHandler.AppMessage(var Msg: TMsg; var Handled: Boolean);
begin
  if (Msg.message = WM_KEYDOWN) and (Msg.wParam = VK_F1) and (GetKeyState(VK_SHIFT) >= 0) and
     (GetKeyState(VK_CONTROL) >= 0) and (GetKeyState(VK_MENU) >= 0) then
  begin
    Handled := True;
    ShowHelp(ActiveHelpTopic);
  end;
end;

end.
