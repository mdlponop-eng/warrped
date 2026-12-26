; Warrped — установщик для Inno Setup 6 (per-user, без прав администратора).
;
; Сборка: build-installer.bat [путь\к\app\Warrped]
; Скрипт передаёт сюда SourceDir и AppVersion:
;   ISCC.exe /DSourceDir="...\app\Warrped" /DAppVersion="1.0.0" installer\warrped.iss
;
; Что делает установщик:
;   * копирует portable-сборку Warrped (Warrped.exe, cli\WarrpedCLI.exe, _internal)
;     в %LOCALAPPDATA%\Programs\Warrped;
;   * создаёт ярлыки в меню «Пуск» (и на рабочем столе по задаче desktopicon);
;   * задача autostart (включена по умолчанию) прописывает запуск в трей в HKCU\...\Run;
;   * перед копированием аккуратно останавливает запущенный Warrped (--quit) и при
;     необходимости откатывает системный прокси (WarrpedCLI.exe rollback);
;   * при удалении останавливает Warrped, убирает автозапуск и файлы программы,
;     но не трогает %LOCALAPPDATA%\Warrped (config.yaml, ui.json, журналы).

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\release\app\Warrped"
#endif

#define AppName "Warrped"
#define AppExe "Warrped.exe"
#define AppPublisher "Warrped"
#define RunSubKey "Software\Microsoft\Windows\CurrentVersion\Run"
#define RunValue "Warrped"

[Setup]
; AppId неизменен: по нему Inno Setup узнаёт предыдущую установку и удаляет её при обновлении.
AppId={{8E4F1A52-6C2B-4F3F-9C3E-3B7A8C1D2E4F}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppComments=Прокси через Cloudflare WARP
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=Установщик {#AppName}
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}

; Установка только для текущего пользователя, без UAC.
DefaultDirName={localappdata}\Programs\{#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763

; Процессы Warrped останавливаются в PrepareToInstall (см. [Code]), а не Restart Manager.
CloseApplications=no
RestartApplications=no

SetupIconFile=..\assets\warrped.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}

OutputDir=..\dist
OutputBaseFilename=Warrped-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "autostart"; Description: "Запускать Warrped при входе в Windows (в трей, с подключением)"; GroupDescription: "Дополнительно:"
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительно:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Comment: "{#AppName} — прокси через Cloudflare WARP"
Name: "{autoprograms}\Удалить {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Comment: "{#AppName} — прокси через Cloudflare WARP"; Tasks: desktopicon

[Registry]
; Автозапуск: скрытый старт в трей и сразу подключение прокси.
Root: HKCU; Subkey: "{#RunSubKey}"; ValueType: string; ValueName: "{#RunValue}"; ValueData: """{app}\{#AppExe}"" --tray --connect"; Tasks: autostart; Flags: uninsdeletevalue
; Если задачу autostart сняли — убираем ранее созданное значение, чтобы не остался старый путь.
Root: HKCU; Subkey: "{#RunSubKey}"; ValueType: none; ValueName: "{#RunValue}"; Tasks: not autostart; Flags: deletevalue

[Run]
Filename: "{app}\{#AppExe}"; Description: "Запустить {#AppName}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; При удалении сначала вежливо завершаем работающий экземпляр (он остановит worker и восстановит WinINET).
Filename: "{app}\{#AppExe}"; Parameters: "--quit"; Flags: runhidden; RunOnceId: "StopWarrped"
; И на всякий случай удаляем значение автозапуска (если задача autostart была отключена при установке).
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\{#RunSubKey}"" /v ""{#RunValue}"" /f"; Flags: runhidden; RunOnceId: "RemoveAutostart"

[Code]
const
  GuiMutex = 'Local\WarrpedGuiMutex';

procedure StopRunningInstance();
var
  Exe, Cli, SessionFile: String;
  ResultCode, I: Integer;
begin
  Exe := ExpandConstant('{app}\Warrped.exe');
  Cli := ExpandConstant('{app}\cli\WarrpedCLI.exe');
  SessionFile := ExpandConstant('{localappdata}\Warrped\session.json');

  if CheckForMutexes(GuiMutex) then
  begin
    if FileExists(Exe) then
    begin
      Log('Warrped is running; asking it to quit: ' + Exe);
      Exec(Exe, '--quit', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Log('Warrped.exe --quit returned ' + IntToStr(ResultCode));
    end;
    if CheckForMutexes(GuiMutex) then
    begin
      Log('Warrped is still running; terminating GUI processes');
      Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM Warrped.exe /T',
           '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
  end;

  { Останавливаем worker перед заменой файлов. rollback заодно восстанавливает }
  { системный прокси WinINET, если он был включён (в т.ч. после taskkill). }
  if FileExists(SessionFile) and FileExists(Cli) then
  begin
    Log('Stopping Warrped proxy worker (session file present)');
    Exec(Cli, 'rollback', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
    for I := 1 to 40 do
    begin
      if not FileExists(SessionFile) then
        Break;
      Sleep(200);
    end;
    if FileExists(SessionFile) then
    begin
      Log('Worker did not stop in time; terminating WarrpedCLI processes');
      Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM WarrpedCLI.exe /T',
           '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(500);
      { Повторный rollback уберёт устаревший session.json и восстановит WinINET. }
      Exec(Cli, 'rollback', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
    Sleep(300);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  NeedsRestart := False;
  StopRunningInstance();
  Result := '';
end;
