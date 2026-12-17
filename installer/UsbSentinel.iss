#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{7B3E4A52-9D1C-4F6B-A8E0-3C5D2F91B6A4}
AppName=UsbSentinel
AppVersion={#AppVersion}
AppPublisher=TitouanRoger
DefaultDirName={autopf}\UsbSentinel
DefaultGroupName=UsbSentinel
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=UsbSentinel-Setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\UsbSentinel.exe
LicenseFile=..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "italian"; MessagesFile: "compiler:Languages\Italian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\UsbSentinel.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\UsbSentinel"; Filename: "{app}\UsbSentinel.exe"
Name: "{autodesktop}\UsbSentinel"; Filename: "{app}\UsbSentinel.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\UsbSentinel.exe"; Description: "{cm:LaunchProgram,UsbSentinel}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallDelete]
Type: files; Name: "{app}\UsbSentinel.exe.old"
Type: files; Name: "{app}\UsbSentinel.exe.new"
