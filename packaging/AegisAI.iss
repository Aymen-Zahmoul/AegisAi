; Inno Setup script for AegisAI Windows Desktop Installer
[Setup]
AppName=AegisAI
AppVersion=0.2.0
AppPublisher=AegisAI
DefaultDirName={autopf}\AegisAI
DefaultGroupName=AegisAI
OutputDir=..\dist
OutputBaseFilename=AegisAI-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\AegisAI.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\AegisAI"; Filename: "{app}\AegisAI.exe"
Name: "{autodesktop}\AegisAI"; Filename: "{app}\AegisAI.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AegisAI.exe"; Description: "{cm:LaunchProgram,AegisAI}"; Flags: nowait postinstall skipifsilent
