!include "FileFunc.nsh"
!include "nsDialogs.nsh"

Var VgFoundDir
Var VgSearchInput

Function VgLocateCb
  StrCpy $VgFoundDir "$R8"
  StrCpy $0 "StopLocate"
  Push $0
FunctionEnd

!macro NSIS_HOOK_PREINSTALL
  StrCpy $VgFoundDir ""
  ${If} ${FileExists} "$INSTDIR\vibeguard-desktop.exe"
    StrCpy $VgFoundDir "$INSTDIR"
  ${Else}
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeGuard" "InstallLocation"
    ${If} $0 != ""
    ${AndIf} ${FileExists} "$0\vibeguard-desktop.exe"
      StrCpy $VgFoundDir "$0"
    ${EndIf}
    ${If} $VgFoundDir == ""
      ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeGuard" "InstallLocation"
      ${If} $0 != ""
      ${AndIf} ${FileExists} "$0\vibeguard-desktop.exe"
        StrCpy $VgFoundDir "$0"
      ${EndIf}
    ${EndIf}
    ${If} $VgFoundDir == ""
    ${AndIf} ${FileExists} "$LOCALAPPDATA\VibeGuard\vibeguard-desktop.exe"
      StrCpy $VgFoundDir "$LOCALAPPDATA\VibeGuard"
    ${EndIf}
    ${If} $VgFoundDir == ""
    ${AndIf} ${FileExists} "$PROGRAMFILES64\VibeGuard\vibeguard-desktop.exe"
      StrCpy $VgFoundDir "$PROGRAMFILES64\VibeGuard"
    ${EndIf}
  ${EndIf}

  ${GetParameters} $R0
  ${GetOptions} $R0 "/EXISTING=" $VgSearchInput
  ${IfNot} ${Errors}
  ${AndIf} $VgSearchInput != ""
    ${If} ${FileExists} "$VgSearchInput\vibeguard-desktop.exe"
      StrCpy $VgFoundDir "$VgSearchInput"
    ${Else}
      ${GetParent} $VgSearchInput $1
      ${If} ${FileExists} "$1\vibeguard-desktop.exe"
        StrCpy $VgFoundDir "$1"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ${If} $VgFoundDir == ""
    ${GetOptions} $R0 "/SEARCH=" $VgSearchInput
    ${IfNot} ${Errors}
    ${AndIf} $VgSearchInput != ""
      ${If} ${FileExists} "$VgSearchInput\vibeguard-desktop.exe"
        StrCpy $VgFoundDir "$VgSearchInput"
      ${ElseIf} ${FileExists} "$VgSearchInput\*.*"
        ${Locate} "$VgSearchInput" "/L=F /M=vibeguard-desktop.exe /G=1" "VgLocateCb"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ${If} $VgFoundDir == ""
  ${AndIfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION "No existing VibeGuard installation was detected automatically.$\r$\nIs VibeGuard already installed elsewhere? Click Yes to pick a folder to search (update in place), or No for a fresh install." IDNO vg_fresh_install
    nsDialogs::SelectFolderDialog "Select folder to search for existing VibeGuard installation" "$LOCALAPPDATA"
    Pop $VgSearchInput
    ${If} $VgSearchInput != ""
      ${If} ${FileExists} "$VgSearchInput\vibeguard-desktop.exe"
        StrCpy $VgFoundDir "$VgSearchInput"
      ${ElseIf} ${FileExists} "$VgSearchInput\*.*"
        ${Locate} "$VgSearchInput" "/L=F /M=vibeguard-desktop.exe /G=1" "VgLocateCb"
      ${EndIf}
    ${EndIf}
  vg_fresh_install:
  ${EndIf}

  ${If} $VgFoundDir != ""
    StrCpy $INSTDIR "$VgFoundDir"
    DetailPrint "Updating existing VibeGuard installation in place at $INSTDIR"
  ${EndIf}
!macroend
