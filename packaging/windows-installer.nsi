Unicode true
RequestExecutionLevel user
Name "ЦУС-ГОСТ"
OutFile "${SETUP_FILE}"
InstallDir "$LOCALAPPDATA\Programs\CUS-GOST"
InstallDirRegKey HKCU "Software\CUS-GOST" "InstallDir"
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "x64.nsh"
!define MUI_ICON "${APP_STAGE}\cus-gost.ico"
!define MUI_UNICON "${APP_STAGE}\cus-gost.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"

VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey "ProductName" "Центр Управления Сертификатами ГОСТ"
VIAddVersionKey "FileDescription" "Установщик ЦУС-ГОСТ"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}.0"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "LegalCopyright" "Кислов Роман Сергеевич"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Для этого установщика требуется 64-разрядная Windows."
    Abort
  ${EndIf}
FunctionEnd

Section "ЦУС-ГОСТ"
  SetOutPath "$INSTDIR"
  File "${APP_STAGE}\cus-gost.exe"
  File "${APP_STAGE}\cus-gost.ico"
  SetOutPath "$INSTDIR\runtime"
  File /r "${APP_STAGE}\runtime\*"
  SetOutPath "$INSTDIR\Licenses"
  File /r "${APP_STAGE}\Licenses\*"
  SetOutPath "$INSTDIR\public-ca"
  File /r "${APP_STAGE}\public-ca\*"
  SetOutPath "$INSTDIR\runtime\bin"
  IfFileExists "$INSTDIR\runtime\bin\glib-compile-schemas.exe" 0 +2
    ExecWait '"$INSTDIR\runtime\bin\glib-compile-schemas.exe" "$INSTDIR\runtime\share\glib-2.0\schemas"'
  IfFileExists "$INSTDIR\runtime\bin\gdk-pixbuf-query-loaders.exe" 0 +2
    ExecWait '"$INSTDIR\runtime\bin\gdk-pixbuf-query-loaders.exe" --update-cache'
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateDirectory "$SMPROGRAMS\ЦУС-ГОСТ"
  CreateShortCut "$SMPROGRAMS\ЦУС-ГОСТ\ЦУС-ГОСТ.lnk" "$INSTDIR\cus-gost.exe" "" "$INSTDIR\cus-gost.ico"
  CreateShortCut "$SMPROGRAMS\ЦУС-ГОСТ\Удалить ЦУС-ГОСТ.lnk" "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\CUS-GOST" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "DisplayName" "ЦУС-ГОСТ"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "DisplayIcon" "$INSTDIR\cus-gost.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$SMPROGRAMS\ЦУС-ГОСТ\ЦУС-ГОСТ.lnk"
  Delete "$SMPROGRAMS\ЦУС-ГОСТ\Удалить ЦУС-ГОСТ.lnk"
  RMDir "$SMPROGRAMS\ЦУС-ГОСТ"
  Delete "$INSTDIR\cus-gost.exe"
  Delete "$INSTDIR\cus-gost.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\Licenses"
  RMDir /r "$INSTDIR\public-ca"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST"
  DeleteRegKey HKCU "Software\CUS-GOST"
SectionEnd
