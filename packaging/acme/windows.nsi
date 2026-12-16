Unicode true
RequestExecutionLevel user
Name "ЦУС-ГОСТ ACME"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\CUS-GOST-ACME"
SetCompressor /SOLID lzma
!include MUI2.nsh
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CUS-GOST-ACME"
Section
 SetOutPath "$INSTDIR"
 File "${STAGE}\*"
 WriteUninstaller "$INSTDIR\uninstall.exe"
 WriteRegStr HKCU "${UNKEY}" "DisplayName" "ЦУС-ГОСТ ACME"
 WriteRegStr HKCU "${UNKEY}" "DisplayVersion" "${VERSION}"
 WriteRegStr HKCU "${UNKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
 CreateShortcut "$SMPROGRAMS\ЦУС-ГОСТ ACME — инструкция.lnk" "$WINDIR\system32\notepad.exe" '"$INSTDIR\acme-client.md"'
SectionEnd
Section "Uninstall"
 Delete "$SMPROGRAMS\ЦУС-ГОСТ ACME — инструкция.lnk"
 Delete "$INSTDIR\cus-gost-acme.exe"
 Delete "$INSTDIR\renew-task.ps1"
 Delete "$INSTDIR\client.example.json"
 Delete "$INSTDIR\acme-client.md"
 Delete "$INSTDIR\LICENSE"
 Delete "$INSTDIR\NOTICE"
 Delete "$INSTDIR\go-runtime.txt"
 Delete "$INSTDIR\go-crypto.txt"
 Delete "$INSTDIR\golang-x-sys.txt"
 Delete "$INSTDIR\go-gostcrypto.txt"
 Delete "$INSTDIR\uninstall.exe"
 RMDir "$INSTDIR"
 DeleteRegKey HKCU "${UNKEY}"
SectionEnd
