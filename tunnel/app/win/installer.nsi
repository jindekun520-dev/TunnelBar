; 私有隧道 Windows 安装程序（NSIS）
; 参数：-DVERSION=x.y.z -DSRCDIR=<打包目录> -DOUTFILE=<输出exe> -DICON=<ico路径>

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SRCDIR
  !define SRCDIR "dist"
!endif
!ifndef OUTFILE
  !define OUTFILE "dist/私有隧道-安装程序.exe"
!endif
!ifndef ICON
  !define ICON "app.ico"
!endif

Name "私有隧道"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\私有隧道"
InstallDirRegKey HKLM "Software\私有隧道" "InstallDir"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\私有隧道.exe"
!define MUI_FINISHPAGE_RUN_TEXT "立即运行 私有隧道"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\使用说明.txt"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "查看使用说明"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"

; ── 安装 ──────────────────────────────────────────────
Section "私有隧道主程序（必需）" SecCore
  ; 升级安装前先结束旧进程（否则旧 exe 占用文件 + 持有单实例互斥锁，新程序会被判为重复实例直接退出）
  DetailPrint "结束正在运行的旧进程..."
  ExecWait 'taskkill /f /im "私有隧道.exe"'
  ExecWait 'taskkill /f /im "client.exe"'
  Sleep 800
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File "${SRCDIR}\私有隧道.exe"
  File "${SRCDIR}\client.exe"
  File "${SRCDIR}\tunnelctl.exe"
  File "${SRCDIR}\wintun.dll"
  File "${SRCDIR}\config.json"
  File "${SRCDIR}\使用说明.txt"

  ; 卸载程序
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; 开始菜单
  CreateDirectory "$SMPROGRAMS\私有隧道"
  CreateShortcut "$SMPROGRAMS\私有隧道\私有隧道.lnk" "$INSTDIR\私有隧道.exe" "" "$INSTDIR\私有隧道.exe" 0
  CreateShortcut "$SMPROGRAMS\私有隧道\使用说明.lnk" "$INSTDIR\使用说明.txt"
  CreateShortcut "$SMPROGRAMS\私有隧道\卸载私有隧道.lnk" "$INSTDIR\uninstall.exe"

  ; 控制面板卸载信息
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "DisplayName" "私有隧道"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "Publisher" "TunnelBar"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "DisplayIcon" "$INSTDIR\私有隧道.exe"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin" "NoRepair" 1
  WriteRegStr HKLM "Software\私有隧道" "InstallDir" "$INSTDIR"
SectionEnd

Section "桌面快捷方式" SecDesktop
  CreateShortcut "$DESKTOP\私有隧道.lnk" "$INSTDIR\私有隧道.exe" "" "$INSTDIR\私有隧道.exe" 0
SectionEnd

Section /o "开机自动启动" SecAutoStart
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "私有隧道" '"$INSTDIR\私有隧道.exe"'
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "私有隧道主程序与隧道核心（必选）"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "在桌面创建「私有隧道」快捷方式"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutoStart} "登录 Windows 后自动启动私有隧道"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ── 卸载 ──────────────────────────────────────────────
Section "Uninstall"
  ; 结束正在运行的进程（避免删不掉）
  ExecWait 'taskkill /f /im "私有隧道.exe"'
  ExecWait 'taskkill /f /im "client.exe"'

  Delete "$INSTDIR\私有隧道.exe"
  Delete "$INSTDIR\client.exe"
  Delete "$INSTDIR\tunnelctl.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\config.json"
  Delete "$INSTDIR\使用说明.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$DESKTOP\私有隧道.lnk"
  Delete "$SMPROGRAMS\私有隧道\私有隧道.lnk"
  Delete "$SMPROGRAMS\私有隧道\使用说明.lnk"
  Delete "$SMPROGRAMS\私有隧道\卸载私有隧道.lnk"
  RMDir "$SMPROGRAMS\私有隧道"

  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "私有隧道"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelBarWin"
  DeleteRegKey HKLM "Software\私有隧道"
SectionEnd
