Option Explicit

Dim shell, fso, projectRoot, pythonwPath, pythonPath, launcherPython, command

Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

projectRoot = fso.GetParentFolderName(WScript.ScriptFullName)
pythonwPath = projectRoot & "\.venv\Scripts\pythonw.exe"
pythonPath = projectRoot & "\.venv\Scripts\python.exe"

If fso.FileExists(pythonwPath) Then
    launcherPython = pythonwPath
ElseIf fso.FileExists(pythonPath) Then
    launcherPython = pythonPath
Else
    MsgBox "Python environment was not found. Please run the setup commands from README first.", vbCritical, "Phishing Email Triage Analyzer"
    WScript.Quit 1
End If

shell.CurrentDirectory = projectRoot
command = """" & launcherPython & """ -m phishing_triage.launcher --start"
shell.Run command, 0, False
