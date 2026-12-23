' Invisible launcher for the Cloudflare Tunnel task.
' wscript.exe is a GUI-subsystem host: it never allocates a console, so Task
' Scheduler running this file produces no console flash when starting or restarting
' cloudflared.
Option Explicit

Dim fso, shell, q, root, scriptPath, command, exitCode
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

q = Chr(34)
root = fso.GetParentFolderName(WScript.ScriptFullName)
scriptPath = root & "\start_cloudflared_tunnel.ps1"
If Not fso.FileExists(scriptPath) Then
    WScript.Quit 1
End If

command = q & "C:\Program Files\PowerShell\7\pwsh.exe" & q & _
          " -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden" & _
          " -File " & q & scriptPath & q

' Run(command, 0, True): hidden window, wait so Task Scheduler tracks running state.
exitCode = shell.Run(command, 0, True)
WScript.Quit exitCode
