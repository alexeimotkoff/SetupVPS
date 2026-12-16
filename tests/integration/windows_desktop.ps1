# Only for a disposable Windows runner. Exercise the normal Qt platform plugin
# and the PyInstaller child process without opening a network connection.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$source = (Resolve-Path 'dist\SetupVPS.exe').Path
$hash = (Get-FileHash $source -Algorithm SHA256).Hash
Write-Output "SetupVPS.exe SHA-256 $hash"
Get-CimInstance Win32_OperatingSystem | Format-List Caption,Version,BuildNumber
ssh -V
python -VV
python -m pip list

$lab = Join-Path $env:RUNNER_TEMP ("SetupVPS " + [char]0x0422 + [char]0x0435 + [char]0x0441 + [char]0x0442 + " " + [guid]::NewGuid())
New-Item -ItemType Directory -Path $lab | Out-Null
$exe = Join-Path $lab 'SetupVPS.exe'
Copy-Item $source $exe
if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne $hash) { throw 'Copy differs from build' }
$env:USERPROFILE = $lab
$env:QT_QPA_PLATFORM = 'windows'
$root = [System.Windows.Automation.AutomationElement]::RootElement
$children = [System.Windows.Automation.TreeScope]::Children
$descendants = [System.Windows.Automation.TreeScope]::Descendants

function Find-SetupControl([string] $name) {
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    $named = [System.Windows.Automation.PropertyCondition]::new(
        [System.Windows.Automation.AutomationElement]::NameProperty, $name)
    do {
        foreach ($appProcess in (Get-Process -Name SetupVPS -ErrorAction SilentlyContinue | Where-Object Path -eq $exe)) {
            $owned = [System.Windows.Automation.PropertyCondition]::new(
                [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $appProcess.Id)
            foreach ($window in $root.FindAll($children, $owned)) {
                try {
                    $control = $window.FindFirst($descendants, $named)
                    if ($control -and $control.Current.IsEnabled) { return $control }
                } catch [System.Windows.Automation.ElementNotAvailableException] {
                    # A dialog can disappear between the two UIA queries.
                    continue
                }
            }
        }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Control unavailable in the packaged app: $name"
}

function Invoke-SetupButton([string] $name) {
    $button = Find-SetupControl $name
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

$launcher = Start-Process -FilePath $exe -WorkingDirectory $lab -PassThru
Invoke-SetupButton 'Restore from file'
Invoke-SetupButton 'Check .svbackup'
Find-SetupControl 'Verify file' | Out-Null
Invoke-SetupButton 'Cancel'
Invoke-SetupButton 'Install from scratch'
Invoke-SetupButton 'Next'
Find-SetupControl "Enter the server's IPv4 or IPv6 address." | Out-Null
$window = Get-Process -Name SetupVPS | Where-Object { $_.Path -eq $exe -and $_.MainWindowTitle -eq 'SetupVPS' }
if (-not $window.CloseMainWindow() -or -not $launcher.WaitForExit(15000) -or $launcher.ExitCode -ne 0) {
    throw 'The packaged app did not close cleanly'
}
if (Get-Process -Name SetupVPS -ErrorAction SilentlyContinue | Where-Object Path -eq $exe) {
    throw 'SetupVPS child left running'
}
Write-Output 'Windows UI Automation verified the two backup dialogs, setup validation and clean exit.'
