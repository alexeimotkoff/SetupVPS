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

function Find-SetupControl([string] $name, [switch] $WaitUntilGone, [switch] $Edit) {
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    $named = [System.Windows.Automation.PropertyCondition]::new(
        [System.Windows.Automation.AutomationElement]::NameProperty, $name)
    if ($Edit) {
        $editable = [System.Windows.Automation.PropertyCondition]::new(
            [System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)
        $named = [System.Windows.Automation.AndCondition]::new($named, $editable)
    }
    do {
        $present = $false
        foreach ($appProcess in (Get-Process -Name SetupVPS -ErrorAction SilentlyContinue | Where-Object Path -eq $exe)) {
            $owned = [System.Windows.Automation.PropertyCondition]::new(
                [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $appProcess.Id)
            foreach ($window in $root.FindAll($children, $owned)) {
                try {
                    $control = $window.FindFirst($descendants, $named)
                    if ($control) {
                        $present = $true
                        if (-not $WaitUntilGone -and $control.Current.IsEnabled) { return $control }
                    }
                } catch [System.Windows.Automation.ElementNotAvailableException] {
                    # A dialog can disappear between the two UIA queries.
                    continue
                }
            }
        }
        if ($WaitUntilGone -and -not $present) { return }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($WaitUntilGone) { throw "Dialog still open in the packaged app: $name" }
    throw "Control unavailable in the packaged app: $name"
}

function Invoke-SetupButton([string] $name) {
    $button = Find-SetupControl $name
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

function Set-SetupField([string] $name, [string] $value) {
    $field = Find-SetupControl $name -Edit
    $field.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($value)
}

$launcher = Start-Process -FilePath $exe -WorkingDirectory $lab -PassThru
Invoke-SetupButton 'Restore from file'
Invoke-SetupButton 'Check .svbackup'
Find-SetupControl 'Verify file' | Out-Null
Invoke-SetupButton 'Cancel'
# InvokePattern can return before Qt closes the modal dialog. The main
# window can already expose enabled controls while the dialog is closing.
Find-SetupControl 'Verify file' -WaitUntilGone
Invoke-SetupButton 'Install from scratch'
Invoke-SetupButton 'Next'
Find-SetupControl "Enter the server's IPv4 or IPv6 address." | Out-Null
# Advance only to the selection page. These are synthetic inputs and the
# installation button must never be invoked on a Windows runner.
Set-SetupField 'VPS IP address *' '192.0.2.24'
Set-SetupField 'Alias on this PC *' 'example'
Set-SetupField 'Provider password *' 'test-only'
Invoke-SetupButton 'Next'
Set-SetupField 'OS username *' 'vpsuser'
Invoke-SetupButton 'Next'
$docker = Find-SetupControl 'Docker Engine and CLI (included with 3x-ui)'
$toggle = $docker.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
if ($toggle.Current.ToggleState -ne 'Off') { throw 'Docker was preselected' }
$toggle.Toggle()
Start-Sleep -Milliseconds 300
if ($toggle.Current.ToggleState -ne 'On') { throw 'Docker was not selected' }
foreach ($name in @('3x-ui', 'Ookla Speedtest CLI')) {
    $box = Find-SetupControl $name
    if ($box.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -ne 'Off') {
        throw 'Docker selected an unrelated application'
    }
}
Write-Output 'Packaged native wizard selected Docker alone.'
$window = Get-Process -Name SetupVPS | Where-Object { $_.Path -eq $exe -and $_.MainWindowTitle -eq 'SetupVPS' }
if (-not $window.CloseMainWindow() -or -not $launcher.WaitForExit(15000) -or $launcher.ExitCode -ne 0) {
    throw 'The packaged app did not close cleanly'
}
if (Get-Process -Name SetupVPS -ErrorAction SilentlyContinue | Where-Object Path -eq $exe) {
    throw 'SetupVPS child left running'
}
Write-Output 'Windows UI Automation verified the two backup dialogs, setup validation and clean exit.'
