param(
    [Parameter(Mandatory=$true)][string]$ExePath
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

function Wait-Element {
    param([System.Windows.Automation.AutomationElement]$Root,
          [System.Windows.Automation.Condition]$Condition,
          [int]$TimeoutMs = 15000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $el = $Root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $Condition)
        if ($null -ne $el) { return $el }
        Start-Sleep -Milliseconds 250
    }
    return $null
}

function Wait-Window {
    param([int]$ProcessId, [string]$Name, [int]$TimeoutMs = 15000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $cond = New-Object System.Windows.Automation.AndCondition(
            (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $ProcessId)),
            (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $Name)))
        $w = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
        if ($null -ne $w) { return $w }
        Start-Sleep -Milliseconds 250
    }
    return $null
}

if (-not (Test-Path $ExePath)) { throw "GUI executable not found: $ExePath" }
Write-Host "Launching $ExePath --ui-selftest"
$p = Start-Process -FilePath $ExePath -ArgumentList '--ui-selftest' -PassThru
try {
    $main = Wait-Window -ProcessId $p.Id -Name 'GlobalShutdownHook Control Panel' -TimeoutMs 15000
    if ($null -eq $main) { throw "Main window not found (process exited? code=$($p.HasExited))" }
    Write-Host "Main window found via UIAutomation."

    # 1. Verify native Button controls are exposed with expected names.
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Button)
    $buttons = $main.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
    $names = @()
    foreach ($b in $buttons) { $names += $b.Current.Name }
    Write-Host ("Buttons ({0}): {1}" -f $buttons.Count, ($names -join ', '))
    if ($buttons.Count -lt 16) { throw "Expected 16 native buttons, found $($buttons.Count)" }
    foreach ($expected in @('Init','Quit','Lock','Unlock','Status','List','Failures','Queue','Set Password','Remove Password','Clear Log','Unhook All','Test','Test Advapi','Monitor','Shutdown Now')) {
        if ($names -notcontains $expected) { throw "Missing button via UIAutomation: $expected" }
    }

    # 2. Modal dialog self-test: wait for visible dialog, set edit via ValuePattern, click OK via InvokePattern.
    # Owned modal dialogs are nested under their owner in the UIAutomation tree.
    $dlgCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::NameProperty, 'UI Self Test')
    $dlg = Wait-Element -Root $main -Condition $dlgCond -TimeoutMs 10000
    if ($null -eq $dlg) { throw 'Self-test modal dialog did not become visible' }
    Write-Host 'Self-test modal dialog found via UIAutomation.'
    $editCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Edit)
    $dlgEdit = $dlg.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $editCond)
    if ($null -eq $dlgEdit) { throw 'Dialog edit control not found' }
    $vp = $dlgEdit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $vp.SetValue('hello-uia')
    $okCond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'OK')))
    $ok = Wait-Element -Root $dlg -Condition $okCond -TimeoutMs 5000
    if ($null -eq $ok) { throw 'Dialog OK button not found' }
    $ok.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 800

    $mainEdit = $main.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $editCond)
    if ($null -eq $mainEdit) { throw 'Main output edit not found' }
    $outVp = $mainEdit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $text = $outVp.Current.Value
    Write-Host "Output after modal OK: $text"
    if ($text -notmatch '\[SELFTEST\] dialog result=1 value=hello-uia') {
        throw "Modal dialog test did not complete correctly; output: $text"
    }

    # 3. Invoke a real button through UIAutomation and verify the click handler ran.
    $statusCond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Status')))
    $status = $main.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $statusCond)
    if ($null -eq $status) { throw 'Status button not found' }
    $status.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 500
    $text2 = $outVp.Current.Value
    if ($text2 -notmatch '\[ERROR\] Driver not loaded') {
        throw "Status button Invoke did not reach handler; output: $text2"
    }
    Write-Host 'UIAutomation GUI test PASSED.'
}
finally {
    if ($p -and -not $p.HasExited) { try { $p.Kill() } catch {} }
    if ($p) { try { $p.WaitForExit(3000) | Out-Null } catch {} }
}
