param(
    [Parameter(Mandatory=$true)][string]$VmName,
    [string]$Mode = "abs",
    [int]$X = 205,
    [int]$Y = 723,
    [int]$Dx = 40,
    [int]$Dy = -30,
    [int]$Button = 1
)

$vb = New-Object -ComObject VirtualBox.VirtualBox
$mach = $vb.FindMachine($VmName)
$sess = New-Object -ComObject VirtualBox.Session
$mach.LockMachine($sess, 1) # LockType_Shared
try {
    $mouse = $sess.Console.Mouse
    if ($Mode -eq "abs") {
        $mouse.PutMouseEventAbsolute($X, $Y, 0, 0, $Button)
        Start-Sleep -Milliseconds 180
        $mouse.PutMouseEventAbsolute($X, $Y, 0, 0, 0)
    } else {
        $mouse.PutMouseEvent($Dx, $Dy, 0, 0, $Button)
        Start-Sleep -Milliseconds 180
        $mouse.PutMouseEvent(0, 0, 0, 0, 0)
    }
} finally {
    $sess.UnlockMachine()
}
