# Only windows of the dedicated browser process with both launch-specific titles are eligible.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class TwentyDesktop {
 public struct Rect { public int left, top, right, bottom; }
 public struct Point { public int x, y; }
 public delegate bool Callback(IntPtr h, IntPtr arg);
 [DllImport("user32.dll")] static extern bool EnumWindows(Callback f, IntPtr arg);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder buf,int n);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int cmd);
 [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h,IntPtr after,int x,int y,int w,int height,uint flags);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out Rect rect);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
 [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Point pt);
 [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h,uint flag);
 public static IntPtr Find(uint pid,string title) {
   IntPtr result=IntPtr.Zero;
   EnumWindows(delegate(IntPtr h,IntPtr arg) {
     uint owner; GetWindowThreadProcessId(h,out owner);
     if(owner==pid) {
       var t=new StringBuilder(512); GetWindowText(h,t,t.Capacity);
       if(t.ToString()==title+" - Google Chrome") { result=h; return false; }
     }
     return true;
   },IntPtr.Zero);
   return result;
 }
 public static bool OnDesktop(IntPtr h,Rect r) {
   var p=new Point(){x=(r.left+r.right)/2,y=(r.top+r.bottom)/2};
   return IsWindowVisible(h) && !IsIconic(h) && GetAncestor(WindowFromPoint(p),2)==h;
 }
}
"@
if ([TwentyDesktop]::SetThreadDpiAwarenessContext([IntPtr](-4)) -eq [IntPtr]::Zero) { throw 'Desktop DPI unavailable' }
if ($monitorBase64) {
  $device = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($monitorBase64))
  $screens = @([Windows.Forms.Screen]::AllScreens | Where-Object { $_.DeviceName -ceq $device })
  if ($screens.Count -ne 1) { throw 'The original presentation monitor is unavailable' }
  $screen = $screens[0]
} else {
  $screen = [Windows.Forms.Screen]::FromPoint([Windows.Forms.Cursor]::Position)
}
$area = $screen.WorkingArea
$half = [int][Math]::Floor($area.Width / 2)
$handles = @()
for ($i=0; $i -lt 2; $i++) {
  $deadline = [DateTime]::UtcNow.AddSeconds(3)
  do {
    $h = [TwentyDesktop]::Find($browserPid, "$marker-$i")
    if ($h -ne [IntPtr]::Zero) { break }
    Start-Sleep -Milliseconds 60
  } while ([DateTime]::UtcNow -lt $deadline)
  if ($h -eq [IntPtr]::Zero -or $handles -contains $h) { throw 'Missing dedicated browser window' }
  $handles += $h
}
for ($i=0; $i -lt 2; $i++) {
  $h = $handles[$i]
  [void][TwentyDesktop]::ShowWindow($h, 9)
  # Raise the two owned windows once, then return them to normal stacking.
  try {
    if (![TwentyDesktop]::SetWindowPos($h,[IntPtr](-1),$area.Left+$i*$half,$area.Top,$half,$area.Height,64)) {
      throw 'Placement failed'
    }
  } finally {
    [void][TwentyDesktop]::SetWindowPos($h,[IntPtr](-2),0,0,0,0,3)
  }
}
# Chrome handles WM_DPICHANGED asynchronously when crossing screens.
Start-Sleep -Milliseconds 250
for ($i=0; $i -lt 2; $i++) {
  if (![TwentyDesktop]::SetWindowPos($handles[$i],[IntPtr]::Zero,$area.Left+$i*$half,$area.Top,$half,$area.Height,20)) {
    throw 'Destination monitor placement failed'
  }
}
Start-Sleep -Milliseconds 200
$bounds = for ($i=0; $i -lt 2; $i++) {
  $r = New-Object TwentyDesktop+Rect
  if (![TwentyDesktop]::GetWindowRect($handles[$i],[ref]$r) -or ![TwentyDesktop]::OnDesktop($handles[$i],$r)) {
    throw 'Dedicated window is hidden or obscured'
  }
  if ([Math]::Abs($r.left-($area.Left+$half*$i)) -gt 12 -or [Math]::Abs(($r.right-$r.left)-$half) -gt 12 -or
      [Math]::Abs($r.top-$area.Top) -gt 12 -or [Math]::Abs(($r.bottom-$r.top)-$area.Height) -gt 12) {
    throw "Unexpected desktop placement for pane $i, area=$area, half=$half, l=$($r.left), r=$($r.right), t=$($r.top), b=$($r.bottom)"
  }
  [PSCustomObject]@{monitor=$screen.DeviceName;left=$r.left;top=$r.top;width=$r.right-$r.left;height=$r.bottom-$r.top;visible=$true}
}
ConvertTo-Json -InputObject @($bounds) -Compress
