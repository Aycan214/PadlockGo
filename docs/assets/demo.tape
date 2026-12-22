# PadlockGo demo: check a small shop, then ask what would break by a later day.
# Regenerate from the repository root (Windows, after .\build.ps1):
#   vhs docs/assets/demo.tape
Output docs/assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1000
Set Height 960
Set Padding 20
Set TypingSpeed 35ms
Set Theme { "name": "Larch", "background": "#0B0D0C", "foreground": "#ECEAE6", "cursor": "#DE8B4B" }

# Start the four servers of examples/broken-shop.
Hide
# Colors on even if the recording shell inherits NO_COLOR.
Type 'Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue; $env:Path = "$PWD;$env:Path"; $shop = "$env:TEMP\broken-shop.exe"; go build -o $shop ./examples/broken-shop; cd $env:TEMP; $demo = Start-Process $shop -WindowStyle Hidden -PassThru; Start-Sleep 2; Clear-Host'
Enter
Sleep 9s
Show

Type 'Get-Content broken-shop.txt'
Enter
Sleep 2s

Type 'cls; padlockgo --hosts-file broken-shop.txt --ca-file broken-shop-ca.pem'
Sleep 400ms
Enter
Wait+Screen@30s /in your application/
Sleep 6s

Type 'cls; padlockgo --hosts-file broken-shop.txt --ca-file broken-shop-ca.pem --at 2027-03-15 --min-severity critical'
Sleep 400ms
Enter
Wait+Screen@30s /in your application/
Sleep 6s

Hide
Type 'Stop-Process -Id $demo.Id -Force; Start-Sleep -Milliseconds 300; Remove-Item -Force $shop, broken-shop.txt, broken-shop-ca.pem'
Enter
Sleep 1s
