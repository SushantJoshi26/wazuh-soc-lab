$json = [Console]::In.ReadLine() | ConvertFrom-Json
$srcip = $json.parameters.alert.data.win.eventdata.ipAddress
$ruleName = "WazuhAR_Block_$srcip"

if ($json.command -eq "add") {
    netsh advfirewall firewall add rule name="$ruleName" dir=in action=block remoteip=$srcip
} elseif ($json.command -eq "delete") {
    netsh advfirewall firewall delete rule name="$ruleName"
}
