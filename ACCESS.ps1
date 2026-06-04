Clear-Host
Write-Host "====================================="
Write-Host " Sophos Device Registration"
Write-Host " DHCP + IPHost + IPList"
Write-Host "====================================="
Write-Host ""

# ============ FIREWALL SETTINGS (fixed) ============
$IPListName    = Read-Host "Enter IP list"
$FirewallIP    = "192.168.145.120"
$Dhcpname      = Read-Host "Enter DHCP Name"
$Username      = Read-Host "Enter User Name"
$SecurePass    = Read-Host "Enter Sophos Password" -AsSecureString
$PlainPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePass)
)
# ====================================================

Write-Host ""

# ============ USER INPUT ============
$DeviceName   = Read-Host "Device Name"
$MacAddress   = Read-Host "MAC Address (AA:BB:CC:DD:EE:FF)" 
$IPAddress    = Read-Host "Reserved IP Address (192.168.1.xxx)"
$DurationDays = Read-Host "Access Duration (Days)"
# ====================================

Write-Host ""
Write-Host "====================================="
Write-Host " REQUEST SUMMARY"
Write-Host "====================================="
Write-Host "Device Name : $DeviceName"
Write-Host "MAC Address : $MacAddress"
Write-Host "IP Address  : $IPAddress"
Write-Host "Duration    : $DurationDays Days"
Write-Host "IP List     : $IPListName"
Write-Host "DHCP Server : $Dhcpname"
Write-Host "====================================="
Write-Host ""

# Confirm before proceeding
$Confirm = Read-Host "Confirm registration? (Y/N)"
if ($Confirm -ne "Y" -and $Confirm -ne "y")
{
    Write-Host "Cancelled."
    Read-Host "Press Enter to Exit"
    exit
}

Write-Host ""

# Save to CSV
$Device = [PSCustomObject]@{
    DeviceName = $DeviceName
    MacAddress = $MacAddress
    IPAddress  = $IPAddress
    Duration   = $DurationDays
    RegisteredAt = (Get-Date -Format "yyyy-MM-dd HH:mm")
}
$Device | Export-Csv -Path ".\PendingDevices.csv" -Append -NoTypeInformation

# Ignore Self-Signed Certificate
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }

$Uri = "https://${FirewallIP}:4444/webconsole/APIController"

# Test Connectivity
Write-Host "Testing TCP Connectivity..."
$Test = Test-NetConnection $FirewallIP -Port 4444
if (-not $Test.TcpTestSucceeded)
{
    Write-Host "FAILED: Cannot reach Sophos API on port 4444"
    Read-Host "Press Enter to Exit"
    exit
}
Write-Host "TCP Connectivity OK"
Write-Host ""

function Send-SophosRequest($XML)
{
    $Body = "reqxml=$([System.Uri]::EscapeDataString($XML))"
    return Invoke-RestMethod `
        -Uri $Uri `
        -Method POST `
        -Body $Body `
        -ContentType "application/x-www-form-urlencoded"
}

function Check-Login($Response)
{
    $Status = $Response.Response.Login.status
    if ($Status -ne "Authentication Successful")
    {
        Write-Host "LOGIN FAILED: $Status"
        Read-Host "Press Enter to Exit"
        exit
    }
}

# =============================================
# STEP 1: CREATE IP HOST OBJECT
# =============================================
Write-Host "--- Step 1: Creating IP Host Object ---"

$IPHostXML = @"
<Request APIVersion="2200.1">
  <Login>
    <Username>$Username</Username>
    <Password>$PlainPassword</Password>
  </Login>
  <Set operation="add">
    <IPHost transactionid="">
      <Name>$DeviceName</Name>
      <IPFamily>IPv4</IPFamily>
      <HostType>IP</HostType>
      <IPAddress>$IPAddress</IPAddress>
    </IPHost>
  </Set>
</Request>
"@

try
{
    $IPHostResponse = Send-SophosRequest $IPHostXML
    $IPHostResponse.OuterXml | Out-File ".\IPHostResponse.xml" -Encoding UTF8
    Check-Login $IPHostResponse

    $IPHostCode = $IPHostResponse.Response.IPHost.Status.code
    $IPHostMsg  = $IPHostResponse.Response.IPHost.Status.InnerText

    switch ($IPHostCode)
    {
        "200" { Write-Host "SUCCESS : IP Host '$DeviceName' -> $IPAddress created" }
        "502" { Write-Host "INFO    : IP Host '$DeviceName' already exists - continuing" }
        default { Write-Host "CODE    : $IPHostCode - $IPHostMsg" }
    }
}
catch
{
    Write-Host "ERROR: $($_.Exception.Message)"
    Read-Host "Press Enter to Exit"
    exit
}

Write-Host ""

# =============================================
# STEP 2: GET CURRENT DHCP LEASES DYNAMICALLY
# =============================================
Write-Host "--- Step 2: Reading Current DHCP Leases ---"

$GetDHCPXML = @"
<Request APIVersion="2200.1">
  <Login>
    <Username>$Username</Username>
    <Password>$PlainPassword</Password>
  </Login>
  <Get>
    <DHCPServer>
      <Name>$Dhcpname</Name>
    </DHCPServer>
  </Get>
</Request>
"@

try
{
    $DHCPGetResponse = Send-SophosRequest $GetDHCPXML
    Check-Login $DHCPGetResponse

    # Build existing lease XML dynamically from current config
    $ExistingLeases = $DHCPGetResponse.Response.DHCPServer.StaticLease.Lease
    $LeaseXML = ""
    foreach ($Lease in $ExistingLeases)
    {
        $LeaseXML += "        <Lease>`n"
        $LeaseXML += "          <HostName>$($Lease.HostName)</HostName>`n"
        $LeaseXML += "          <MACAddress>$($Lease.MACAddress)</MACAddress>`n"
        $LeaseXML += "          <IPAddress>$($Lease.IPAddress)</IPAddress>`n"
        $LeaseXML += "        </Lease>`n"
    }

    Write-Host "Existing leases found: $($ExistingLeases.Count)"
    Write-Host ""

    # =============================================
    # STEP 3: ADD DHCP STATIC RESERVATION
    # =============================================
    Write-Host "--- Step 3: Adding DHCP Static Reservation ---"

    $DHCPXML = @"
<Request APIVersion="2200.1">
  <Login>
    <Username>$Username</Username>
    <Password>$PlainPassword</Password>
  </Login>
  <Set operation="update">
    <DHCPServer transactionid="">
      <Name>$Dhcpname</Name>
      <Status>1</Status>
      <Interface>PortA.5</Interface>
      <IPLease>
        <IP>192.168.1.100-192.168.1.200</IP>
      </IPLease>
      <StaticLease>
$LeaseXML        <Lease>
          <HostName>$DeviceName</HostName>
          <MACAddress>$MacAddress</MACAddress>
          <IPAddress>$IPAddress</IPAddress>
        </Lease>
      </StaticLease>
      <ConflictDetection>Enable</ConflictDetection>
      <LeaseForRelay>Disable</LeaseForRelay>
      <SubnetMask>255.255.255.0</SubnetMask>
      <DomainName></DomainName>
      <DefaultLeaseTime>1440</DefaultLeaseTime>
      <MaxLeaseTime>2880</MaxLeaseTime>
      <UseApplianceDNSSettings>Disable</UseApplianceDNSSettings>
      <PrimaryDNSServer>192.168.1.1</PrimaryDNSServer>
      <SecondaryDNSServer></SecondaryDNSServer>
      <PrimaryWINSServer></PrimaryWINSServer>
      <SecondaryWINSServer></SecondaryWINSServer>
      <BootServer></BootServer>
      <BootFile></BootFile>
      <Gateway>192.168.1.1</Gateway>
      <UseInterfaceIPasGateway>UseInterfaceIPAsGateway</UseInterfaceIPasGateway>
    </DHCPServer>
  </Set>
</Request>
"@

    $DHCPResponse = Send-SophosRequest $DHCPXML
    $DHCPResponse.OuterXml | Out-File ".\DHCPResponse.xml" -Encoding UTF8
    Check-Login $DHCPResponse

    $DHCPCode = $DHCPResponse.Response.DHCPServer.Status.code
    $DHCPMsg  = $DHCPResponse.Response.DHCPServer.Status.InnerText

    switch ($DHCPCode)
    {
        "200" { Write-Host "SUCCESS : $DeviceName - $MacAddress - $IPAddress added to $Dhcpname" }
        "541" { Write-Host "INFO    : Duplicate entry already exists in DHCP" }
        default { Write-Host "CODE    : $DHCPCode - $DHCPMsg" }
    }
}
catch
{
    Write-Host "ERROR: $($_.Exception.Message)"
}

Write-Host ""

# =============================================
# STEP 4: GET CURRENT IP LIST
# =============================================
Write-Host "--- Step 4: Reading Current IPList '$IPListName' ---"

$GetIPListXML = @"
<Request APIVersion="2200.1">
  <Login>
    <Username>$Username</Username>
    <Password>$PlainPassword</Password>
  </Login>
  <Get>
    <IPHost>
      <Name>$IPListName</Name>
    </IPHost>
  </Get>
</Request>
"@

try
{
    $GetResponse = Send-SophosRequest $GetIPListXML
    Check-Login $GetResponse

    $IPListNode = $GetResponse.Response.IPHost |
        Where-Object { $_.Name -eq $IPListName }

    $CurrentIPs = $IPListNode.ListOfIPAddresses
    Write-Host "Current IPs in '$IPListName': $CurrentIPs"

    $IPArray = $CurrentIPs -split ","
    if ($IPArray -contains $IPAddress)
    {
        Write-Host "INFO    : $IPAddress already in '$IPListName' - skipping"
    }
    else
    {
        $UpdatedIPs = "$CurrentIPs,$IPAddress"
        Write-Host "Updated list: $UpdatedIPs"
        Write-Host ""

        # =============================================
        # STEP 5: UPDATE IP LIST
        # =============================================
        Write-Host "--- Step 5: Updating IPList '$IPListName' ---"

        $UpdateIPListXML = @"
<Request APIVersion="2200.1">
  <Login>
    <Username>$Username</Username>
    <Password>$PlainPassword</Password>
  </Login>
  <Set operation="update">
    <IPHost transactionid="">
      <Name>$IPListName</Name>
      <IPFamily>IPv4</IPFamily>
      <HostType>IPList</HostType>
      <ListOfIPAddresses>$UpdatedIPs</ListOfIPAddresses>
    </IPHost>
  </Set>
</Request>
"@

        $UpdateResponse = Send-SophosRequest $UpdateIPListXML
        $UpdateResponse.OuterXml | Out-File ".\IPListResponse.xml" -Encoding UTF8
        Check-Login $UpdateResponse

        $UpdateCode = $UpdateResponse.Response.IPHost.Status.code
        $UpdateMsg  = $UpdateResponse.Response.IPHost.Status.InnerText

        switch ($UpdateCode)
        {
            "200" { Write-Host "SUCCESS : $IPAddress added to '$IPListName'" }
            "500" { Write-Host "ERROR   : Could not update IP list - $UpdateMsg" }
            default { Write-Host "CODE    : $UpdateCode - $UpdateMsg" }
        }
    }
}
catch
{
    Write-Host "ERROR: $($_.Exception.Message)"
}

Write-Host ""
Write-Host "====================================="
Write-Host " REGISTRATION COMPLETE"
Write-Host "====================================="
Write-Host "Device    : $DeviceName"
Write-Host "MAC       : $MacAddress"
Write-Host "IP        : $IPAddress"
Write-Host "Duration  : $DurationDays Days"
Write-Host "Registered: $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
Write-Host "====================================="
Write-Host ""
Read-Host "Press Enter to Exit"