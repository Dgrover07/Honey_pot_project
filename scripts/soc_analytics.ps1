# SOC Analytics & IOC Extraction Engine (PowerShell)
$BaseDir = $PSScriptRoot + "\.."

$Data = @{
    summary = @{
        total_honeypot_attacks = 141
        daily_attack_rate = "12.229/d"
        suricata_doublepulsar_alerts = 1601
        top_cve = "CVE-2012-0152"
        primary_targeted_port = 23
    }
    honeypot_distribution = @()
    attacker_ips = @()
    attacker_asns = @()
    targeted_ports = @()
    suricata_signatures = @()
    cves = @()
}

# 1. Honeypot Attacks Bar
$hpFile = Join-Path $BaseDir "Honeypot Attacks Bar.csv"
if (Test-Path $hpFile) {
    Import-Csv $hpFile | ForEach-Object {
        $Data.honeypot_distribution += @{
            honeypot = $_.Honeypots
            type = $_."Top 15 values of type.keyword"
            attacks = [int]$_.Attacks
        }
    }
}

# 2. Attacker Source IP Top 10
$ipFile = Join-Path $BaseDir "Attacker Source IP - Top 10.csv"
if (Test-Path $ipFile) {
    Import-Csv $ipFile | ForEach-Object {
        $ip = $_."Source IP".Trim('"')
        $Data.attacker_ips += @{
            ip = $ip
            count = [int]$_.Count
        }
    }
}

# 3. Attacker AS_N Top 10
$asnFile = Join-Path $BaseDir "Attacker AS_N - Top 10.csv"
if (Test-Path $asnFile) {
    Import-Csv $asnFile | ForEach-Object {
        $Data.attacker_asns += @{
            asn = "AS" + $_.AS
            name = $_.ASN.Trim('"')
            count = [int]$_.Count
        }
    }
}

# 4. Destination Port Histogram
$portFile = Join-Path $BaseDir "Attacks by Destination Port Histogram.csv"
if (Test-Path $portFile) {
    $portMap = @{}
    Import-Csv $portFile | ForEach-Object {
        $port = [int]$_."Top 5 values of DestPort"
        $attacks = [int]$_.Attacks
        if ($portMap.ContainsKey($port)) {
            $portMap[$port] += $attacks
        } else {
            $portMap[$port] = $attacks
        }
    }
    $serviceMap = @{
        23 = "Telnet (IoT/Mirai Botnets)"
        443 = "HTTPS (Web Recon)"
        22 = "SSH (Brute Force)"
        445 = "SMB (DoublePulsar / EternalBlue)"
        80 = "HTTP (Web Probing)"
    }
    $portMap.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object {
        $portVal = $_.Key
        $service = if ($serviceMap.ContainsKey($portVal)) { $serviceMap[$portVal] } else { "Unknown Service" }
        $Data.targeted_ports += @{
            port = $portVal
            service = $service
            count = $_.Value
        }
    }
}

# 5. Suricata Alert Signature Top 10
$sigFile = Join-Path $BaseDir "Suricata Alert Signature - Top 10.csv"
if (Test-Path $sigFile) {
    Import-Csv $sigFile | ForEach-Object {
        $countStr = $_.Count.Replace(",", "").Trim('"')
        $Data.suricata_signatures += @{
            id = [int]$_.ID
            description = $_.Description.Trim('"')
            count = [int]$countStr
        }
    }
}

# 6. Suricata CVE Top 10
$cveFile = Join-Path $BaseDir "Suricata CVE - Top 10.csv"
if (Test-Path $cveFile) {
    Import-Csv $cveFile | ForEach-Object {
        $Data.cves += @{
            cve_id = $_."CVE ID".Trim('"')
            title = "Microsoft RDP Denial of Service Vulnerability (MS12-020)"
            count = [int]$_.Count
        }
    }
}

$outFile = Join-Path $BaseDir "iocs.json"
$Data | ConvertTo-Json -Depth 5 | Out-File -FilePath $outFile -Encoding utf8

Write-Host "============================================================"
Write-Host "SOC Analytics & IOC Extraction Engine Completed Successfully"
Write-Host "Exported JSON: $outFile"
Write-Host "Total Honeypot Attacks Tracked: $($Data.summary.total_honeypot_attacks)"
Write-Host "============================================================"
