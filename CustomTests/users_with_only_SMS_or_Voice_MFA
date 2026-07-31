# Users whose only registered MFA methods are phone-based (SMS/voice)
$RegDetails = Get-CIPPTestData -Type 'UserRegistrationDetails'

# Phone methods = SMS/voice; email + security questions are SSPR-only and never satisfy MFA
$phoneMethods = @('mobilePhone', 'alternateMobilePhone', 'officePhone')
$nonMfaMethods = @('email', 'securityQuestion')

$phoneOnly = $RegDetails | Where-Object {
    $_.userType -ne 'guest' -and
    @($_.methodsRegistered | Where-Object { $_ -notin $nonMfaMethods }).Count -gt 0 -and
    @($_.methodsRegistered | Where-Object { $_ -notin $nonMfaMethods -and $_ -notin $phoneMethods }).Count -eq 0
} | Select-Object @{Name='UserPrincipalName'; Expression={ $_.userPrincipalName }},
    @{Name='DisplayName'; Expression={ $_.userDisplayName }},
    @{Name='IsAdmin'; Expression={ $_.isAdmin }},
    @{Name='Methods'; Expression={ (@($_.methodsRegistered) -join ', ') }}

$count = @($phoneOnly).Count
if ($count -gt 0) {
    $header = "### Users with only SMS/Voice MFA: $count`n`nThese accounts' only MFA methods are phone-based, which is vulnerable to SIM swapping and phishing. Consider a registration campaign to move them to Authenticator or a passkey.`n`n| User | Admin | Methods |`n|---|---|---|"
    $tableRows = $phoneOnly | ForEach-Object {
        "| $($_.UserPrincipalName) | $($_.IsAdmin) | $($_.Methods) |"
    }
    $md = @($header) + @($tableRows) -join "`n"
    @{
        CIPPStatus         = 'Failed'
        CIPPResults        = $phoneOnly
        CIPPResultMarkdown = $md
    }
} else {
    @{
        CIPPStatus         = 'Passed'
        CIPPResults        = @()
        CIPPResultMarkdown = "### Users with only SMS or Voice MFA: 0`n`nNo users rely solely on SMS or voice call for MFA."
    }
}
