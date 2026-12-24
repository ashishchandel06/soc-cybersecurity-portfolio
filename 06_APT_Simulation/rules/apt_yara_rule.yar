rule Suspicious_Staging_Script_Marker
{
    meta:
        description = "Defensive placeholder rule for staging script review"
        scope = "triage"
    strings:
        $s1 = "FromBase64String" ascii
        $s2 = "Invoke-Expression" ascii
    condition:
        any of them
}
