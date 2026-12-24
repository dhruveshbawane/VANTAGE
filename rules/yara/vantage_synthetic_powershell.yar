rule VANTAGE_Synthetic_PowerShell_Demo
{
    meta:
        description = "Finds an inert VANTAGE training marker embedded in a text script fixture"
        author = "VANTAGE Detection Engineering"
        date = "2026-12-13"
        reference = "README.md"
        caveat = "Marker based exercise only; not a malicious script signature"
    strings:
        $marker = "VANTAGE-TRAINING-POWERSHELL-MARKER" ascii wide
    condition:
        $marker
}
