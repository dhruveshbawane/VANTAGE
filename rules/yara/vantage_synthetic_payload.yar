rule VANTAGE_Synthetic_Payload_Strings
{
    meta:
        description = "Finds a harmless synthetic payload label and inert marker"
        author = "VANTAGE Detection Engineering"
        date = "2026-12-13"
        reference = "README.md"
        caveat = "Text fixture contains no executable payload"
    strings:
        $label = "VANTAGE-SIMULATED-PAYLOAD" ascii wide
        $marker = "TRAINING-ONLY-NO-ACTION" ascii wide
    condition:
        all of them
}
