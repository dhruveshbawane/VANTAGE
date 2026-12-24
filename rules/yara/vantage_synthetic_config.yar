rule VANTAGE_Synthetic_Config_Indicator
{
    meta:
        description = "Finds a synthetic canary key in the VANTAGE configuration fixture"
        author = "VANTAGE Detection Engineering"
        date = "2026-12-13"
        reference = "README.md"
        caveat = "Unique training key is not associated with any real product"
    strings:
        $canary = "VANTAGE_DEMO_CANARY=TRAINING_ONLY" ascii
    condition:
        $canary
}
